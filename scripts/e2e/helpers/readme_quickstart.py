"""Run the README quickstart exactly as printed, and check what it did.

run       Extracts the shell blocks between the two quickstart markers, runs them in order in one shell
          session, checks the results, and writes a transcript bound to the fg digest and the README.
check     Refuses a transcript that was not made by the given fg from the given README.
selftest  Breaks copies of the README and of a transcript in one place each, and requires a refusal that
          names the place. The unchanged text, which `run` accepts, is the permitted twin of every case.

The session gets an empty environment, an empty HOME, and a PATH that holds only the tools the README
may use. It runs in a sandbox with a read-only root, a private loopback and a private process list, so
it cannot collide on its fixed port and cannot leave anything outside its directory. An e2e suite is
already inside such a sandbox (`scripts/e2e/oracle/suite.sh`), and user namespaces do not nest on every
host, so there the sessions run directly and one at a time.
"""

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BEGIN, END = "<!-- quickstart:begin -->", "<!-- quickstart:end -->"
SCHEMA = "frankengit.readme_quickstart.v1"
# What a reader needs besides fg: Git and these standard utilities. Anything else fails as "not found".
TOOLS = ("cat", "cut", "grep", "head", "sleep", "touch")
TICKS = "`" * 3
IN_ORACLE = Path("/run/fgit-oracle/receipt.tsv").exists()


class Refused(Exception):
    """The quickstart text or its result is not acceptable; the message says where."""


def commands(body):
    """The commands of a block, one per line, with continued lines joined."""
    return [line.strip() for line in re.sub(r"\\\n\s*", "", body).splitlines() if line.strip()]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def extract(readme):
    text = Path(readme).read_text(encoding="utf-8")
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
        raise Refused("the README does not contain exactly one quickstart section")
    unlisted = [tool for tool in TOOLS if f"`{tool}`" not in text.split(BEGIN)[0]]
    if unlisted:
        raise Refused(f"the README does not list these required tools before the quickstart: {', '.join(unlisted)}")
    part = text.split(BEGIN)[1].split(END)[0]
    blocks = re.findall(rf"(?ms)^{TICKS}(\w*)\n(.*?)^{TICKS}$", part)
    if not blocks:
        raise Refused("the quickstart section has no command block")
    for number, (language, body) in enumerate(blocks, 1):
        if language != "bash":
            raise Refused(f"quickstart block {number} is marked {language!r}, not bash")
        if not any(line.strip() and not line.lstrip().startswith("#") for line in body.splitlines()):
            raise Refused(f"quickstart block {number} is empty")
    return [body for _, body in blocks]


def session_script(blocks, shell):
    """The README's text, unchanged, between harness lines that only observe."""
    out = ["set -e"]
    if shell == "bash":
        # Name the command that failed, as the reader typed it.
        out += ["set -E", r"""trap 'printf "%s\n" "$BASH_COMMAND" >> "$QS_PROBE/failed"' ERR"""]
    for number, body in enumerate(blocks, 1):
        out += [f'printf "\\n@@block {number}@@\\n"', body.rstrip("\n")]
        if number == 1:
            out += [
                # The server runs in the background, so its failure does not stop the shell.
                'if ! kill -0 "$!" 2>/dev/null; then printf "background\\n" >> "$QS_PROBE/failed"; exit 97; fi',
            ]
        if number == len(blocks) - 1:
            out += [
                # Independent check while the server still runs: a second stock clone has the pushed commit.
                'printf "\\n@@probe@@\\n"',
                'git clone -q -c credential.helper= -c credential.helper="store --file $QS_HOME/fg-trial/git-credentials" '
                '"$(git -C "$QS_HOME/fg-trial/work" remote get-url origin)" "$QS_PROBE/clone"',
                'git -C "$QS_HOME/fg-trial/work" rev-parse HEAD > "$QS_PROBE/pushed"',
                # Without the promised branch the clone has no commit. judge() then names the push.
                'git -C "$QS_PROBE/clone" rev-parse HEAD > "$QS_PROBE/cloned" || :',
            ]
    out += [
        'printf "\\n@@end@@\\n"',
        'for p in /proc/[0-9]*; do case "$(/usr/bin/readlink "$p/exe" 2>/dev/null || :)" in */fg) '
        'printf "%s\\n" "$p" >> "$QS_PROBE/left";; esac; done',
    ]
    return "\n".join(out) + "\n"


def system_shell(name):
    """The distribution's shell, not a wrapper that a developer put first on PATH."""
    path = shutil.which(name, path="/usr/bin:/bin")
    if path is None:
        raise Refused(f"no {name} in /usr/bin or /bin")
    return path


def run_session(blocks, fg, git, work, shell, limit):
    work = Path(work).resolve()
    trial, probe, home, tools = (work / name for name in ("fg-trial", "probe", "home", "bin"))
    for directory in (work, trial, probe, home, tools):
        directory.mkdir(mode=0o700, parents=True)
    shutil.copy(fg, trial / "fg")
    (trial / "frankengit").symlink_to("fg")
    (tools / "frankengit").symlink_to(trial / "fg")
    for tool in TOOLS:
        (tools / tool).symlink_to(shutil.which(tool, path="/usr/bin:/bin"))
    (tools / "git").write_text(f'#!/bin/sh\nexec "{Path(git).resolve()}" "$@"\n')
    (tools / "git").chmod(0o755)
    script = work / "session.sh"
    script.write_text(session_script(blocks, shell))
    argv = [system_shell(shell), script]
    if not IN_ORACLE:
        argv = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--bind", work, work,
                "--unshare-net", "--unshare-pid", "--die-with-parent", *argv]
    env = {"HOME": home, "PATH": tools, "TERM": "dumb", "QS_PROBE": probe, "QS_HOME": work}
    bwrap = shutil.which("bwrap", path="/usr/bin:/bin")
    started = time.monotonic()
    process = subprocess.Popen([*map(str, argv)], executable=None if IN_ORACLE else bwrap, cwd=trial, env={k: str(v) for k, v in env.items()},
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        stdout, _ = process.communicate(timeout=limit)
    except subprocess.TimeoutExpired as error:
        block = int(re.findall(r"@@block (\d+)@@", (error.stdout or b"").decode("utf-8", "replace"))[-1])
        raise Refused(f"{shell}: block {block} did not finish within {limit} s: {'; '.join(commands(blocks[block - 1]))}") from error
    finally:
        # A session that failed early leaves its server behind. The successful path has already looked for leftovers.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
    seconds = round(time.monotonic() - started, 1)
    output = stdout.decode("utf-8", "replace")
    if process.returncode != 0:
        failed = probe / "failed"
        command = failed.read_text().splitlines()[0] if failed.exists() else ""
        if command == "background":
            command = next(line for line in commands(blocks[0]) if line.endswith("&"))
            output += "\n" + (trial / "server.log").read_text(errors="replace")[-400:]
        where = output.rsplit("@@block ", 1)[-1].split("@@")[0] if "@@block " in output else "?"
        raise Refused(f"{shell}: block {where} failed (exit {process.returncode}) at: {command or 'see output'}\n{mask(output, trial)[-600:]}")
    return output, seconds, trial, probe, home


def secrets(trial):
    found = set()
    for name in ("init.json", "claim.json", "git-credentials"):
        found |= set(re.findall(r"fg_(?:pat|setup)_\w+", (trial / name).read_text()))
    if len(found) != 2:
        raise Refused(f"expected one setup token and one access token, found {len(found)}")
    return found


def mask(text, trial):
    text = re.sub(r"fg_(pat|setup)_\w+", r"fg_\1_<hidden>", text).replace(str(trial), "$HERE")
    return re.sub(r"\b[0-9a-f]{32}\b", "<id>", text)


def field(path, name):
    match = re.search(rf'"{name}":"([^"]*)"', path.read_text())
    return match.group(1) if match else None


def printed(output, number):
    """What the reader saw below the commands of one block."""
    part = output.split(f"@@block {number}@@\n", 1)[1]
    return re.split(r"\n@@(?:block \d+|probe|end)@@\n", part, maxsplit=1)[0]


def judge(blocks, output, trial, probe, home, shell):
    """Every check compares a result, never only an exit code."""
    def need(condition, message):
        if not condition:
            raise Refused(f"{shell}: {message}")

    titles = re.findall(r'--title "([^"]+)"', "".join(blocks))
    need(len(titles) == 2 and titles[0] != titles[1], "the text must open an issue and then change its title")
    push = next((line for body in blocks for line in commands(body) if " push " in line), "no push command")
    need((probe / "pushed").read_text() == (probe / "cloned").read_text() != "", f"a second clone does not have the pushed commit, at: {push}")
    first, second = field(trial / "first.json", "tx_id"), field(trial / "second.json", "tx_id")
    need(first and first == second, "the repeated write did not return the first decision")
    need(field(trial / "outcome.json", "state") == "committed" and field(trial / "outcome.json", "tx_id") == first,
         "the outcome lookup does not name the committed write")
    # The text below blocks 3 and 4 says what the reader sees, so compare that too, not only the files.
    for number, promised in ((3, [first, first]), (4, ["committed"])):
        shows = [line for line in commands(blocks[number - 1]) if line.startswith("value ")]
        need(len(shows) == len(promised), f"block {number} must show {len(promised)} results, but has {len(shows)} such commands")
        seen = printed(output, number).split("\n")
        for index, (command, expected) in enumerate(zip(shows, promised, strict=True)):
            got = seen[index] if index < len(seen) else ""
            need(got == expected, f"the reader sees {got!r} instead of {expected!r}, at: {command}")
    past = [part for part in re.split(r"(?m)^(?=(?:issues|references) at )", output) if part.startswith(("issues at ", "references at "))]
    need(len(past) == 3, f"expected three reads of a position, saw {len(past)}")
    reads = [
        line
        for body in blocks
        for line in commands(body)
        if line.startswith(("frankengit at ", "./fg at "))
    ]
    need(len(reads) == 3, f"expected three `fg at` commands, saw {len(reads)}")
    need(f'"{titles[0]}"' in past[0] and titles[1] not in past[0], f"the past read does not show the old title alone, at: {reads[0]}")
    need(f'"{titles[1]}"' in past[1] and past[1].startswith("issues at latest"), f"the present read does not show the new title, at: {reads[1]}")
    need("(0 total)" in past[2].splitlines()[0], f"the first decision already shows a branch, at: {reads[2]}")
    log = (trial / "server.log").read_text(errors="replace")
    waits = [line for line in commands(blocks[0]) if "grep -q" in line]
    word = re.search(r"grep -q (\S+) server\.log", waits[0]) if waits else None
    need(word and word.group(1) in log, f"the server never prints the word that the reader waits for, at: {waits[0] if waits else 'no waiting command'}")
    need('"type":"smart_http_drained"' in log.strip().splitlines()[-1], "the server did not report a clean stop")
    need(not (probe / "left").exists(), "an fg process is still running")
    need(not any(home.iterdir()), "something was written to the home directory")
    for secret in secrets(trial):
        need(secret not in output and secret not in log, "a token appears in the output or in the server log")


def transcript(blocks, output, trial, fg, readme, commit, seconds):
    steps = []
    for number, body in enumerate(blocks, 1):
        steps.append({"commands": body.rstrip("\n"), "output": mask(printed(output, number), trial).strip("\n")})
    return {"schema": SCHEMA, "fg_sha256": digest(fg), "commit": commit, "readme_sha256": digest(readme), "seconds": seconds, "steps": steps}


def check(path, fg, readme):
    record = json.loads(Path(path).read_text())
    for name, expected in (("schema", SCHEMA), ("fg_sha256", digest(fg)), ("readme_sha256", digest(readme))):
        if record.get(name) != expected:
            raise Refused(f"transcript {name} does not match: {record.get(name)!r}")
    if [step["commands"] for step in record["steps"]] != [body.rstrip("\n") for body in extract(readme)]:
        raise Refused("transcript commands differ from the README")
    if re.search(r"fg_(?:pat|setup)_[0-9A-Za-z]", json.dumps(record)):
        raise Refused("transcript contains a token")


# One character changed in one command of each block. The refusal must name the changed command.
TYPOS = (
    ("block 1, server", "frankengit serve-http 127", "frankengit serve-htpp 127"),
    ("block 1, waiting", "grep -q listening", "grep -q listenimg"),
    ("block 2, push", "git -C work push origin", "git -C work pusj origin"),
    ("block 2, branch", "origin HEAD:refs/heads/main", "origin HEAD:refs/heads/maim"),
    ("block 3, repeated write", "  frankengit issue open", "  frankengit issue opem"),
    ("block 3, shown result", "value tx_id second.json", "value tx_ie second.json"),
    ("block 4, outcome", 'frankengit outcome "$ROOT"', 'frankengit outcme "$ROOT"'),
    ("block 4, shown state", "value state outcome.json", "value stata outcome.json"),
    ("block 5, past read", "decision:3 issues", "decision:4 issues"),
    ("block 6, stop", "touch stop", "touch stpo"),
)


def selftest(readme, fg, git, work, good, limit):
    """Yields (case, refused as required, detail)."""
    text, work = Path(readme).read_text(encoding="utf-8"), Path(work)
    work.mkdir(mode=0o700, parents=True)

    def swap(old, new):
        if text.count(old) != 1:
            raise Refused(f"the self-test expects this text once in the README: {old!r}")
        return text.replace(old, new)

    first = f"{TICKS}bash\n"
    begin = text.index(BEGIN)
    cases = [(name, swap(old, new), new.strip()) for name, old, new in TYPOS]
    cases += [
        ("a tool the README does not require", swap("touch stop\n", "awk 1 /dev/null\ntouch stop\n"), "awk 1 /dev/null"),
        ("begin marker missing", swap(BEGIN, ""), "exactly one quickstart section"),
        ("end marker missing", swap(END, ""), "exactly one quickstart section"),
        ("block without a command", text[:begin] + text[begin:].replace(first, f"{first}# nothing\n{TICKS}\n{first}", 1), "is empty"),
    ]

    def attempt(number, body, expected):
        copy = work / f"{number}.md"
        copy.write_text(body, encoding="utf-8")
        try:
            blocks = extract(copy)
            output, _, trial, probe, home = run_session(blocks, fg, git, work / str(number), "bash", limit)
            judge(blocks, output, trial, probe, home, "bash")
        except Refused as refusal:
            return expected in str(refusal), str(refusal)
        return False, "accepted"

    with ThreadPoolExecutor(1 if IN_ORACLE else 4) as pool:
        jobs = [(name, pool.submit(attempt, number, body, expected)) for number, (name, body, expected) in enumerate(cases)]
        for name, job in jobs:
            yield name, *job.result()

    record = json.loads(Path(good).read_text())
    planted = json.loads(json.dumps(record))
    planted["steps"][0]["output"] += "\nfg_pat_" + "0" * 16
    for name, changed, expected in (
        ("transcript from another fg", record | {"fg_sha256": "0" * 64}, "fg_sha256 does not match"),
        ("transcript of another README", record | {"readme_sha256": "0" * 64}, "readme_sha256 does not match"),
        ("transcript with a step removed", record | {"steps": record["steps"][:-1]}, "commands differ"),
        ("transcript with a planted token", planted, "contains a token"),
    ):
        copy = work / "transcript.json"
        copy.write_text(json.dumps(changed))
        try:
            check(copy, fg, readme)
            yield name, False, "accepted"
        except Refused as refusal:
            yield name, expected in str(refusal), str(refusal)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", choices=("run", "check", "selftest"))
    parser.add_argument("--readme", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--transcript", required=True)
    parser.add_argument("--git", default=shutil.which("git"))
    parser.add_argument("--work", help="new directory for this run")
    parser.add_argument("--shell", default="bash")
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    event = {"type": f"readme_quickstart_{args.mode}", "schema_version": 1, "shell": args.shell, "commit": args.commit, "fg_sha256": digest(args.fg)}
    try:
        if args.mode == "check":
            check(args.transcript, args.fg, args.readme)
        elif args.mode == "selftest":
            failed = 0
            for name, ok, detail in selftest(args.readme, args.fg, args.git, args.work, args.transcript, args.timeout):
                failed += not ok
                print(json.dumps({"type": "readme_quickstart_case", "case": name, "refused_as_required": ok, "detail": detail[:160]}))
            if failed:
                raise Refused(f"{failed} self-test cases were not refused as required")
        else:
            blocks = extract(args.readme)
            output, seconds, trial, probe, home = run_session(blocks, args.fg, args.git, args.work, args.shell, args.timeout)
            judge(blocks, output, trial, probe, home, args.shell)
            record = transcript(blocks, output, trial, args.fg, args.readme, args.commit, seconds)
            with open(args.transcript, "x", encoding="utf-8") as target:
                json.dump(record, target, indent=1)
            check(args.transcript, args.fg, args.readme)
            event |= {"blocks": len(blocks), "seconds": seconds}
        print(json.dumps(event | {"outcome": "pass"}))
        return 0
    except Refused as refusal:
        print(json.dumps(event | {"outcome": "refused", "reason": str(refusal)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
