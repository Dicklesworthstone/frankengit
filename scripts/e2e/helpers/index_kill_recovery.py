#!/usr/bin/env python3
"""A server that ends while it publishes a search index must not lose that index (frankengit-rjvzc).

Eight stores, half of them SHA-1 and half SHA-256. Each round pushes a commit,
ends the server at a random moment while it brings both indexes up to date,
starts it again and expects both to answer for the new commit. The server is
killed with SIGKILL and stopped in the ordinary way in turn.

The end can fall between recording an index candidate and publishing it, or
between publishing it and noting that. The rounds go on until kills have done
both, stops have done the first, and --kills and --stops are reached, at most
until --most-kills.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import random
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

_SPEC = importlib.util.spec_from_file_location(
    "index_maintenance_outage", Path(__file__).resolve().with_name("index_maintenance_outage.py")
)
assert _SPEC is not None and _SPEC.loader is not None
outage = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(outage)

STORES = 8
CLEARED, RECOVERED = "unpublished_candidate_cleared", "recovered"
KILL, STOP = "kill", "stop"


class Tally:
    """What all stores have seen together; it decides when the rounds end."""

    def __init__(self, kills: int, stops: int, most: int) -> None:
        self.wanted, self.most, self.lock = {KILL: kills, STOP: stops}, most, threading.Lock()
        self.ends = {KILL: 0, STOP: 0}
        self.seen = {(end, state): 0 for end in self.ends for state in (CLEARED, RECOVERED)}

    def add(self, end: str, states: list[str]) -> None:
        with self.lock:
            self.ends[end] += 1
            for state in (CLEARED, RECOVERED):
                self.seen[end, state] += states.count(state)

    def reached(self) -> dict[str, bool]:
        """What the rounds must have shown. A recovery after a stop is counted, not demanded."""
        return {
            "enough kills": self.ends[KILL] >= self.wanted[KILL],
            "enough ordinary stops": self.ends[STOP] >= self.wanted[STOP],
            "a published candidate was recovered after a kill": self.seen[KILL, RECOVERED] > 0,
            "an unpublished candidate was cleared after a kill": self.seen[KILL, CLEARED] > 0,
            "an unpublished candidate was cleared after a stop": self.seen[STOP, CLEARED] > 0,
        }

    def enough(self) -> bool:
        with self.lock:
            return self.ends[KILL] >= self.most or all(self.reached().values())


def events(log: Path) -> list[dict[str, Any]]:
    """The maintenance events of one server process. A kill can cut the last line."""
    found = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith('{"type":"index_maintenance"'):
            try:
                found.append(json.loads(line))
            except ValueError:
                pass
    return found


def catch_up(case: outage.Case, service: outage.Http, word: str, commit: str) -> str | None:
    """Wait until both indexes answer for the commit; name the one that does not."""
    begun = time.monotonic()
    for profile in outage.PROFILES:
        while not service.query(profile, word, commit)[0]:
            if time.monotonic() - begun > case.args.patience or not service.process.running():
                states = [e["state"] for e in events(service.process.log) if e["index_kind"] == profile]
                return f"{profile} after {time.monotonic() - begun:.0f} s: {len(states)} events, last {states[-3:]}"
            time.sleep(0.02)
    return None


def history(case: outage.Case, profile: str) -> tuple[list[int], dict[int, set[str]]]:
    """The generation numbers that the servers reported, in order, and their identities."""
    numbers, tokens = [], {}
    for start in range(1, case.started + 1):
        for event in events(case.root / f"stderr-{start}.log"):
            if event["index_kind"] == profile and "index_number" in event:
                numbers.append(event["index_number"])
                tokens.setdefault(event["index_number"], set()).add(event["index_token"])
    return numbers, tokens


def one_store(args: argparse.Namespace, number: int, tally: Tally) -> dict[str, Any]:
    begun = time.monotonic()
    fmt = "sha1" if number % 2 else "sha256"
    row: dict[str, Any] = {"store": number, "object_format": fmt, "kills": 0, "stops": 0}
    checks: list[dict[str, Any]] = []
    chance = random.Random(f"{args.seed}-{number}")
    try:
        args = argparse.Namespace(**vars(args) | {"work": args.work / str(number)})
        case = outage.Case(args, "http", "end", fmt)
        checks = case.checks
        service = outage.Http(case, "init")
        words, unclean = [], []
        stuck, rounds = None, 0
        while stuck is None:
            word, commit = case.push(service.url)
            words.append(word)
            pushed = time.monotonic()
            if rounds % 6 == 0:
                # How long this computer needs. The moments of the next ends lie within it.
                stuck = catch_up(case, service, word, commit)
                needed = time.monotonic() - pushed
                if stuck is not None or tally.enough():
                    break
                word, commit = case.push(service.url)
                words.append(word)
            time.sleep(chance.uniform(0.0, 1.1 * needed))
            end = (KILL, STOP)[(number // 2 + rounds) % 2]
            if end == KILL:
                service.process.child.send_signal(signal.SIGKILL)
                service.process.child.wait()
            else:
                code = service.stop()
                if code != 0:
                    unclean.append((rounds, code, service.process.said()))
            rounds += 1
            row[f"{end}s"] += 1
            service = outage.Http(case, "resume")
            stuck = catch_up(case, service, word, commit)
            if stuck is not None:
                stuck = f"after a {end}: {stuck}"
            tally.add(end, [event["state"] for event in events(service.process.log)])
        case.check("every index becomes current again after every end", stuck is None, stuck or "")
        case.check("every ordinary stop ends cleanly", not unclean, unclean[:2])
        for profile in outage.PROFILES:
            if stuck is None:
                lost = [w for w in words if not service.query(profile, w, commit)[0]]
                case.check(f"{profile}: the last index contains every pushed file", not lost, lost)
            numbers, tokens = history(case, profile)
            case.check(f"{profile}: no published generation is lost", numbers == sorted(numbers), numbers)
            twice = {n: sorted(t) for n, t in tokens.items() if len(t) > 1}
            case.check(f"{profile}: every generation number has one identity", not twice, twice)
            row[f"{profile}_generations"] = max(numbers, default=0)
        case.check("the server ends cleanly", service.stop() == 0, service.process.said())
    except Exception as error:  # noqa: BLE001 - every failure belongs in the receipt.
        checks.append({"check": "the store ran to its end", "held": False, "detail": repr(error)[-600:]})
    row["checks"] = checks
    row["ok"] = bool(checks) and all(check["held"] for check in checks)
    row["seconds"] = round(time.monotonic() - begun, 1)
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--kills", type=int, default=200)
    parser.add_argument("--stops", type=int, default=200)
    parser.add_argument("--most-kills", type=int, default=800)
    parser.add_argument("--patience", type=float, default=45.0, help="seconds for an index to catch up")
    parser.add_argument("--seed", default="rjvzc")
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args()
    args.fg = args.fg.resolve(strict=True)
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    tally = Tally(args.kills, args.stops, args.most_kills)
    with ThreadPoolExecutor(STORES) as pool, args.ndjson.open("w", encoding="utf-8") as log:
        rows = list(pool.map(lambda number: one_store(args, number, tally), range(STORES)))
        for row in rows:
            print(json.dumps(row, sort_keys=True), file=log)
            print("ok  " if row["ok"] else "FAIL", "store", row["store"], row["object_format"],
                  row["kills"], "kills", row["stops"], "stops", row["seconds"], "s")
            for check in row["checks"]:
                if not check["held"]:
                    print(f"     {check['check']}: {check['detail']}", flush=True)
    reached = tally.reached()
    for what, held in reached.items():
        if not held:
            print("FAIL", what, "- not reached")
    summary = {
        "schema": "frankengit-index-kill-recovery-v1", "stores": len(rows), "seed": args.seed,
        "kills": tally.ends[KILL], "stops": tally.ends[STOP],
        **{f"{state}_after_{end}": count for (end, state), count in tally.seen.items()},
        "failed": sum(not row["ok"] for row in rows),
        "ok": all(row["ok"] for row in rows) and all(reached.values()),
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
