/** The checked-in recording is accepted, and each near-identical one that does not fit is refused by name. */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { quickstart, renderTrial, trial, type Transcript } from "./trial";

const root = resolve(import.meta.dir, "../..");
const read = (path: string) => readFileSync(join(root, path), "utf8");
const readme = read("README.md");
const released = read("web/trial/fg.sha256");
const recording = (): Transcript => JSON.parse(read("web/trial/transcript.json"));
const inHistory = (commit: string) => Bun.spawnSync(["git", "-C", root, "merge-base", "--is-ancestor", commit, "HEAD"]).exitCode === 0;
const swap = (text: string, old: string, now: string) => {
  expect(text.split(old).length).toBe(2);
  return text.replace(old, now);
};

test("every fact that the pages quote can still be read from this repository", async () => {
  // A build stops at the first one that is gone. Without this test only a build would show it.
  const { evidence, quickstartSteps } = await import("./data");
  expect(evidence.mirror.objects).toBe("45,661");
  expect(quickstartSteps).toHaveLength(6);
});

describe("the recorded trial", () => {
  test("fits the README, the checksum and this history", () => {
    const steps = trial(recording(), readme, released, inHistory);
    expect(steps.map((s) => s.commands)).toEqual(quickstart(readme).map((s) => s.commands));
    expect(steps).toHaveLength(6);
    expect(steps[2]!.intro).toStartWith("The second call repeats the first one exactly");
    expect(steps[2]!.after).toBe("Both lines show the same transaction. There is one issue.");
    const [first, second] = steps[2]!.output.split("\n");
    expect(first).toBe(second!);
    expect(steps[3]!.output).toBe("committed");
  });

  test("shows every command and every output, escaped", () => {
    const record = recording();
    const html = renderTrial(trial(record, readme, released, inHistory), record, "https://example.test/commit");
    const text = html.replace(/<[^>]+>/g, "").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&amp;", "&");
    for (const step of record.steps) {
      expect(text).toContain(step.commands);
      expect(text).toContain(step.output);
    }
    expect(html).toContain(`https://example.test/commit/${record.commit}`);
  });

  const refused: [name: string, why: string, change: (r: Transcript) => Transcript][] = [
    ["another fg", "not by 07ad", (r) => ({ ...r, fg_sha256: "0".repeat(64) })],
    ["a revision outside this history", "is not in this history", (r) => ({ ...r, commit: "0".repeat(40) })],
    ["no revision", "is not in this history", (r) => ({ ...r, commit: "unknown" })],
    ["another schema", "unknown schema", (r) => ({ ...r, schema: "frankengit.readme_quickstart.v2" })],
    ["a missing step", "has 5 steps and the README 6", (r) => ({ ...r, steps: r.steps.slice(0, -1) })],
    ["one changed command", "step 6 differ", (r) => ({ ...r, steps: r.steps.map((s, i) => (i === 5 ? { ...s, commands: s.commands.replace("stop", "stpo") } : s)) })],
    ["an access token", "contains a token", (r) => ({ ...r, steps: r.steps.map((s, i) => (i === 0 ? { ...s, output: `${s.output}\nfg_pat_${"0".repeat(16)}` } : s)) })],
  ];
  for (const [name, why, change] of refused) {
    test(`refuses ${name}`, () => {
      expect(() => trial(change(recording()), readme, released, inHistory)).toThrow(why.replace("07ad", released.slice(0, 4)));
    });
  }

  test("refuses a README whose commands have changed since", () => {
    const changed = swap(readme, "decision:1 refs", "decision:2 refs");
    expect(() => trial(recording(), changed, released, inHistory)).toThrow("step 5 differ");
  });

  test("refuses a README without the section, or with a wrong step number", () => {
    expect(() => quickstart(swap(readme, "<!-- quickstart:end -->", ""))).toThrow("no quickstart section");
    expect(() => quickstart(swap(readme, "**4. Ask", "**5. Ask"))).toThrow("block 4 has the number 5");
  });

  test("refuses a checksum file without one checksum", () => {
    expect(() => trial(recording(), readme, "", inHistory)).toThrow("does not hold one checksum");
  });
});
