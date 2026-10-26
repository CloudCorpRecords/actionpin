/**
 * Org-wide pin drift (fleet wave 2).
 *
 * actionpin audits one repo at a time, so the same action pinned to
 * different refs in different repos of one org (checkout v4 here, v3
 * there, a SHA in a third) is invisible: every repo can look fine on
 * its own while the org has no consistent pin policy. The org audit
 * treats each immediate subdirectory of a root as one repo, audits
 * each with the ordinary per-repo audit, and reports drift: an
 * action whose refs differ across repos, naming every ref and the
 * repos that use it. Drift is a report section, not a verdict
 * driver: the org verdict is the worst per-repo verdict, so an org
 * of fully pinned repos with different pinned SHAs still verdicts
 * PINNED while its drift is listed for a human to reconcile.
 * On the pre-change code this file fails: that is the red.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditOrg, renderOrgReport } from "../src/core.js";

const SHA_A = "a".repeat(40);

let root: string;
beforeEach(() => { root = mkdtempSync(join(tmpdir(), "actionpin-org-")); });
afterEach(() => { rmSync(root, { recursive: true, force: true }); });

function writeRepo(name: string, workflow: string): void {
  const wfDir = join(root, name, ".github", "workflows");
  mkdirSync(wfDir, { recursive: true });
  writeFileSync(join(wfDir, "ci.yml"), workflow, "utf8");
}

function ciWith(...uses: string[]): string {
  const steps = uses.map((u) => `      - uses: ${u}`).join("\n");
  return `name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n${steps}\n`;
}

describe("auditOrg", () => {
  it("reports pin drift across repos, naming each ref and its repos", () => {
    writeRepo("repo-a", ciWith("actions/checkout@v4", "actions/setup-node@v4"));
    writeRepo("repo-b", ciWith("actions/checkout@v3", `actions/setup-node@${SHA_A}`));
    writeRepo("repo-c", ciWith("actions/checkout@v4"));
    mkdirSync(join(root, "not-a-repo"), { recursive: true });

    const report = auditOrg(root);
    assert.equal(report.counts.repos, 3, JSON.stringify(report.repos));
    assert.deepEqual(report.repos.map((r) => r.name), ["repo-a", "repo-b", "repo-c"]);

    const checkout = report.drift.find((d) => d.action === "actions/checkout");
    assert.ok(checkout, JSON.stringify(report.drift));
    const byRef = new Map(checkout.refs.map((r) => [r.ref, r.repos]));
    assert.deepEqual(byRef.get("v4"), ["repo-a", "repo-c"]);
    assert.deepEqual(byRef.get("v3"), ["repo-b"]);

    const setupNode = report.drift.find((d) => d.action === "actions/setup-node");
    assert.ok(setupNode, JSON.stringify(report.drift));
    assert.deepEqual(setupNode.refs.map((r) => r.ref).sort(), [SHA_A, "v4"].sort());
    assert.equal(report.counts.driftedActions, 2);
  });

  it("an action used at one consistent ref everywhere is not drift", () => {
    writeRepo("repo-a", ciWith("actions/checkout@v4"));
    writeRepo("repo-b", ciWith("actions/checkout@v4", "actions/cache@v4"));
    const report = auditOrg(root);
    assert.equal(report.drift.length, 0, JSON.stringify(report.drift));
    assert.equal(report.counts.driftedActions, 0);
  });

  it("org verdict is the worst per-repo verdict", () => {
    writeRepo("repo-a", ciWith(`actions/checkout@${SHA_A}`));
    writeRepo("repo-b", ciWith("third-party/action@v1"));
    const report = auditOrg(root);
    assert.equal(report.verdict, "EXPOSED", JSON.stringify(report.repos));
  });

  it("rendered report has a drift section naming the action and both refs", () => {
    writeRepo("repo-a", ciWith("actions/checkout@v4"));
    writeRepo("repo-b", ciWith("actions/checkout@v3"));
    const text = renderOrgReport(auditOrg(root));
    assert.ok(/drift/i.test(text), text);
    assert.ok(text.includes("actions/checkout"), text);
    assert.ok(text.includes("v4") && text.includes("v3"), text);
    assert.ok(text.includes("repo-a") && text.includes("repo-b"), text);
  });

  it("an org root with no repo subdirectories carries the empty-estate note", () => {
    mkdirSync(join(root, "empty"), { recursive: true });
    const report = auditOrg(root);
    assert.equal(report.counts.repos, 0);
    assert.ok(report.note && /no repos/i.test(report.note), report.note);
  });

  it("a nonexistent org root is a usage error, like a nonexistent audit path", () => {
    assert.throws(() => auditOrg(join(root, "missing")), /Path does not exist/);
  });
});
