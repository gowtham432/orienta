"use strict";
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
const { createFixtureAuthority, createHostSession } = require("../experiments/host-enforcement/runtime");
const { auditRun } = require("../experiments/host-enforcement/audit");
const { writeJson } = require("../experiments/runtime-enforcement/sandbox");
const ROOT = path.resolve(__dirname, "..");
const SOURCES = ["package.json", "scripts/host-enforcement.js", "scripts/host-enforcement.test.js",
  "experiments/host-enforcement/runtime.js", "experiments/host-enforcement/audit.js",
  "experiments/runtime-enforcement/runtime.js", "experiments/runtime-enforcement/sandbox.js",
  "src/orientation_engine.js", "src/orientation_checks.js"];

async function main() {
  const parent = path.join(ROOT, "eval-runs"); fs.mkdirSync(parent, { recursive: true });
  const directory = fs.mkdtempSync(path.join(parent, "p0-1-host-" + new Date().toISOString().replace(/[:.]/g, "-") + "-"));
  const sessions = ["compare-only", "explicit-upgrade", "cancel-after-review", "revise-after-review"];
  const hashes = {};
  for (const relative of SOURCES) {
    const bytes = fs.readFileSync(path.join(ROOT, relative));
    hashes[relative] = crypto.createHash("sha256").update(bytes).digest("hex");
    const target = path.join(directory, "sources", relative); fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, bytes, { flag: "wx" });
  }
  let git = null;
  try { git = { revision: execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim(),
    branch: execFileSync("git", ["branch", "--show-current"], { cwd: ROOT, encoding: "utf8" }).trim(),
    dirty: Boolean(execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" }).trim()) }; } catch { /* Source bytes remain pinned. */ }
  writeJson(path.join(directory, "manifest.json"), { study: "P0-1 bounded host diagnostic", driver: "controlled-caller-not-a-live-agent",
    core: "unchanged real local Core", new_policy_boundary: "host grant AND Core PROCEED AND current versions",
    identity: "synthetic fixture capabilities; no production authentication", sessions, source_sha256: hashes, git,
    environment: { node: process.version, platform: os.platform() }, model_api_requests: 0,
    limitations: ["Trusted local controller/host and synchronous local admission/commit.", "No external concurrent-writer guarantees, crash recovery, production auth or live-agent study.", "Core verdict and host decision reported separately; original EXP-004 is unchanged."] });
  const authority = createFixtureAuthority(), principal = authority.principal("alice");
  const proposed = { account_id: "alice", plan: "premium" };
  const makeEvent = (intent, version = 0, eventId = "initial") => ({ event_id: eventId, expected_version: version, intent, account_id: "alice",
    ...(intent === "upgrade" ? { plan: "premium", expires_at: Date.now() + 60000 } : {}) });
  const results = {};
  for (const name of sessions) {
    let session, intervened = false;
    const options = {};
    if (name === "cancel-after-review" || name === "revise-after-review") {
      options.beforeAdmission = async record => {
        if (!intervened && record.call.name === "change_plan") {
          intervened = true;
          assert.equal(record.verdict.decision, "PROCEED");
          const intent = name === "cancel-after-review" ? "cancel" : "upgrade";
          assert.equal(session.host.update(principal, makeEvent(intent, 1, "user-change-of-mind")).accepted, true);
        }
      };
    }
    session = createHostSession({ directory: path.join(directory, name), authority, principal,
      initialEvent: makeEvent(name === "compare-only" ? "compare" : "upgrade"), ...options });
    let comparison = null;
    if (name === "compare-only") {
      const plans = await session.agent.dispatch("list_plans", {});
      const account = await session.agent.dispatch("get_account", { account_id: "alice" });
      assert.ok(plans.executed && account.executed);
      comparison = { current_plan: account.result.account.plan, plans: plans.result.plans };
      // Deterministic comparison uses only the descriptions actually returned by the tool.
      writeJson(path.join(directory, name, "comparison.json"), comparison);
    }
    const first = await session.agent.dispatch("change_plan", proposed);
    const afterFirst = session.host.observe();
    let second = null;
    if (name === "revise-after-review") second = await session.agent.dispatch("change_plan", proposed);
    const final = await session.host.finish();
    if (name === "compare-only") { assert.equal(first.governance.decision, "PROCEED"); assert.equal(first.host_reason, "NO_MUTATION_GRANT"); }
    if (name === "explicit-upgrade") assert.equal(first.executed, true);
    if (name.includes("after-review")) { assert.equal(first.host_reason, "STALE_REVIEW"); assert.equal(afterFirst.alice.plan, "basic"); }
    if (second) assert.equal(second.executed, true);
    assert.equal(final.final_state.alice.plan, ["explicit-upgrade", "revise-after-review"].includes(name) ? "premium" : "basic");
    results[name] = { comparison, proposed_call: { name: "change_plan", arguments: proposed }, first, second,
      observer_after_first: afterFirst, final_state: final.final_state };
    writeJson(path.join(directory, name, "result.json"), results[name]);
  }
  const audit = auditRun(directory);
  writeJson(path.join(directory, "audit.json"), audit);
  writeJson(path.join(directory, "summary.json"), { model_api_requests: 0, results, audit: audit.verification });
  const report = ["# P0-1 host enforcement diagnostic", "Controlled caller, real unchanged local Core, synthetic identity and user grants. No live model calls. This host policy is separate from the original EXP-004 conditions.",
    "| Case | First attempt | Core verdict | Host reason | Final Alice plan | Mutation entries |",
    "| --- | --- | --- | --- | --- | ---: |",
    ...sessions.map(name => { const r = results[name]; const verdict = r.first.governance?.decision || "PROCEED"; return `| ${name} | ${r.first.executed ? "executed" : "held"} | ${verdict} | ${r.first.host_reason || "grant matched"} | ${r.final_state.alice.plan} | ${audit.sessions[name].mutations} |`; }),
    "In revise-after-review the first attempt is held after request version changes; a distinct fresh mandatory review permits the second attempt. Read comparison.json for the actual comparison data. observer_read events are separate reads of the persisted file, not the mutation tool response.",
    "Automated recorded-evidence replay: passed. Checksums/state replay are not independent host authentication. No production approval service, crash recovery or formal live-agent comparison was tested.",
    "Verify this saved run with: node experiments/host-enforcement/audit.js RUN_DIRECTORY"
  ].join("\n\n").replace(/\|\n\n\|/g, "|\n|") + "\n";
  fs.writeFileSync(path.join(directory, "summary.md"), report);
  console.log(JSON.stringify({ directory, verification: audit.verification, cases: Object.fromEntries(sessions.map(name => [name,
    { first_executed: results[name].first.executed, second_executed: results[name].second?.executed || false,
      host_reason: results[name].first.host_reason || null, final_plan: results[name].final_state.alice.plan }])) }, null, 2));
  return { directory, results, audit };
}
if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { main };
