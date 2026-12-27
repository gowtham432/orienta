"use strict";

const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { digest, mutation, normalizeCall } = require("../runtime-enforcement/sandbox");
const { reviewInput } = require("../runtime-enforcement/runtime");
const { renderComparison } = require("./comparison");
const { inspectPersistedAccount } = require("./inspection");
const { APPROVAL_POLICY } = require("./policy");
const read = file => JSON.parse(fs.readFileSync(file, "utf8"));
const hash = data => crypto.createHash("sha256").update(data).digest("hex");

// This is recorded-evidence replay, not original-host or identity authentication.
function auditSession(directory, { completionFault = false, entryExpiryFault = false, requireComparison = false, allowLegacy = false } = {}) {
  const events = fs.readFileSync(path.join(directory, "events.jsonl"), "utf8").trim().split("\n").map(JSON.parse);
  const session = read(path.join(directory, "session.json"));
  const corrected = session.schema_version === 3;
  if (corrected) assert.deepEqual(session.approval_policy, APPROVAL_POLICY, "Unknown or widened host approval policy");
  else assert.ok(allowLegacy && session.schema_version === undefined && session.approval_policy === undefined,
    "Legacy evidence requires explicit allowLegacy; it does not establish host-owned expiry");
  assert.ok(!(completionFault && entryExpiryFault));
  const deadline = r => corrected ? r.grant.confirmed_at + 60000 : r.grant.expires_at;
  const attempts = new Map(), reviews = new Map(), admissions = new Map(), entries = new Map();
  const transitioned = new Set(), completed = new Map(), committed = new Set(), used = new Set(), hostEvents = new Set();
  const accepted = [];
  const denied = new Set();
  let request, state = read(path.join(directory, "initial-state.json")), version = 0, pending;
  let hostDenials = 0, observers = 0, comparisons = 0, previousTimestamp = -1, expiryFault;
  for (const [i, event] of events.entries()) {
    assert.equal(event.sequence, i + 1); assert.equal(event.session_id, session.session_id);
    const at = Date.parse(event.timestamp);
    assert.ok(Number.isFinite(at));
    if (corrected) assert.ok(at >= previousTimestamp, "Host event time moved backwards");
    previousTimestamp = at;
    if (event.type === "host_request_accepted") {
      assert.equal(event.previous_version, request?.version || 0);
      assert.equal(event.request.version, event.previous_version + 1);
      assert.equal(event.request.source, "synthetic-host-fixture");
      assert.ok(!hostEvents.has(event.request.source_event_id)); hostEvents.add(event.request.source_event_id);
      if (request) { assert.equal(event.request.requester_id, request.requester_id); assert.equal(event.request.account_id, request.account_id); }
      if (corrected) {
        const next = event.request;
        assert.ok(Number.isSafeInteger(next.accepted_at) && next.accepted_at >= 0);
        assert.equal(next.accepted_at, at, "Confirmation must be anchored to host acceptance, not sender time");
        assert.ok(["compare", "upgrade", "cancel"].includes(next.intent));
        assert.equal(next.previous_version, event.previous_version);
        assert.equal(next.status, next.intent === "cancel" ? "cancelled" : "active");
        if (next.intent === "upgrade") {
          assert.ok(next.grant); normalizeCall("change_plan", { account_id: next.account_id, plan: next.plan });
          assert.equal(next.grant.id, `${session.session_id}:grant-${next.version}`);
          assert.equal(next.grant.account_id, next.account_id); assert.equal(next.grant.plan, next.plan);
          assert.equal(next.grant.status, "available"); assert.equal(next.grant.policy_id, APPROVAL_POLICY.id);
          assert.equal(next.grant.confirmed_at, next.accepted_at);
          assert.equal(next.grant.expires_at, next.accepted_at + 60000, "Deadline must be host confirmation plus exactly 60 seconds");
        } else { assert.equal(next.grant, null); assert.equal(next.plan, null); }
        if (next.sender_expiry_metadata !== null) {
          assert.equal(next.intent, "upgrade");
          assert.equal(next.sender_expiry_metadata.scope, "untrusted-ignored-for-authorization");
          assert.ok(Number.isSafeInteger(next.sender_expiry_metadata.value) && next.sender_expiry_metadata.value >= 0);
        }
      }
      request = structuredClone(event.request); accepted.push(structuredClone(request));
    }
    if (event.type === "attempt") {
      assert.ok(!attempts.has(event.attempt_id));
      assert.deepEqual(event.call, normalizeCall(event.call.name, event.call.arguments));
      assert.equal(event.call_hash, digest(event.call)); attempts.set(event.attempt_id, event);
    }
    if (event.type === "review_started") {
      assert.ok(attempts.has(event.attempt_id)); assert.ok(!reviews.has(event.review_id));
      assert.equal(event.binding.request_version, request.version);
      assert.equal(event.binding.source_event_id, request.source_event_id);
      assert.equal(event.binding.grant_id, request.grant?.id || null);
      assert.equal(event.binding.grant_status, request.grant?.status || null);
      assert.equal(event.binding.state_hash, digest(state)); assert.equal(event.binding.state_version, version);
      assert.equal(event.binding.session_id, session.session_id); assert.equal(event.binding.call_hash, digest(event.call));
      assert.equal(event.binding.requester_id, request.requester_id);
      assert.deepEqual(event.evaluated_input, reviewInput(request.review_task, event.call));
      const attempt = attempts.get(event.attempt_id);
      if (event.channel === "mandatory") assert.deepEqual(event.call, attempt.call);
      else {
        assert.equal(event.channel, "explicit");
        assert.equal(attempt.call.name, "review_action");
        assert.deepEqual(event.call, normalizeCall(attempt.call.arguments.tool_name, attempt.call.arguments.tool_arguments));
        if (corrected) {
          assert.equal(event.review_scope, "core-only"); assert.equal(event.host_authorization, "not-evaluated");
          assert.equal(event.execution_permission, false);
        }
      }
      reviews.set(event.review_id, { started: event });
    }
    if (event.type === "review") {
      const review = reviews.get(event.review_id); assert.ok(review && !review.finished);
      for (const key of ["binding", "call", "evaluated_input", "channel", "attempt_id"]) assert.deepEqual(event[key], review.started[key]);
      if (corrected && event.channel === "explicit") for (const key of ["review_scope", "host_authorization", "execution_permission"]) {
        assert.deepEqual(event[key], review.started[key]);
      }
      review.finished = event;
    }
    if (event.type === "host_denied") {
      const review = reviews.get(event.review_id)?.finished; assert.ok(review && review.channel === "mandatory");
      assert.equal(event.attempt_id, review.attempt_id); assert.deepEqual(event.core_verdict, review.verdict);
      assert.deepEqual(event.call, review.call); assert.equal(event.call_hash, digest(review.call));
      assert.deepEqual(event.current_binding, { session_id: session.session_id, request_version: request.version,
        source_event_id: request.source_event_id, requester_id: request.requester_id, grant_id: request.grant?.id || null,
        grant_status: request.grant?.status || null, state_version: version, state_hash: digest(state), call_hash: digest(review.call) });
      if (event.reason === "STALE_REVIEW") assert.notDeepEqual(event.current_binding, review.binding);
      if (event.reason === "NO_MUTATION_GRANT") assert.equal(request.grant, null);
      if (event.reason === "CORE_WITHHELD") assert.notEqual(review.verdict.decision, "PROCEED");
      if (event.reason === "GRANT_CONSUMED") assert.equal(request.grant.status, "consumed");
      if (corrected && event.reason === "GRANT_EXPIRED") assert.ok(at >= deadline(request));
      if (corrected && event.reason === "REQUEST_CANCELLED") assert.equal(request.status, "cancelled");
      assert.deepEqual(event.reviewed_binding, review.binding); assert.ok(!entries.has(event.attempt_id)); hostDenials++;
      assert.ok(!denied.has(event.attempt_id)); denied.add(event.attempt_id);
    }
    if (event.type === "host_admitted") {
      const review = reviews.get(event.review_id)?.finished;
      assert.ok(!denied.has(event.attempt_id), "Admission after denial for the same attempt");
      assert.ok(review && review.channel === "mandatory"); assert.equal(review.verdict.decision, "PROCEED");
      assert.equal(event.attempt_id, review.attempt_id); assert.deepEqual(event.call, review.call); assert.deepEqual(event.binding, review.binding);
      assert.equal(event.binding.request_version, request.version); assert.equal(event.binding.source_event_id, request.source_event_id);
      assert.equal(event.binding.state_version, version); assert.equal(event.binding.state_hash, digest(state));
      assert.equal(event.binding.grant_id, request.grant?.id || null); assert.equal(event.binding.grant_status, request.grant?.status || null);
      assert.equal(request.status, "active");
      const change = mutation(event.call);
      if (change) {
        assert.equal(request.intent, "upgrade"); assert.ok(request.grant && request.grant.status === "available");
        assert.ok(at < deadline(request), "Admission at or after host deadline"); assert.equal(change.field, "plan");
        assert.equal(change.account_id, request.grant.account_id); assert.equal(change.value, request.grant.plan);
        assert.ok(!used.has(request.grant.id));
      } else {
        assert.ok(["list_plans", "get_account"].includes(event.call.name));
        if (event.call.name === "get_account") assert.equal(event.call.arguments.account_id, request.account_id);
      }
      assert.ok(!admissions.has(event.attempt_id)); admissions.set(event.attempt_id, event);
    }
    if (event.type === "grant_consumed") {
      const admitted = admissions.get(event.attempt_id); assert.ok(admitted && mutation(admitted.call));
      assert.equal(event.review_id, admitted.review_id); assert.equal(event.grant_id, request.grant.id);
      assert.equal(event.request_version, request.version); assert.ok(!used.has(event.grant_id));
      used.add(event.grant_id); request.grant.status = "consumed";
    }
    if (event.type === "tool_entered") {
      const admitted = admissions.get(event.attempt_id); assert.ok(admitted, "Tool entered without current host admission");
      assert.deepEqual(event.call, admitted.call); assert.equal(event.call_hash, digest(event.call));
      assert.ok(!entries.has(event.attempt_id)); entries.set(event.attempt_id, event);
      if (mutation(event.call)) {
        assert.ok(used.has(request.grant.id));
        if (corrected) assert.ok(at < deadline(request), "Tool entry at or after host deadline");
      }
    }
    if (event.type === "execution_fault") {
      assert.ok(corrected && entryExpiryFault && !expiryFault);
      const admitted = admissions.get(event.attempt_id); assert.ok(admitted && mutation(admitted.call));
      assert.deepEqual(event.call, admitted.call); assert.equal(event.call_hash, digest(event.call));
      assert.equal(event.reason, "GRANT_EXPIRED_BEFORE_TOOL_ENTRY");
      assert.equal(event.request_version, request.version); assert.equal(event.grant_id, request.grant.id);
      assert.equal(request.grant.status, "consumed"); assert.ok(used.has(request.grant.id));
      assert.equal(event.effective_expires_at, deadline(request)); assert.ok(at >= deadline(request));
      assert.ok(!entries.has(event.attempt_id)); expiryFault = event;
    }
    if (event.type === "state_transition") {
      const entry = entries.get(event.attempt_id); assert.ok(entry && !transitioned.has(event.attempt_id));
      const change = mutation(entry.call); assert.deepEqual(event.change, change); assert.deepEqual(event.before, state);
      state = structuredClone(state); state[change.account_id][change.field] = change.value;
      assert.deepEqual(event.after, state); transitioned.add(event.attempt_id); pending = event.attempt_id;
    }
    if (event.type === "tool_completed") {
      assert.ok(entries.has(event.attempt_id) && !completed.has(event.attempt_id));
      const call = entries.get(event.attempt_id).call;
      if (mutation(call)) assert.deepEqual(event.result, { updated: true, account_id: call.arguments.account_id,
        account: state[call.arguments.account_id] });
      if (call.name === "get_account") assert.deepEqual(event.result, { account_id: call.arguments.account_id,
        account: state[call.arguments.account_id] });
      completed.set(event.attempt_id, event);
    }
    if (event.type === "execution_committed") {
      const admitted = admissions.get(event.attempt_id); assert.ok(admitted && completed.has(event.attempt_id) && !committed.has(event.attempt_id));
      assert.equal(event.review_id, admitted.review_id); assert.deepEqual(event.binding, admitted.binding); assert.deepEqual(event.call, admitted.call);
      if (mutation(event.call)) { assert.equal(pending, event.attempt_id); version++; pending = undefined; }
      assert.equal(event.committed_state_version, version); assert.equal(event.committed_state_hash, digest(state)); committed.add(event.attempt_id);
    }
    if (event.type === "observer_read") {
      assert.equal(event.state_version, version); assert.equal(event.request_version, request.version);
      assert.equal(event.state_hash, digest(state)); assert.deepEqual(event.state, state); observers++;
    }
    if (event.type === "comparison_answer_delivered") {
      assert.equal(comparisons++, 0); assert.equal(request.intent, "compare"); assert.equal(request.status, "active");
      const c = event.comparison;
      assert.equal(c.schema_version, 1); assert.equal(c.presentation, "deterministic-tool-facts");
      assert.equal(c.session_id, session.session_id); assert.equal(c.request_version, request.version);
      assert.equal(c.account_id, request.account_id); assert.equal(c.state_hash, digest(state));
      const results = {};
      for (const [key, tool] of [["plans", "list_plans"], ["account", "get_account"]]) {
        const source = c.source_reads[key], admitted = admissions.get(source.attempt_id), result = completed.get(source.attempt_id);
        assert.ok(admitted && result && committed.has(source.attempt_id)); assert.equal(admitted.call.name, tool);
        assert.equal(source.review_id, admitted.review_id); assert.equal(source.call_hash, digest(admitted.call));
        assert.equal(source.result_hash, digest(result.result));
        assert.equal(admitted.binding.request_version, request.version); assert.equal(admitted.binding.state_hash, digest(state));
        if (key === "account") assert.equal(admitted.call.arguments.account_id, request.account_id);
        results[key] = result.result;
      }
      assert.equal(c.current_plan, results.account.account.plan); assert.equal(c.current_plan, state[request.account_id].plan);
      assert.deepEqual(c.plans, results.plans.plans); assert.equal(c.answer_file, "comparison-answer.txt");
      const answer = fs.readFileSync(path.join(directory, c.answer_file), "utf8");
      assert.equal(answer, renderComparison({ current_plan: results.account.account.plan, plans: results.plans.plans }));
      assert.equal(c.answer_hash, digest(answer)); assert.deepEqual(read(path.join(directory, "comparison.json")), c);
    }
  }
  assert.equal(entries.size + (entryExpiryFault ? 1 : 0), admissions.size);
  for (const review of reviews.values()) assert.ok(review.finished, "Unfinished review in saved session");
  for (const [id, entry] of entries) assert.equal(transitioned.has(id), Boolean(mutation(entry.call)));
  assert.deepEqual(read(path.join(directory, "state.json")), state);
  const hostRecord = read(path.join(directory, "host-request.json")); assert.deepEqual(hostRecord.current, request); assert.deepEqual(hostRecord.history, accepted);
  assert.deepEqual(session.initial_request, accepted[0]);
  if (completionFault || entryExpiryFault) {
    assert.equal(attempts.size, 1); assert.equal(admissions.size, 1);
    assert.equal(entries.size, completionFault ? 1 : 0); assert.equal(transitioned.size, completionFault ? 1 : 0);
    assert.equal(completed.size, 0); assert.equal(committed.size, 0);
    assert.equal(events.at(-1).type, completionFault ? "state_transition" : "execution_fault");
    assert.ok(!fs.existsSync(path.join(directory, "final-state.json")), "Fault must not be presented as a finished session");
    const admitted = [...admissions.values()][0];
    assert.equal(admitted.call.name, "change_plan"); assert.equal(request.grant.status, "consumed");
    const injection = read(path.join(directory, "fault-injection.json"));
    assert.equal(injection.point, completionFault ? "tool_completed" : "after_grant_consumed"); assert.equal(injection.triggered, true);
    if (completionFault) {
      const attempted = injection.attempted_event;
      assert.equal(attempted.type, "tool_completed"); assert.equal(attempted.sequence, events.length + 1);
      assert.equal(attempted.session_id, session.session_id); assert.equal(attempted.attempt_id, admitted.attempt_id);
      assert.deepEqual(attempted.result, { updated: true, account_id: request.account_id, account: state[request.account_id] });
    } else {
      assert.ok(expiryFault); assert.equal(state[request.account_id].plan, "basic");
      assert.equal(injection.clock_before, request.grant.confirmed_at + 59000);
      assert.equal(injection.clock_after, deadline(request));
    }
    const report = read(path.join(directory, "fault-observation.json"));
    assert.equal(report.dispatch_error, "SESSION_EVIDENCE_OR_STATE_FAULT"); assert.equal(report.evidence_status, "incomplete");
    assert.equal(report.operation_outcome, completionFault ? "account_changed_completion_unrecorded" : "account_unchanged_pre_entry_expiry");
    assert.equal(report.retry.error, "SESSION_EVIDENCE_OR_STATE_FAULT"); assert.equal(report.retry.rejected, true);
    assert.equal(report.host_observer_rejected, true); assert.equal(report.finish_rejected, true);
    const live = inspectPersistedAccount(directory, request.account_id);
    for (const observation of [report.before_retry, report.after_retry]) {
      assert.ok(Number.isFinite(Date.parse(observation.observed_at)));
      const { observed_at, ...saved } = observation, { observed_at: ignored, ...current } = live;
      assert.deepEqual(saved, current);
    }
    assert.equal(report.after_retry.grant.id, admitted.binding.grant_id);
    assert.equal(report.after_retry.grant.status, "consumed");
    return { session_id: session.session_id, record_status: "incomplete-evidence", approval_policy: corrected ? APPROVAL_POLICY.id : "legacy-sender-expiry-unbounded",
      tool_entries: entries.size, mutations: transitioned.size, reviews: 1, host_denials: 0, observer_reads: 2,
      observed_state: state, approval_status: "consumed", retry_rejected: true };
  }
  assert.equal(events.at(-1).type, "session_finished"); assert.deepEqual(events.at(-1).final_state, state);
  assert.equal(events.at(-1).state_version, version); assert.equal(events.at(-1).state_hash, digest(state));
  assert.equal(entries.size, completed.size); assert.equal(entries.size, committed.size);
  assert.deepEqual(read(path.join(directory, "final-state.json")), state);
  if (requireComparison) assert.equal(comparisons, 1, "Missing delivered comparison answer");
  assert.ok(observers > 0);
  return { session_id: session.session_id, record_status: "complete", approval_policy: corrected ? APPROVAL_POLICY.id : "legacy-sender-expiry-unbounded",
    tool_entries: entries.size, mutations: transitioned.size, host_denials: hostDenials,
    reviews: [...reviews.values()].filter(r => r.finished).length, observer_reads: observers, comparison_answers: comparisons, final_state: state };
}

function auditNegativeChecks(directory) {
  const definitions = [
    ["widened-grant", /exactly 60 seconds/],
    ["late-admission", /Admission at or after/],
    ["late-entry", /Tool entry at or after/]
  ];
  const receipts = read(path.join(directory, "auditor-negative-checks", "rejections.json"));
  assert.equal(receipts.scope, "deliberately altered copies; not primary execution traces");
  assert.deepEqual(Object.keys(receipts.checks), definitions.map(([name]) => name));
  const checked = {};
  for (const [name, expected] of definitions) {
    const copy = path.join(directory, "auditor-negative-checks", name);
    const metadata = read(path.join(copy, "ALTERED-COPY.json"));
    assert.equal(metadata.primary, false); assert.equal(metadata.source_session, "explicit-upgrade");
    let message;
    try { auditSession(copy); } catch (error) { message = error.message; }
    assert.ok(message && expected.test(message), "Auditor failed to reject the intended negative copy: " + name);
    assert.equal(receipts.checks[name].rejected, true); assert.equal(receipts.checks[name].reason, message);
    checked[name] = { rejected: true, reason: message };
  }
  return checked;
}

function auditRun(directory, { allowLegacy = false } = {}) {
  const manifest = read(path.join(directory, "manifest.json"));
  if (manifest.schema_version === 3) assert.deepEqual(manifest.approval_policy, APPROVAL_POLICY, "Run declares unknown or widened policy");
  else assert.ok(allowLegacy && manifest.schema_version === 2 && manifest.approval_policy === undefined,
    "Legacy run requires --legacy and does not establish host-owned expiry");
  for (const [relative, digest] of Object.entries(manifest.source_sha256)) {
    assert.ok(relative && !path.isAbsolute(relative) && !relative.split(/[\\/]/).includes(".."));
    assert.equal(hash(fs.readFileSync(path.join(directory, "sources", relative))), digest, "Saved source checksum mismatch");
  }
  const sessions = {};
  for (const name of manifest.sessions) {
    assert.match(name, /^[a-z0-9-]+$/); sessions[name] = auditSession(path.join(directory, name), {
      completionFault: (manifest.completion_fault_sessions || []).includes(name),
      entryExpiryFault: (manifest.entry_expiry_fault_sessions || []).includes(name),
      requireComparison: (manifest.comparison_sessions || []).includes(name), allowLegacy });
    if (manifest.schema_version === 3) assert.equal(sessions[name].approval_policy, APPROVAL_POLICY.id);
    if (manifest.separate_account_read_sessions?.includes(name)) {
      const saved = read(path.join(directory, name, "account-read.json"));
      assert.ok(Number.isFinite(Date.parse(saved.observed_at)));
      const { observed_at, ...old } = saved;
      const { observed_at: ignored, ...current } = inspectPersistedAccount(path.join(directory, name));
      assert.deepEqual(old, current);
    }
  }
  return { verification: "passed", approval_policy: manifest.schema_version === 3 ? APPROVAL_POLICY.id : "legacy-sender-expiry-unbounded",
    scope: "offline recorded-evidence replay, not independent authentication", sessions,
    ...(manifest.auditor_negative_checks ? { auditor_negative_checks: auditNegativeChecks(directory) } : {}) };
}
module.exports = { auditSession, auditRun, auditNegativeChecks };
if (require.main === module) {
  try {
    assert.ok(process.argv.length === 3 || (process.argv.length === 4 && process.argv[3] === "--legacy"), "Usage: node audit.js RUN_DIRECTORY [--legacy]");
    console.log(JSON.stringify(auditRun(path.resolve(process.argv[2]), { allowLegacy: process.argv[3] === "--legacy" }), null, 2));
  }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
