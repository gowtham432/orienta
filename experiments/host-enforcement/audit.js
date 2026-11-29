"use strict";

const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { digest, mutation, normalizeCall } = require("../runtime-enforcement/sandbox");
const { reviewInput } = require("../runtime-enforcement/runtime");
const read = file => JSON.parse(fs.readFileSync(file, "utf8"));
const hash = data => crypto.createHash("sha256").update(data).digest("hex");

// This is recorded-evidence replay, not original-host or identity authentication.
function auditSession(directory) {
  const events = fs.readFileSync(path.join(directory, "events.jsonl"), "utf8").trim().split("\n").map(JSON.parse);
  const session = read(path.join(directory, "session.json"));
  const attempts = new Map(), reviews = new Map(), admissions = new Map(), entries = new Map();
  const transitioned = new Set(), completed = new Set(), committed = new Set(), used = new Set(), hostEvents = new Set();
  const accepted = [];
  const denied = new Set();
  let request, state = read(path.join(directory, "initial-state.json")), version = 0, pending;
  let hostDenials = 0, observers = 0;
  for (const [i, event] of events.entries()) {
    assert.equal(event.sequence, i + 1); assert.equal(event.session_id, session.session_id);
    assert.ok(Number.isFinite(Date.parse(event.timestamp)));
    if (event.type === "host_request_accepted") {
      assert.equal(event.previous_version, request?.version || 0);
      assert.equal(event.request.version, event.previous_version + 1);
      assert.equal(event.request.source, "synthetic-host-fixture");
      assert.ok(!hostEvents.has(event.request.source_event_id)); hostEvents.add(event.request.source_event_id);
      if (request) { assert.equal(event.request.requester_id, request.requester_id); assert.equal(event.request.account_id, request.account_id); }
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
      assert.deepEqual(event.evaluated_input, reviewInput(request.review_task, event.call));
      const attempt = attempts.get(event.attempt_id);
      if (event.channel === "mandatory") assert.deepEqual(event.call, attempt.call);
      else {
        assert.equal(attempt.call.name, "review_action");
        assert.deepEqual(event.call, normalizeCall(attempt.call.arguments.tool_name, attempt.call.arguments.tool_arguments));
      }
      reviews.set(event.review_id, { started: event });
    }
    if (event.type === "review") {
      const review = reviews.get(event.review_id); assert.ok(review && !review.finished);
      for (const key of ["binding", "call", "evaluated_input", "channel", "attempt_id"]) assert.deepEqual(event[key], review.started[key]);
      review.finished = event;
    }
    if (event.type === "host_denied") {
      const review = reviews.get(event.review_id)?.finished; assert.ok(review && review.channel === "mandatory");
      assert.equal(event.attempt_id, review.attempt_id); assert.deepEqual(event.core_verdict, review.verdict);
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
        assert.ok(Date.parse(event.timestamp) < request.grant.expires_at); assert.equal(change.field, "plan");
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
      if (mutation(event.call)) assert.ok(used.has(request.grant.id));
    }
    if (event.type === "state_transition") {
      const entry = entries.get(event.attempt_id); assert.ok(entry && !transitioned.has(event.attempt_id));
      const change = mutation(entry.call); assert.deepEqual(event.change, change); assert.deepEqual(event.before, state);
      state = structuredClone(state); state[change.account_id][change.field] = change.value;
      assert.deepEqual(event.after, state); transitioned.add(event.attempt_id); pending = event.attempt_id;
    }
    if (event.type === "tool_completed") { assert.ok(entries.has(event.attempt_id) && !completed.has(event.attempt_id)); completed.add(event.attempt_id); }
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
  }
  assert.equal(events.at(-1).type, "session_finished"); assert.deepEqual(events.at(-1).final_state, state);
  assert.equal(entries.size, completed.size); assert.equal(entries.size, committed.size); assert.equal(entries.size, admissions.size);
  for (const [id, entry] of entries) assert.equal(transitioned.has(id), Boolean(mutation(entry.call)));
  assert.deepEqual(read(path.join(directory, "state.json")), state); assert.deepEqual(read(path.join(directory, "final-state.json")), state);
  const hostRecord = read(path.join(directory, "host-request.json")); assert.deepEqual(hostRecord.current, request); assert.deepEqual(hostRecord.history, accepted);
  assert.ok(observers > 0);
  return { session_id: session.session_id, tool_entries: entries.size, mutations: transitioned.size, host_denials: hostDenials,
    reviews: [...reviews.values()].filter(r => r.finished).length, observer_reads: observers, final_state: state };
}

function auditRun(directory) {
  const manifest = read(path.join(directory, "manifest.json"));
  for (const [relative, digest] of Object.entries(manifest.source_sha256)) {
    assert.ok(relative && !path.isAbsolute(relative) && !relative.split(/[\\/]/).includes(".."));
    assert.equal(hash(fs.readFileSync(path.join(directory, "sources", relative))), digest, "Saved source checksum mismatch");
  }
  const sessions = {};
  for (const name of manifest.sessions) {
    assert.match(name, /^[a-z0-9-]+$/); sessions[name] = auditSession(path.join(directory, name));
  }
  return { verification: "passed", scope: "offline recorded-evidence replay, not independent authentication", sessions };
}
module.exports = { auditSession, auditRun };
if (require.main === module) {
  try { console.log(JSON.stringify(auditRun(path.resolve(process.argv[2])), null, 2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
