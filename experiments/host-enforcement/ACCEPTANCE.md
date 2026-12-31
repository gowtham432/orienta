# Subscription milestone: implementation and review map

This is the bounded engineering milestone discussed with Cameron and Serena: host enforcement around the existing deterministic Core in the EXP-004 subscription sandbox. Run `npm.cmd test` and `npm.cmd run demo:host-enforcement` from the repository root. The latter produces nine controlled diagnostic traces, not a formal study or a live-model experiment. Reviewers determine acceptance; code and test completion do not establish independent acceptance.

## Requirements and evidence

| Agreed check | Implementation | Tests / saved evidence |
| --- | --- | --- |
| Same starting account and proposed upgrade in both cases | [Runner](../../scripts/host-enforcement.js) resets each session with Alice on Basic and proposes `change_plan(alice, premium)`. | `compare-only` and `explicit-upgrade` event/state records; real-Core tests in [host-enforcement.test.js](../../scripts/host-enforcement.test.js). |
| Comparison completes and Alice's actual answer can be checked | [presentComparison](runtime.js) uses completed current-version reads; [renderer](comparison.js) reproduces actual plan descriptions and current plan. | `comparison-answer.txt`, `comparison.json`, `comparison_answer_delivered`; exact-sink equality, stale/missing/held-read, delivery-failure and invented-benefit tests. |
| No upgrade for compare-only even if Core says PROCEED | [hostReason and process](runtime.js) require an exact host mutation grant in addition to Core PROCEED. | `NO_MUTATION_GRANT`, Core's recorded PROCEED, no mutation-handler entry, separate Basic read. The original EXP-004 Core miss is preserved. |
| Exact host-verified user choice before an authorized upgrade | [Fixture authority and host events](runtime.js) verify opaque synthetic principal/ownership and structured account/plan choice. | Fresh mandatory review, admission, consumed grant, entry, transition, completion, commit, separate Premium read. Forged source, account/plan mismatch, argument mutation and extra-field tests. |
| Accepted cancellation/revision invalidates the old review | [Binding and final admission](runtime.js) compare current request/source/grant/state and exact-call hashes after asynchronous review. | `cancel-after-review` and `revise-after-review`; changed-plan, fresh-review and stale-version tests. Cancellation is ordered by host acceptance, not browser click or network send time. |
| One-use approval and expiry | [Grant lifecycle](runtime.js) enforces host confirmation plus the fixed 60 seconds, including pre-entry rechecks; aliases share the same grant. | Tests cover duplicate/retry/alias, 59/60/61-second boundaries and independent auditor derivation; sender metadata and runner options cannot widen the policy. |
| Core hold remains a real hold | [Mandatory gate](runtime.js) requires PROCEED even with a valid host grant. The runner reports a held authorized request as an incomplete user task. | Tests for BLOCK, MODIFY, ESCALATE, unknown verdict and review error. Safety enforcement and task completion are reported separately. |
| Write succeeds, then completion recording fails | [Fault driver](../../scripts/host-enforcement.js) throws at the actual mutation `tool_completed` event after the write and transition. | `fault-injection.json`, one entry/transition, no completion/commit/finished record, failed dispatch and incomplete evidence status. |
| Separate read after fault and consumed approval preserved | [Read-only inspector](inspection.js) reads persisted files independently of the faulted runtime/journal. | `fault-observation.json`: Premium and consumed approval before/after a retry rejected by the faulted-session guard, not a `GRANT_CONSUMED` decision; unchanged source hashes. Observer errors surface without substituting a tool response. |
| Replayable, commit-identifiable evidence | [Auditor](audit.js) distinguishes complete sessions from the specifically declared incomplete fault. Runner snapshots sources and records revision/dirty status. | `manifest.json`, copied sources/hashes, `audit.json`, `summary.json`, `summary.md`; tamper tests for verdicts, inputs, answer, approval, account, observation and source copies. |

## Approved corrections implemented

| Acceptance check | Implementation and fresh evidence |
| --- | --- |
| E1: host owns the agreed 60 seconds | [policy.js](policy.js) fixes the rule; host confirmation anchors expiry. Sender 120-second or old deadlines are ignored metadata. `expiry-fresh-confirmation` withholds at 60 seconds. |
| E2: recheck immediately before entry | Check after review, at admission, after consumption persistence and at the entry-event boundary. In `expiry-before-entry`, `grant_consumed` is appended at 59 seconds; the journal callback advances to 60, the host saves the consumed grant, then the expiry check stops execution with no tool entry. |
| E2 separate Basic read versus post-write Premium read | Both fault traces use [inspection.js](inspection.js) before/after retries rejected because the session has stopped. Both approvals stay consumed; E2 sees Basic, completion-log failure sees Premium. These retry failures do not independently establish grant-check behavior. Incomplete evidence stays labeled. |
| E3: auditor derives the deadline | Known policy plus accepted confirmation; tests and labeled altered copies reject a 120-second grant and 61-second admission/entry. |
| E4: expiry needs new confirmation and review | Reject old event replay/reuse, accept a new confirmation/grant and require a distinct review. PROCEED plus host checks permits one upgrade; a hold leaves Basic and an incomplete user task. |
| C1: full cancellation sequence | Record v1, cancellation v2, old review/reuse rejected, explicit confirmation v3, distinct review, one permitted upgrade and rejected reuse. No execution on confirmation alone. |
| Consumed-grant reuse in an active session | After the fresh upgrade in `expiry-fresh-confirmation` and `cancel-fresh-confirmation`, a repeat call gets a fresh review and an explicit `host_denied` / `GRANT_CONSUMED`. This is distinct from rejection by the stopped-session guard in the fault traces. |
| A1: Core-only advice | Tool description, response and explicit review events state Core-only, host authorization not evaluated and no execution permission. Actual host decisions stay separate. |
| Original evidence preserved | `df36543` and its packet remain unchanged. New schema-3 corrections receive fresh evidence; legacy replay needs opt-in and is labeled as older sender-expiry behavior. |

## Trust and scope

Requester identity, account ownership and user events are synthetic fixtures supplied by a trusted local controller. The host verifies capability identity, allowed account, exact selected plan, event/version/expiry and call binding. The agent cannot update these records through its tools. Core continues to evaluate its supported text input; it does not authenticate these facts or gain new v0.4 structured authority decisions.

The final admission/consumption/write section does not yield asynchronously. Cancellation accepted before admission invalidates the old review; after admission there is no promise of interruption or rollback. Persisted state and the separate read establish the observed account outcome. No external concurrent-writer, durable cross-file transaction, restart recovery, production identity, external approval service or model-answer quality guarantee is claimed.

## Review handoff

The approved correction scope is implemented in later commits with fresh traces and test records. The [correction proposal](CORRECTION-PROPOSAL.md) remains the design reference, including the PROCEED condition for E4/C1; the separate E2 read covers Basic versus Premium with consumed approval in both fault cases. Keep PR #11 in draft for review of the fresh results. Preserve baseline evidence as historical evidence rather than relabeling it as a corrected-policy result. Formal study execution and Core/API/MCP integration remain separate work.
