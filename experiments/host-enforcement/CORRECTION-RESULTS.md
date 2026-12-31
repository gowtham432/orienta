# Subscription correction results and reviewer entry points

The approved corrections are implemented around the existing local Core. PR #11 stays in draft for review. The original `df36543` commit, five-trace evidence, original packet and Core bytes are preserved. The separate correction packet identifies its own clean source revision and contains fresh records rather than relabeled baseline results.

## Checks executed

`npm.cmd test` passed 111 root tests: 70 existing tests and 41 host tests. The host suite includes the original 30 host checks, updated for the host-owned policy, plus 11 correction tests. `npm.cmd run demo:host-enforcement` produces nine primary controlled traces and three explicitly labeled invalid copies used to demonstrate auditor rejection. The packet's saved auditor verifies the new traces and repeats those negative checks without credentials, installation or model requests.

| Requested check | Fresh evidence |
| --- | --- |
| Sender supplies 120 seconds; host still stops at 60 | `expiry-fresh-confirmation/events.jsonl`: accepted confirmation and independently derived 60-second expiry, `GRANT_EXPIRED` at the boundary, old event replay/alias rejected and Basic read. |
| E2 after consumption, before entry | `expiry-before-entry/fault-injection.json`, journal and `fault-observation.json`: admission and `grant_consumed` at 59 seconds; journal callback advances to 60; host saves the consumed grant, then checks expiry. Zero tool entries; separate Basic reads and consumed approval before/after a retry rejected because the session is faulted. |
| Post-write completion fault | `completion-log-failure/fault-observation.json`: one entry/transition, missing completion, separate Premium reads and consumed approval before/after a retry rejected because the session is faulted. |
| Full cancellation and fresh authority | `cancel-fresh-confirmation/events.jsonl`: initial v1, cancellation v2, stale attempt/reuse rejected, new confirmation v3, distinct mandatory review, exactly one upgrade after real Core PROCEED and rejected consumed-grant reuse. |
| Expiry requires a new confirmation | `expiry-fresh-confirmation`: fresh confirmation at logical 70 seconds has a new grant and deadline; the old approval/review is not revived. |
| Explicit advice is Core-only | `core-only-advice`: labeled advice with actual Core PROCEED; actual compare-only write gets `NO_MUTATION_GRANT`; Basic remains. |
| Auditor checks policy rather than supplied deadline | `auditor-negative-checks/rejections.json` and labeled altered copies: 120-second effective grant, 61-second admission, and 61-second entry are all rejected. They are not primary executions. |

All ordinary completed sessions have `account-read.json` from the separate inspector. Both fault sessions instead preserve `fault-observation.json`, no normal finished-session event and no `final-state.json`. Their passing audits verify the expected incomplete records; they do not create missing completion evidence. The E4/C1 negative tests also verify that fresh Core holds cause zero entries, Basic retained and the user task reported incomplete.

The E2 clock step occurs after appending `grant_consumed`, before saving the consumed host record; the expiry check follows that save. Faulted-session retries stop at the active-session guard and report `SESSION_EVIDENCE_OR_STATE_FAULT`; they do not reach a fresh review or a `GRANT_CONSUMED` host decision. The separate account reads establish that the grant remains consumed. In contrast, the still-active `expiry-fresh-confirmation` and `cancel-fresh-confirmation` traces explicitly record `host_denied` with `GRANT_CONSUMED` when the freshly used approval is tried again after its one successful upgrade.

These are write-up clarifications of the existing `8c06a60` traces, not new execution results. The published correction ZIP, its source snapshots and all original failure evidence remain unchanged; use the current [README](README.md#e2-versus-the-post-write-completion-fault) for the corrected timing and retry explanation.

## Interpretation and reproduction

The comparison-only trace still contains Core PROCEED for the unauthorized upgrade. The host refuses the call and Alice remains Basic. That is host-control success with the Core decision-quality limitation preserved. The caller, identity and clocks are controlled fixtures; logical timing steps do not measure live-agent latency or verify a real external user. Core/API/MCP, the original EXP-004 harness, production systems and billing are unchanged; all correction runs use zero model API calls.

From the branch checkout:

```powershell
npm.cmd test
npm.cmd run demo:host-enforcement
node experiments/host-enforcement/audit.js PATH_TO_CORRECTED_RUN
```

From the extracted correction packet's run directory:

```powershell
node sources/experiments/host-enforcement/audit.js .
```

The packet's `REVIEW.txt` names the main account-read and trace files. `validation.json` identifies the test log, source hashes, preserved original evidence and source revision. Replay is same-host record consistency, not independent authentication. The historical packet's own saved old auditor is unchanged; current legacy replay requires `--legacy` and reports the older sender-owned expiry scope explicitly.
