# RFC 0001: Snapshot, resume and fork through sandbox runtimes

- Status: **draft, for review** ([#17](https://github.com/mendotaAI/nacra/issues/17))
- Implements: #18 (one adapter), #19 (resume INFRA retries), #20 (fork k rollouts)

## Problem

A long-horizon trial that fails late on infrastructure (a host lost, a sandbox evicted) restarts
from step zero. RL data generation also wants many continuations of one shared prefix (group
sampling), and today each continuation recomputes the prefix.

## Position

**Snapshots belong to the sandbox runtime; the bookkeeping belongs to Nacra.**

Runtimes already snapshot: DeepSeek's DSec ([arXiv 2609.22978](https://arxiv.org/abs/2609.22978))
pauses containers and snapshots microVMs, and hosted sandbox runtimes offer pause/resume or
filesystem snapshots. Nacra does not build its own: no CRIU, no `docker commit`, no snapshot bytes
in Nacra's store (#21 closed). Nacra records an **opaque reference** and the **provenance** of
every trial that resumes or forks from one, so policies can decide what such a trial counts for.

## Design

### 1. Capability and reporting

An adapter whose runtime can snapshot lists `snapshot` in `describe.capabilities`. While a trial
runs, the adapter reports each snapshot it took with a new notification, alongside `progress`:

```json
{"method": "snapshot", "params": {"ref": "<opaque, at most 512 chars>", "step": 12,
  "label": "after-setup", "scope": "global", "expires_at": "2027-01-01T00:00:00Z"}}
```

- `ref`: what the runtime needs to restore. Never a secret: the worker refuses a ref that looks like
  one, as it does for environment values.
- `step`: the harness's step count when taken. `label` (optional) names a point a campaign can ask
  for. `expires_at` (optional): when the runtime drops it.
- `scope`: `global` (any host can restore it, such as a hosted runtime) or `host` (only the host that
  took it).

The worker forwards each report with the attempt's heartbeat. The control plane keeps the last few
per trial (`Trial.snapshots`, bounded, omit-when-unset), stamped with the trial's `task_version` and
`dep_key`. Who decides *when* to snapshot is the adapter's business; Nacra never asks.

### 2. Resume and fork

`PrepareParams.resume_from` (omit-when-unset) carries a snapshot record. An adapter with the
capability restores from it instead of starting fresh, or fails `prepare` with a reason (an expired
ref), and the worker then starts fresh or releases the trial, as the campaign says.

- **Resume (#19)**, opt-in per campaign: `retry.resume_from_snapshot: true`. A retryable INFRA retry
  is prepared from the trial's latest snapshot, when it is not expired and its `task_version` and
  `dep_key` still match the trial's (otherwise the retry starts fresh: a snapshot of other code is
  STALE evidence).
- **Fork (#20)**: an arm asks for `fork: {label: after-setup, k: 4}`. The plan creates the parent
  trial and its k fork trials up front, so approval and budgets count them; each fork's key includes
  its parent's key and fork index. A fork is not leasable until its parent reported a snapshot with
  that label (a new placement check, `core.fork.parent`). A `host`-scoped snapshot also keeps its
  forks on the parent's host. Forks of one parent are placed together where they can be.

### 3. Provenance

Every attempt that started from a snapshot records `provenance: {snapshot, parent_trial, step,
mode: resume | fork}` (omit-when-unset). It is shown by `trials get` and is part of the catalog
(`trials.parent_trial`, `trials.resumed_from_step`, `trials.provenance_mode`). It is also in the
CEL context of verdict and confirm policies (`trial.provenance`) and in `nacra rollout follow`.

**Core does not decide what a resumed or forked trial counts for.** Example policies ship instead:

- `confirm_fresh_only.cel`: ratifies GENUINE only for trials without provenance (evaluation, where a
  lucky resumed state would bias pass rates).
- For RL data, forks count like any trial. Their shared prefix is in `parent_trial`, so a trainer
  can group them (GRPO-style group sampling).

### 4. What does not change

- **No snapshot bytes pass through Nacra.** A snapshot may hold credentials; it stays in the runtime,
  under the account that made it.
- **Unchanged wire forms and trial keys.** Arms without `fork` and campaigns without
  `resume_from_snapshot` serialize and key exactly as before.
- **Unchanged adapters.** One without the capability works as today; a campaign that needs snapshots
  is not placed on its hosts (`core.adapter.capability`).

## Open questions for review

1. **Fork trigger.** Is a label the adapter reports the right way to name the fork point, or should
   the campaign name a step number the adapter must stop at?
2. **Retention.** How many snapshot records to keep per trial (proposed: the last 8), and whether
   Nacra should ask the runtime to delete refs it no longer needs, via a new `release_snapshot`
   adapter call.
3. **Default for forks in qualify statistics.** Should forks count toward `arm(...).genuine` by
   default, or only with a campaign switch?
4. **Which runtime first (#18).** It must have a snapshot or pause/resume API we can test in CI or
   on our own hosts.

## Plan

1. Agree on this RFC, then update #18–#20 to match.
2. #18: the protocol additions and one adapter on a runtime with native snapshots, with a long toy
   task snapshotted mid-run and resumed to the same final state.
3. #19: resume of INFRA retries, with the example policy.
4. #20: forks, `core.fork.parent`, the catalog columns, and grouping in `rollout follow`.
