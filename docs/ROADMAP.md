# Roadmap

<p align="center">
  <img src="assets/roadmap.png" alt="Nacra roadmap: four phases. 1, resource-aware scheduling (issues 9 to 13), done in 0.2. 2, sandbox efficiency (33 and 14), done in 0.3. 3, snapshot and resume through sandbox runtimes (17 to 20), in progress. 4, RL data loop (22 to 24), done in 0.3. Kept in every phase: mechanisms in core and decisions in CEL policies, rewards only on genuine verdicts, secrets never leave the worker." width="100%">
</p>

Generating evaluation data and RL rollouts is the part of RL that sits outside the training algorithm and the trainer. Trainers reuse pretraining engines and the algorithms are fairly settled, so most of the remaining cost is in the rollouts themselves:

- **Packing sandboxes.** Agent sandboxes hold a lot of memory while using little CPU, since most of the time they wait on a model.
- **Long-horizon episodes.** A late failure in a long episode throws away all the work before it.

This roadmap takes those costs in four phases. Each item is a GitHub issue (label [`roadmap`](https://github.com/mendotaAI/nacra/issues?q=label%3Aroadmap)), grouped by milestone. Every phase keeps Nacra's invariants:

- **Mechanisms in core, decisions in policies.** Core ships mechanisms; the user's CEL policies decide.
- **Rewards only on genuine verdicts.** Non-genuine verdicts never carry a reward.
- **Secrets stay on the worker.** They never leave it.

## Phase 1: resource-aware scheduling ([milestone](https://github.com/mendotaAI/nacra/milestone/1)), done in 0.2

Pack trials by memory, let CPU be oversubscribed, and let placement see live host load. Shipped in [0.2.0](https://github.com/mendotaAI/nacra/releases/tag/v0.2.0): on a 40-core host, the same 36 trials ran 3× faster with zero memory pressure ([guide](OPERATOR_GUIDE.md#resource-aware-scheduling)).

| Issue | Item |
|---|---|
| [#9](https://github.com/mendotaAI/nacra/issues/9) | Workers report live host load on every lease poll (`host.load.*` for policies) |
| [#10](https://github.com/mendotaAI/nacra/issues/10) | Trials declare the memory and CPU they need (`harness.resources`) |
| [#11](https://github.com/mendotaAI/nacra/issues/11) | Scheduler packs trials by memory and overcommits CPU (`core.resources`) |
| [#12](https://github.com/mendotaAI/nacra/issues/12) | Record each trial's peak memory; pack by observed usage (opt-in) |
| [#13](https://github.com/mendotaAI/nacra/issues/13) | Benchmark and document packing density |

## Phase 2: sandbox efficiency ([milestone](https://github.com/mendotaAI/nacra/milestone/2)), done in 0.3

Spend less time starting and tearing down sandboxes.

| Issue | Item |
|---|---|
| [#33](https://github.com/mendotaAI/nacra/pull/33) | Deferred Harbor teardown (`harness.options.defer_teardown`), done in 0.2 |
| [#14](https://github.com/mendotaAI/nacra/issues/14) | Document fast sandbox starts: lazy image loading and deferred teardown |

Narrowed after measuring on a real host and reading [DSec](https://arxiv.org/abs/2609.22978). With Docker's build cache, only a host's first trial of a task is a cold start, and lazy image loading belongs to the container runtime. So image-locality scoring and pre-pulling were dropped. Co-scheduling a task's k samples moved into forking (#20). Reclaiming memory from sandboxes that wait on the model needs a signal only the harness has, so it was dropped too (#15 and #16 closed).

## Phase 3: snapshot and resume ([milestone](https://github.com/mendotaAI/nacra/milestone/3)), in progress

Stop throwing away long-horizon work, and branch rollouts from a shared prefix. **Snapshots belong to the sandbox runtime; the bookkeeping belongs to Nacra.** An adapter whose runtime can snapshot exposes it. Nacra stores only an opaque reference and the provenance: which snapshot a trial resumed or forked from, at what step, for which task version. Whether such a trial counts for evaluation is a policy decision.

| Issue | Item |
|---|---|
| [#17](https://github.com/mendotaAI/nacra/issues/17) | RFC: snapshot, resume and fork through sandbox runtimes |
| [#18](https://github.com/mendotaAI/nacra/issues/18) | Snapshot capability for an adapter whose runtime has native snapshots |
| [#19](https://github.com/mendotaAI/nacra/issues/19) | Resume INFRA retries from the latest snapshot (opt-in) |
| [#20](https://github.com/mendotaAI/nacra/issues/20) | Fork k rollouts from one snapshot, placed together |

## Phase 4: RL data loop ([milestone](https://github.com/mendotaAI/nacra/milestone/4)), done in 0.3

Spend trials where the learning signal is, and hand verified rollouts to trainers as they land. Shipped in [0.3.0](https://github.com/mendotaAI/nacra/releases/tag/v0.3.0): on a real host, the example campaign ran 56 trials instead of 96 for the same signal, and `nacra rollout follow` delivered every verified rollout once across a restart, with retractions ([guide](OPERATOR_GUIDE.md#difficulty-aware-sampling)).

| Issue | Item |
|---|---|
| [#22](https://github.com/mendotaAI/nacra/issues/22) | Difficulty-aware sampling (adaptive k per task, through a CEL hook) |
| [#23](https://github.com/mendotaAI/nacra/issues/23) | Record the policy (model) version on every trial; track staleness |
| [#24](https://github.com/mendotaAI/nacra/issues/24) | Stream verified rollouts to trainers, with retractions |

Phases mostly build on each other, but items inside a phase can land in any order. Ideas and comments are welcome on the issues.
