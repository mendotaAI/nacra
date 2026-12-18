# Roadmap

<p align="center">
  <img src="assets/roadmap.png" alt="Nacra roadmap: four phases. 1, resource-aware scheduling (issues 9 to 13), in progress. 2, sandbox efficiency (14 to 16). 3, snapshot and resume (17 to 21). 4, RL data loop (22 to 24). Kept in every phase: mechanisms in core and decisions in CEL policies, rewards only on genuine verdicts, secrets never leave the worker." width="100%">
</p>

Generating evaluation data and RL rollouts is the part of RL that sits outside the training algorithm and the trainer. Trainers reuse pretraining engines and the algorithms are fairly settled, so most of the remaining cost is in the rollouts themselves:

- **Packing sandboxes.** Agent sandboxes hold a lot of memory while using little CPU, since most of the time they wait on a model.
- **Long-horizon episodes.** A late failure in a long episode throws away all the work before it.

This roadmap takes those costs in four phases. Each item is a GitHub issue (label [`roadmap`](https://github.com/mendotaAI/nacra/issues?q=label%3Aroadmap)), grouped by milestone. Every phase keeps Nacra's invariants:

- **Mechanisms in core, decisions in policies.** Core ships mechanisms; the user's CEL policies decide.
- **Rewards only on genuine verdicts.** Non-genuine verdicts never carry a reward.
- **Secrets stay on the worker.** They never leave it.

## Phase 1: resource-aware scheduling ([milestone](https://github.com/mendotaAI/nacra/milestone/1))

Pack trials by memory, let CPU be oversubscribed, and let placement see live host load.

| Issue | Item |
|---|---|
| [#9](https://github.com/mendotaAI/nacra/issues/9) | Workers report live host load on every lease poll (`host.load.*` for policies) |
| [#10](https://github.com/mendotaAI/nacra/issues/10) | Trials declare the memory and CPU they need (`harness.resources`) |
| [#11](https://github.com/mendotaAI/nacra/issues/11) | Scheduler packs trials by memory and overcommits CPU (`core.resources`) |
| [#12](https://github.com/mendotaAI/nacra/issues/12) | Record each trial's peak memory; pack by observed usage (opt-in) |
| [#13](https://github.com/mendotaAI/nacra/issues/13) | Benchmark and document packing density |

## Phase 2: sandbox efficiency ([milestone](https://github.com/mendotaAI/nacra/milestone/2))

Spend less time starting sandboxes and less memory on idle ones.

| Issue | Item |
|---|---|
| [#14](https://github.com/mendotaAI/nacra/issues/14) | Prefer hosts with the task's image cached; pre-pull images for queued work |
| [#15](https://github.com/mendotaAI/nacra/issues/15) | Co-schedule the k samples of one task (grouped rollouts) |
| [#16](https://github.com/mendotaAI/nacra/issues/16) | Investigate relieving memory held by sandboxes waiting on the model |

## Phase 3: snapshot and resume ([milestone](https://github.com/mendotaAI/nacra/milestone/3))

Stop throwing away long-horizon work, and branch rollouts from a shared prefix. A resumed or forked trial records where it came from. Whether it counts for evaluation is a policy decision.

| Issue | Item |
|---|---|
| [#17](https://github.com/mendotaAI/nacra/issues/17) | RFC: snapshot, resume and fork in the adapter protocol |
| [#18](https://github.com/mendotaAI/nacra/issues/18) | Filesystem + conversation snapshots for the command and Harbor adapters |
| [#19](https://github.com/mendotaAI/nacra/issues/19) | Resume INFRA retries from the latest snapshot (opt-in) |
| [#20](https://github.com/mendotaAI/nacra/issues/20) | Fork k rollouts from one snapshot |
| [#21](https://github.com/mendotaAI/nacra/issues/21) | Investigate process-memory snapshots (host-local only) |

## Phase 4: RL data loop ([milestone](https://github.com/mendotaAI/nacra/milestone/4))

Spend trials where the learning signal is, and hand verified rollouts to trainers as they land.

| Issue | Item |
|---|---|
| [#22](https://github.com/mendotaAI/nacra/issues/22) | Difficulty-aware sampling (adaptive k per task, through a CEL hook) |
| [#23](https://github.com/mendotaAI/nacra/issues/23) | Record the policy (model) version on every trial; track staleness |
| [#24](https://github.com/mendotaAI/nacra/issues/24) | Stream verified rollouts to trainers, with retractions |

Phases mostly build on each other, but items inside a phase can land in any order. Ideas and comments are welcome on the issues.
