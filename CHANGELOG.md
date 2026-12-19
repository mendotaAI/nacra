# Changelog

All notable changes to **Nacra** are documented in this file.

## [0.3.0] - RL data loop

Phase 4 of the [roadmap](docs/ROADMAP.md), and the rest of Phase 2: what an RL trainer needs from
rollout generation, each checked end to end on a real host. Everything new is opt-in; campaigns that
use none of it plan, key and serialize exactly as before.

### Added
- **Fast sandbox starts** guide (#14, `docs/OPERATOR_GUIDE.md`): `defer_teardown` for Harbor,
  keeping the build cache warm, and lazy image loading through the container runtime (stargz, Nydus,
  SOCI), with measurements from a real host.
- **Difficulty-aware sampling** (#22), with no new mechanism: `examples/campaign-rl.yaml` caps a
  task's samples with `k` and stops tasks the policy always or never solves with a `stop_when`
  expression, since the trials of an apply are leased sample index first (now documented). In a
  simulation, tasks near 50% got the whole cap and the rest stopped after 4: 40 trials instead of 72.
- **`nacra rollout follow`** (#24): streams verified rollouts to a trainer as JSON lines, a
  `rollout` when a verdict is ratified `GENUINE_*` (reward, arm, task, policy version, bundle) and a
  `retract` when one stops counting (`VOID`, `STALE`, an audit). Resumable with `--after-seq`
  without duplicates or missed retractions. No new endpoint: it follows the event log, reading the
  same verdict records as a catalog rebuild. `examples/consume_rollouts.py` is a consumer.
- **`policy_version`** on an arm, for asynchronous RL (#23): each trial records the arm's version
  when it is leased (`Trial.policy_version`) and its ordinal on the arm (`policy_seq`), so
  staleness is a difference of ordinals. Part of no trial key, so applying a new version re-plans
  nothing. Runs see it as `NACRA_POLICY_VERSION`; the catalog has `trials.policy_version` and
  `trials.policy_seq`. Omitted from every wire form when unset.
- **`harness.resources.from_task`** (#10): an arm takes each task's own `task.toml`
  `[environment]` `memory_mb` and `cpus` (Harbor's names) for what it leaves out, so a mixed suite is
  packed task by task. Each trial's spec carries the resolved values; arms that do not opt in key
  exactly as before. `TaskVersion.resources` shows what a task declares.

## [0.2.1] - Package metadata

### Changed
- PyPI classifier `Development Status :: 4 - Beta` (was `2 - Pre-Alpha`): the API may still change
  before 1.0, but the release is tested on Python 3.11 to 3.13 on every change and measured on real
  hosts.
- The README shows the install command and what is new in 0.2.0 at the top.

## [0.2.0] - Resource-aware scheduling

Phase 1 of the [roadmap](docs/ROADMAP.md): pack hosts by memory instead of a fixed slot count,
measured on a real host. Everything new is opt-in; a campaign that declares no `resources` and a
config without a `scheduler` section schedule exactly as before.

### Added
- **`harness.resources`** (`{memory_mb, cpus}`) on an arm: what each trial needs from its host
  (#27). Omitted from the wire form and trial keys when unset, so existing specs key as before.
- **`core.resources`** placement check: memory is packed (host `mem_bytes` less
  `scheduler.memory_reserve_mb`), CPU is overcommitted up to `scheduler.cpu_overcommit`, and a host
  whose live free memory cannot take a trial is skipped (#28).
- **Live host load**: workers send `MemAvailable`, memory pressure (PSI) and CPU idle with every
  lease poll (feature `host-load`); placement policies that name `load` read it as `host.load`, and
  `explain_placement` shows it (#26).
- **Measured peak memory** per trial, `metrics["resources.mem_peak_bytes"]`: the trial's process
  tree plus its containers' cgroup `memory.peak` (#29, #32).
- **`scheduler.memory_basis: observed`**: pack by the p95 of measured peaks (plus
  `observed_margin`) once `observed_min_samples` committed trials of the same campaign, arm and task
  version exist (#30).
- **`harness.options.defer_teardown`** for Harbor: keep the environment (`--no-delete`) and remove
  its containers and images in the background after the commit, freeing the slot sooner (#33).
- `scripts/bench_packing.py` and an operator-guide section on resource-aware scheduling (#31).
- GitHub Actions CI on Python 3.11, 3.12 and 3.13, Dependabot, and a PyPI release workflow with
  Trusted Publishing on version tags.

### Changed
- Faster hot paths: timestamp formatting, single-pass secret-scrub prefiltering, control-plane
  reads and leases, compiled CEL evaluation (#4, by @JayCheng113).
- The example `confirm_completed` and `genuine_needs_ok_outcome` policies need a clean exit for a
  pass, and a completed pass from a program that exited non-zero gets a commit warning (#8).

### Fixed
- OpenEnv: a verifier that printed a reward and then failed is no longer graded (#5, by
  @shiroha777777); a trial cancelled before its episode started is reported as cancelled, not as
  an error (#6, by @shiroha777777); a cancel during the episode is no longer retried as an
  infrastructure failure.
- Test suites for the OpenEnv and NeMo Gym adapters, and documentation tests that read the operator
  guide and run the public README quickstart.

### Measured (CloudLab: Ubuntu 24.04, 40 CPUs, 157 GiB, Docker 29)
- 36 command trials declaring 40,000 MiB each: by request 4 ran at once and took 253 s; packed by
  observed peaks 32 ran at once (the worker's slots) and took 85 s, with memory pressure at 0 and
  116 GiB still free.
- Peak memory recorded as the allocation plus 33 MiB (two Python interpreters) on every task; a
  Harbor container holding 700 MiB recorded 707 MiB.
- Harbor oracle trials on one slot: 35.7 s per trial by default, 31.3 s with `defer_teardown`, and
  no image or container left behind.

## [0.1.0] - Initial Open-Source Release

### Added
- Deterministic, single-process control plane (`nacrad`) backed by SQLite WAL and an append-only, BLAKE3 hash-chained event log.
- Dual control surfaces: `nacra` CLI / `/v1` HTTP API for human operators and a compact, role-filtered 22-tool MCP interface (`/mcp` + stdio shim) for AI coding agents, with 10 human-only ratification and approval gates.
- Policy-neutral [CEL](https://cel.dev) engine (`placement`, `qualification`, `confirm`, `audit`, `verdict`, `approval`) with bounded, fail-closed execution.
- Six-state verdict machine (`GENUINE_PASS`, `GENUINE_FAIL`, `PENDING`, `VOID`, `INFRA`, `STALE`) enforcing `reward = None` on non-genuine states.
- Bare-Git task store with six-subtree dependency hashing for targeted `STALE` invalidation.
- Dial-out workers (`nacra worker`) with fenced leases, `tmpfs` credential isolation, multi-encoding secret-canary scrubbing, and seekable `tar.zst` + BLAKE3 CAS rollout bundles over Apache OpenDAL.
- Rebuildable Parquet / DuckDB SQL analytics catalog (`nacra query`).
- Native built-in JSON-RPC 2.0 adapters for **Harbor**, **OpenEnv**, **NVIDIA NeMo Gym**, and **Command**, plus a 294-LOC zero-dependency Python SDK (`nacra.sdk`).
