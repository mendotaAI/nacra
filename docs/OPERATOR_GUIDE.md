# Nacra

**An open, agent-native control plane for agent evaluation and data generation.**

Nacra runs large evaluation and rollout campaigns across your own machines without putting an LLM
in charge of the state. A small deterministic daemon (`nacrad`) owns tasks, trials, rollouts,
verdicts and decisions. Coding agents such as Claude Code, Codex or Gemini CLI drive it through MCP,
and humans through the `nacra` CLI. Trials run on any host that can reach the daemon (over HTTPS
through a reverse proxy you put in front of it, or on a network you trust), through adapters for [Harbor](docs/design.md#7-adapters-and-harnesses) or any program that writes
a `result.json`.

> Status: pre-alpha. v0.1 is being built now; interfaces may change. See
> [docs/BUILD_PLAN.md](docs/BUILD_PLAN.md).

## Why

- **State never lives in an agent.** An append-only, hash-chained event log; `brief` and
  `events_wait` let an agent pick up exactly where it (or another agent) left off after a context
  reset. op_ids make every retry idempotent; a controller lease keeps a second session from
  dispatching the same work twice.
- **Policy-neutral.** Nacra provides mechanisms (CEL policy hooks, verdict classes, `stop_when`,
  placement constraints, approvals) and no built-in rules. You write `policies/*.cel` and
  `campaign.yaml`.
- **Honest verdicts.** Outcomes and audited verdicts are separate. `VOID` and `INFRA` carry no reward
  (absent, never 0); evidence is keyed to the task subtrees it depends on, so editing tests marks
  exactly the affected trials `STALE`. `GENUINE_*` verdicts carry the adapter's raw reward, even
  when a human overturns the grade (a `GENUINE_FAIL` of a run that passed keeps its 1.0): such a
  record is flagged `contradicts_outcome` (and warns), and so is the trial (in the `trials` view,
  its `/v1` and `--json` form, and `nacra trials get|list`), so leave flagged rows out when you
  average rewards (`... FROM trials WHERE NOT contradicts_outcome`).
- **Rollouts you can query.** One seekable `tar.zst` bundle per trial with content-addressed large
  files, stored on a filesystem or S3-compatible storage, and a Parquet catalog you query with DuckDB
  (`nacra query`: the `trials` view holds each trial's audited verdict and reward; `verdicts` keeps
  every record, proposals included).
- **Your accounts, safely.** Bring your own logins and API keys; Nacra injects a credential into one
  trial in a tmpfs, never logs it, and scrubs every bundle for it before upload.
- **CPU only.** Your GPU inference server is just another OpenAI-compatible endpoint.

## Quick start (v0.1 pre-release)

Runs on a laptop with Python and git; no container runtime and no model account needed.

```bash
uv tool install nacra            # or, from a checkout: uv sync && source .venv/bin/activate
nacra init --token-file ~/.nacra/owner.token    # ~/.nacra, your user and its first token (0600)
cat > ~/.nacra/config.yaml <<'YAML'
client: {token_file: owner.token}   # your CLI reads your token here; never export it
worker: {command_allow: [python3]}  # programs the command harness may start on this worker
YAML
nacra serve &                    # nacrad on 127.0.0.1:7733: HTTP API + MCP at /mcp, one process
nacra token create --role worker --token-file ~/.nacra/worker.token
nacra worker --token-file ~/.nacra/worker.token &    # runs trials in ~/.nacra/work

nacra examples ./nacra-examples                       # a toy task, two campaigns, example policies
nacra task import ./nacra-examples/tasks/hello --name hello
nacra policy put ./nacra-examples/policies/*.cel      # Nacra ships no rules; these are examples
nacra campaign apply ./nacra-examples/campaign.yaml           # dry run: shows the plan
nacra campaign apply ./nacra-examples/campaign.yaml --apply
nacra trials list --campaign example                   # queued -> running -> committed
nacra brief
nacra query "select arm, verdict, count(*) from trials where state != 'cancelled' group by all"
```

The toy task (`tasks/hello`; its README explains the task layout) runs `python3 environment/agent.py`
through the `command` harness, which ends by writing `result.json`. A committed trial's outcome
becomes a proposed verdict, and the campaign binds the example confirm policy `confirm_completed`,
which ratifies it as `GENUINE_PASS` or `GENUINE_FAIL` with its reward. Without a confirm policy,
verdicts stay `PENDING` until a human runs `nacra verdict ratify <trial>`. Trials that
`stop_when: decided` cancelled once a task's result could no longer change keep verdict `PENDING`
too, so the query leaves cancelled trials out (`brief` counts verdicts the same way). `campaign-harbor.yaml`
adds a Harbor arm; it needs a container runtime on the workers (Docker, Podman or another OCI
runtime) and one of your accounts (`nacra account add`).

Connect an agent with **its own sub-token**, never your owner token. An agent session can drive
campaigns but never ratifies verdicts, approves plans, mints or revokes other tokens, or rewrites the
approval, confirm and verdict policies that guard it; any process holding your token is you.

```bash
nacra token create --role controller --agent claude --harness claude-code \
  --token-file ~/.nacra/agents/claude-code.token
claude mcp add --transport http nacra http://127.0.0.1:7733/mcp \
  --header "Authorization: Bearer $(cat ~/.nacra/agents/claude-code.token)"
```

`nacra hookup` prints the same for Codex, Gemini CLI and Antigravity CLI, with the paths of your
Nacra home. Antigravity CLI (`agy`) takes only stdio (`command`) and Streamable HTTP (`serverUrl`)
servers, not Gemini CLI's `httpUrl`, so its snippet (for `~/.gemini/config/mcp_config.json` or
`<workspace>/.agents/mcp_config.json`) starts the stdio shim, `nacra --url <url> mcp --harness
antigravity --token-file <agents>/antigravity.token`; headless `agy -p` also needs an allow rule
`mcp(nacra/*)`. An
agent sees the MCP tools its sub-token's role may call: a controller drives campaigns, and an agent
that edits tasks needs `--role builder`, which sees the workspace tools instead. An
agent's session is its sub-token: it keeps its leases across reconnects, and two agents need two
sub-tokens. Restarting nacrad ends every HTTP MCP connection (the error says `Session not found:
... reconnect`); clients that reconnect by themselves carry on, others need a reconnect from the
harness, and the stdio shim is not affected. The stdio shim (`nacra mcp`) reads the agent's token only from `NACRA_TOKEN` or
`--token-file`, never from `client.token_file`, and refuses a token that is not an agent sub-token.
A `NACRA_TOKEN` that is set but empty (say `NACRA_TOKEN=$(cat file)` with a missing file) is an
error (exit code 2) for the CLI and the shim alike, never a fall back to `client.token_file`, which
holds your owner token; unset the variable to use the file. Spaces and line feeds around the token
are dropped; one with a space or line feed inside, or an empty token file, is the same kind of error
(exit code 2, also for `nacra worker`), not a control plane to retry.
Over HTTP (`/mcp`) a human's own token still works, but every change made with it carries a warning
and `brief` shows an `error` item, both to that agent session and to the human whose token it is
(for a week after the last such call, while the token is valid; a human owner sees every user's);
`control.mcp_require_sub_token: true` in `config.yaml` refuses it.

## Security notes

- **The `command` harness is arbitrary code on the worker.** Its program, and whatever the task
  gives it to run, runs as the worker's OS user and can read what that user can read (token files,
  credential sources). A worker starts only programs listed in `worker.command_allow` (empty by
  default: none; `"*"`: any). Wrap trials with `worker.command_sandbox`, an argv prefix such as a
  dedicated OS user (`["sudo", "-n", "-u", "trials", "--"]`), a user-namespace sandbox or a
  container runtime you configure, or give the worker its own OS user. The adapter itself reads
  the trial's `result.json` back as the worker's user, so it reads it only as a regular file in the
  output dir: a symlink (to a file the worker's user can read), FIFO or device named `result.json`
  is an invalid result, never read through.
- The worker keeps its own token away from trials: it reads it from `--token-file`, drops
  `NACRA_TOKEN` from its environment and makes itself non-dumpable, and each trial's supervisor
  starts with an empty environment and is non-dumpable too, so a trial cannot read the token
  through `/proc`. Files the worker's user can read are protected only by the sandbox.
- Trials that run as one OS user can read each other's environment (`/proc/<pid>/environ`) and
  credential files, so an account credential injected into one trial is readable by the others,
  on that worker and on other workers of the same user on the host. A worker scrubs each bundle for
  the credentials of every trial it ran meanwhile, so a trial that copies a sibling slot's value is
  quarantined too; it cannot know other workers' values. Run trials that use accounts under
  `worker.command_sandbox` (a per-trial OS user, or a container runtime such as Docker or Podman),
  or where no other trial runs as the same OS user.
- An account's `base_url` names the endpoint only (`https://api.example.com/v1`): every user reads
  it in `account.set` events and the trial gets it as `NACRA_MODEL_BASE_URL`, so `account add`
  refuses one with a user name or password (`user:pass@`), a query or fragment parameter named like
  a credential (`api_key`, `key`, `token`, `sig`, ...) or holding a key-shaped or long opaque value
  (a bare `?<token>` or `#<token>` and `;`-separated items included), or any other key-shaped
  text, percent-encoded or not, and one that is not an `http`/`https` URL. Put the key in the
  account's credential (`--env VAR` or `--file PATH`). A `base_url` stored before this check is
  shown, and sent to the worker, without its user name, password and keys.
- Trials that use an account run only on hosts registered by the account's owner: the worker
  resolves the credential on its own host, so it is always the owner's own.
- A worker runs only its own user's trials unless `worker.accept_from` lists other users (or
  `"*"`). A worker that accepts other users runs their code, and their agents' code, as your OS
  user: sandbox it with `worker.command_sandbox` (a container runtime you configure, such as Docker
  or Podman, or a dedicated OS user). `accept_from` is the worker owner's protection; as a launcher,
  bind a placement policy to keep your trials on your own hosts (placement policies see `host.user`,
  `host.accepts` and `launcher.user`; `examples/policies/own_hosts_only.cel` is an example, not a
  default). Against your own agents such a policy holds only when the home binds it: list it under
  `policies: {required: {placement: [own_hosts_only]}}` (a spec cannot drop it, and only a human may
  write it), or add `placement` to `control.human_only_policy_hooks`. Otherwise your agent sessions
  may leave it out of a spec, and may rewrite a placement policy that you (their own user) wrote last.
  A policy that already exists when you list it must have been put by a human owner (or come from
  `policies/<name>.cel` while no API put replaced it): one an agent or another user wrote last fails
  closed until a human owner reviews it and puts it again (`nacra policy show own_hosts_only >
  own_hosts_only.cel`, then `nacra policy put own_hosts_only.cel --if-version <v>`; plan warnings
  and `brief` name it). `policy show` prints control and bidirectional characters as CEL escapes
  (`\u001b`, `\u202e`; the same logic), so what you review on the terminal and in the file is the
  policy in force, and it says on stderr when it escaped any. `nacra policy sync` does not apply an edited `policies/<name>.cel` over a
  version put through the API: it lists the file as not applied (also in `brief`), and
  `--adopt <name>` records it.
- Policy bindings in a campaign spec are chosen by whoever applies the spec, agents included, but
  an agent session may only tighten the hooks in `control.human_only_policy_hooks` (approval,
  confirm and verdict by default): an apply that adds a confirm binding (a new campaign's count as
  added), or drops an approval or verdict binding, is `core.principal.human_only` for it, and
  approval policies see `campaign.policies` and `plan.policies_added` / `plan.policies_removed`.
  Guards take their thresholds from the spec, so on an applied campaign that binds a policy under
  one of those hooks an agent session may not change `params` or `budget` at all (any key, even to
  tighten; `core.principal.human_only` names the keys); approval policies see
  `plan.params_before` / `plan.params_changed` and `plan.budget_before` / `plan.budget_changed` if
  you want a finer rule. Read thresholds from `params` or `budget`, not from other spec fields
  (`labels`, `priority`), which the applier still chooses. A threshold on one plan's size
  (`plan.create`) bounds one change, not the campaign: an agent may still raise `k` or add arms or
  tasks in several small plans, each under it. Bound a total with a total, such as
  `plan.create + plan.keep` (the trials the campaign asks for once the plan applies; ended trials it
  no longer asks for are not counted), or with `budget.max_trials`. An agent's dry run of such a spec warns
  and marks the plan `human_only` (no approval lets the agent apply it; you apply it yourself). To
  enforce a guard, bind it in `config.yaml` on the control host: for example, to require a human
  before an agent's campaign runs a command harness, copy
  `examples/policies/command_harness_needs_owner.cel` into `policies/` and list it under
  `policies: {required: {approval: [command_harness_needs_owner]}}`. That is an example binding,
  not a default. What it guarantees: every campaign is evaluated with each required policy (a spec
  cannot drop it), a required policy that is not defined, or whose content was last set by anyone
  but a human owner or a policy file, fails closed (owner-class plans, no placement, verdict changes
  denied, no confirmation by policy), and only a human owner may create or replace a policy whose
  name is listed there, under any hook, so its content is a human owner's (an agent session gets
  `core.principal.human_only`, another human `core.policy.required`). Approval, confirm and verdict policies
  are human-only to write as well (`control.human_only_policy_hooks`); other placement and qualify
  policies stay agent-writable.
- Approval is judged for whoever applies. Applying a stored plan (`plan_id`) evaluates the approval
  policies again for the applier and keeps the stricter class, so an agent cannot apply a plan its
  human's dry run made under a laxer class; an owner-class result needs an owner's approval
  (`campaign apply --apply` exits 4 and names `nacra approve`). A stored plan holds only while
  what its class was judged on does: once a bound approval policy changes, a required policy
  starts or stops failing closed, or the campaign is applied again, applying or approving it is
  `plan_stale` and the CLI's next dry run plans afresh. Only
  the user who made a plan, or a human owner, applies it (`core.plan.owner`): plan ids are not
  secrets, and the applier becomes the launcher and, for a new name, the campaign's creator.
- **Tasks are shared.** In v0.1 every builder and owner, agent sessions included, may open a
  workspace on any task and commit to it (there is no per-task ownership; `task import` is
  human-only), and an edit makes every user's evidence that depends on the changed subtrees STALE.
  Give the builder role only to users and agents you trust with every task.
- **Owners can act as any user.** An owner may mint a token for another user (`nacra token create
  --user <user>`); whoever holds it acts as that user, that user's accounts included. Give the owner
  role only to people you trust with every user's accounts.
- **Text others wrote is shown escaped.** Task labels, policy sources and texts, reasons, notes,
  warnings, error details and query rows come from principals and trials, so the CLI shows control,
  bidirectional and tag characters as visible escapes (`\x1b`, `\u202e`) instead of letting them
  move the cursor, set the window title, write the clipboard or reorder text. Nor can a line feed in
  such text start a line of its own: one-line fields (a reason, a decision's text, a table cell,
  an error's details, a warning, which can quote a task file's path) show it as `\n`, and `brief` prints the last checkpoint as an indented block
  (every line after `  | `), as `journal list` prints its entries and an error the lines of its
  message after the first, so a checkpoint cannot pass a `hint:` or `attention:` line off as
  Nacra's. `--json`
  writes them as `\uXXXX` escapes, and `rollout read` writes the exact bytes only when redirected or
  with `--out`.
  New policy sources and task label values refuse them (a CEL string literal can use an escape).
- **nacrad speaks plain HTTP.** It listens on `127.0.0.1:7733` by default and serves no TLS, so
  tokens cross the network in the clear unless something else encrypts them. For workers and agents
  on other hosts, keep it on loopback and put a TLS reverse proxy you configure in front of it, and
  set `server.public_url` to the proxy's URL (the MCP endpoint accepts only the Host names it knows,
  and answers 421 to others). A minimal example with Caddy, which obtains the certificate itself:
  ```
  cp.example.org {
      reverse_proxy 127.0.0.1:7733
  }
  ```
  with `server: {public_url: https://cp.example.org}` in `config.yaml`; workers then run with
  `nacra --url https://cp.example.org worker ...`. Any other proxy works the same way: forward
  every path (`/v1`, `/mcp`, `/healthz`), keep the Host header, and allow at least 70 s for an
  answer (`events_wait` and lease polls hold a request for up to 55 s).
  A proxy whose certificate comes from a private CA (Caddy's `tls internal`, a self-signed or
  company CA) is not trusted by default: a CLI, worker or MCP shim then fails with `unavailable`,
  `reason: tls` ("the TLS handshake ... failed: certificate verify failed"). Trust that CA by
  setting `SSL_CERT_FILE` to a PEM bundle that includes it (or `SSL_CERT_DIR` to a directory of CA
  certificates hashed with `openssl rehash`; a plain directory holding the certificate is not read)
  in the environment of each of those processes; the bundle replaces the default CA list, so add the
  public CAs to it too if the same processes reach other HTTPS services (a presigned blob store URL).
  An `http://` URL pointed at a TLS endpoint fails with "nothing that reads as HTTP came back", and
  the fix names `https://`.
- **Slow clients.** nacrad answers a request body that stops coming with 408 (`timeout`) once no
  bytes came for `limits.request_body_timeout_s` (30 s), or once a JSON body took
  `limits.request_body_total_s` (120 s) in all (a proxied upload `PUT` may take longer while it
  keeps sending), so a valid token cannot hold a connection and its buffered body for good. It caps
  open connections only when you set `server.limit_concurrency` (unset by default: every long-poll
  and worker holds one), and it has no timeout for a client that is slow to send its request
  headers. A control plane reachable from networks you do not trust sits behind a reverse proxy that
  bounds header and body times and connections per client. These are owner defaults of round 7,
  resource bounds you can change in `config.yaml`.
- **MCP sessions.** Each MCP session on `/mcp` costs nacrad about 120-180 KB of memory (measured
  with a `tools/list` on each: 1000 sessions added about 177 MB of RSS), so the default total bound
  can hold about 180 MB. One token keeps at most `limits.mcp_sessions_per_token` (16) sessions: when
  it opens one more, its least recently used session is ended (a later request with that id gets
  HTTP 404 saying why), so a token cannot fill the server, and other tokens' sessions are never
  touched. At most `limits.mcp_sessions_max` (1000) are open in all; past that, a caller whose user
  holds the most sessions ends that user's own least recently used one, and otherwise the least
  recently used session of the user holding the most is ended to make room (tokens are free to
  mint, so one user cannot keep everyone else out). A session with a call in flight (a long
  `events_wait`) is ended only after the idle ones, and then still gets its call's answer; a
  session answers only the token that opened it. A session ends after `limits.mcp_session_idle_s`
  (30 min) without a request, and one that made no request after its initialize once it is
  `limits.mcp_session_unused_s` (120 s) old; both are checked when another session opens, not on a
  timer, so with no new session an unused one stays open until then. Not every MCP client opens a new session after that
  404 by itself (the MCP Python SDK's client does not); for those, rebuild the client or use the
  stdio shim (`nacra mcp`). These are safe defaults of round 8, resource bounds you can change in
  `config.yaml`; many agents on one token (not recommended: give each its own sub-token) need a
  higher per-token bound.
- **What the scrubber catches.** Every credential Nacra injects is searched for exactly (raw,
  JSON-escaped, base64, hex, case-changed, UTF-16, UTF-32 and percent-encoded forms); any hit
  quarantines the trial. The default token patterns also catch provider API keys (Anthropic, OpenAI, OpenRouter, Google), GitHub and
  Slack tokens, AWS access key ids, OAuth refresh-token fields and bearer headers. They miss PEM
  private keys and JWTs unless you set `worker.scrub.patterns: extended`, AWS secret access keys and
  other unprefixed secrets you did not inject, reversed, split or re-encoded echoes, and a key that
  sits inside random-looking base64 data, between long random-looking ids joined by `/`, or between
  long pieces of mostly short capitalised words and digits joined by one separator
  (`-AddTheNewApiKeyToCi2-`; CamelCase pieces such as `-HotfixQ4Release2026-` count as text)
  (counted as data, so screenshots in a trajectory do not quarantine; inject your keys so they are
  canaries, found everywhere). Add your own
  patterns with `worker.scrub.extra` and silence known false positives with `worker.scrub.allow`
  (see docs/INTERFACES.md section 8).

## Resource-aware scheduling

By default each host runs `slots` trials at once, whatever they need. Agent trials mostly wait on a
model: they hold memory while using little CPU, so a slot count that is safe for the biggest trial
leaves most of a host idle. Three opt-in mechanisms pack hosts tighter without risking an OOM kill.

**Declare what an arm's trials need** (`campaign.yaml`):

```yaml
arms:
  - name: model-a
    harness:
      kind: harbor
      version: "0.27.0"
      agent: terminus-2
      resources: {memory_mb: 4096, cpus: 1}
```

Tasks in one suite often need very different amounts. Harbor tasks already say what they need in
`task.toml` (`[environment]` `memory_mb` and `cpus`); `from_task: true` uses those, task by task:

```yaml
      resources: {from_task: true}            # each task's own [environment] memory_mb and cpus
      resources: {from_task: true, cpus: 2}   # the arm's values win; the task fills in the rest
```

Each trial records the values it resolved to. A task that declares neither counts only against
slots. Arms without `from_task` never read `[environment]`, so their trials key as before.

A host then takes a trial only while the `memory_mb` of its active trials plus the new one fits in
its memory less `scheduler.memory_reserve_mb`, and their `cpus` fit in its CPUs times
`scheduler.cpu_overcommit` (`core.resources`). Memory is never overcommitted; CPU is, because waiting
trials leave it idle. Give hosts more `slots` than before (`slots` stays a hard cap). Trials without
`resources` count only against slots, as before.

**Pack by what trials really use.** The worker records each trial's peak memory as
`metrics["resources.mem_peak_bytes"]` (Linux: the trial's process tree and its containers' cgroups).
With `scheduler.memory_basis: observed`, a trial's memory counts as the p95 of the latest peaks of its
campaign, arm and task version plus `scheduler.observed_margin`, once `scheduler.observed_min_samples`
of them exist (until then, and for every new task version, its request):

```yaml
# config.yaml on the control host
scheduler:
  memory_reserve_mb: 1024      # kept free on every host for its OS and worker
  cpu_overcommit: 4            # declared CPUs per real CPU
  memory_basis: observed       # or request (the default)
  observed_margin: 0.25
  observed_min_samples: 5
```

To see the peaks your tasks reach:

```bash
nacra query "select t.task, t.arm, count(*) as n,
  round(quantile_cont(cast(json_extract(g.metrics, '\$.\"resources.mem_peak_bytes\"') as double), 0.95) / 1048576) as p95_mib,
  round(max(cast(json_extract(g.metrics, '\$.\"resources.mem_peak_bytes\"') as double)) / 1048576) as max_mib
  from trials t join grades g using (trial_id)
  where json_extract(g.metrics, '\$.\"resources.mem_peak_bytes\"') is not null
  group by all order by all"
```

**Guard on live memory.** Workers send their live load with each lease poll (`MemAvailable`, memory
pressure, CPU idle). `core.resources` also refuses a host whose available memory does not cover a
trial's memory plus the reserve, and placement policies may read the load as `host.load`, for example
`!has(host.load.mem_pressure_some_avg10) || host.load.mem_pressure_some_avg10 < 10.0`.
`nacra explain` (`explain_placement`) shows the load and says which resource is short.

**Measured effect.** `scripts/bench_packing.py` drives the real scheduler with simulated time: 4 hosts
of 8 CPUs and 16 GiB, 400 trials from two arms that declare 4096 and 1024 MiB but peak around 900 and
300 MiB, each running 2-15 minutes:

| Mode | Trials running per host | Makespan | Highest real memory on a host |
| --- | ---: | ---: | ---: |
| slots only (3 slots: safe for 4 GiB trials) | 2.9 | 4.85 h | 5.0 GiB |
| `core.resources` by request | 5.4 | 2.62 h (1.85x) | 5.7 GiB |
| by observed peaks | 10.2 | 1.38 h (3.51x) | 9.7 GiB |

The gain depends on how far declared memory is from real use; run the script with your own numbers
(`--big-mb`, `--big-peak-mb`, ...).

## Fast sandbox starts

Measured on one host (Docker 29, Harbor 0.27, a `python:3.12-slim` task with one `pip install` and a
5 s solution, one slot):

| Harbor teardown | Environment setup | Trial total |
| --- | ---: | ---: |
| deletes its image (Harbor's default) | 9.0 s first, then about 4 s | 32.0 s first, then about 27.3 s |
| `--no-delete` | about 3.8 s | about 22.5 s |

Two things follow.

**Take teardown off the critical path.** Harbor's own teardown took about 5 s of every trial above.
With `defer_teardown`, the worker runs Harbor with `--no-delete` and removes the trial's containers
and the images compose built for it after the trial is committed, in the background, so the slot
takes its next trial at once (a shared base image is never removed):

```yaml
arms:
  - name: model-a
    harness:
      kind: harbor
      version: "0.27.0"
      agent: terminus-2
      options: {defer_teardown: true}
```

On the same host this took a trial from 35.7 s to 31.3 s, with no containers or images left behind.

**Keep the build cache warm.** Only a host's first trial of a task builds cold (9 s here, minutes for
heavy environments): Docker's layer cache survives the image being removed. Do not prune the build
cache (`docker builder prune`, `docker system prune`) on worker hosts between trials; prune it when
the suite changes.

**Large images: lazy loading belongs to the container runtime.** When a task's environment is a big
prebuilt image (Harbor's `[environment] docker_image`), most of the start is the pull. A lazy-loading
snapshotter starts the container before the whole image is local and fetches files as they are read:
[stargz](https://github.com/containerd/stargz-snapshotter) (eStargz images),
[Nydus](https://github.com/containerd/nydus-snapshotter) or
[SOCI](https://github.com/awslabs/soci-snapshotter). DeepSeek's DSec
([arXiv 2609.22978](https://arxiv.org/abs/2609.22978)) reports that agent sandboxes read only 4-13%
of their images at runtime. Each needs the host's runtime set up for it (Docker with the containerd
image store, or containerd and nerdctl) and images converted or indexed with the project's tool.
Nacra needs no change: workers run whatever the host's runtime does.

## Policy versions for asynchronous RL

When a trainer keeps updating the model while rollouts run, each rollout needs the version of the
policy that produced it, so the trainer can weight or drop stale data. Give the arm a
`policy_version` and apply again whenever the trainer publishes a new checkpoint:

```yaml
arms:
  - name: policy
    model: my-policy
    policy_version: step-1200   # a checkpoint id, a training step or a digest
```

`policy_version` is part of no trial's key: applying a new one cancels and creates nothing. Each
trial records the version current when it is leased, which is when its rollout starts. Trials leased
before the change keep theirs. The trial's program sees the version as `NACRA_POLICY_VERSION`, so a
harness can pin its model requests to that checkpoint. Nacra also numbers the versions applied to
each arm (`policy_seq`: 1, 2, 3, ... one more at every change), so staleness is a difference:

```bash
nacra query "select policy_version, count(*) as rollouts,
  (select max(policy_seq) from trials where arm = 'policy' and policy_version = 'step-1500') - policy_seq as behind
  from trials where arm = 'policy' and verdict like 'GENUINE%' and not contradicts_outcome
  group by all order by behind"
```

A campaign that sets `policy_version` needs workers of this release or later: an older worker cannot
read the stamped trial, releases it for another host (`infra/version-skew`) and stops leasing.

## Difficulty-aware sampling

Tasks a policy always or never solves give an RL trainer little signal; tasks near 50% give the
most. Nacra needs no special mode for this: `k` caps a task's samples and a `stop_when` expression
stops a task, cancelling its queued samples, once its first samples show it is not informative.
`examples/campaign-rl.yaml` (`nacra examples`) has the full campaign:

```yaml
arms:
  - name: policy
    k: 16                     # at most 16 samples per task
params: {min_samples: 4, lo: 0.2, hi: 0.8}
stop_when:
  mode: expr
  expr: >-
    arm("policy").genuine >= params.min_samples &&
    (arm("policy").genuine_pass_rate <= params.lo || arm("policy").genuine_pass_rate >= params.hi)
budget: {max_concurrent: 8}   # below the number of tasks, so samples run in waves
```

The trials of one apply are leased sample index first: every task's sample 0, then every task's
sample 1, and so on. So a task is usually decided before its later samples start. Keep
`budget.max_concurrent` below the number of tasks; when every sample runs at once, nothing is left to
stop. The expression sees the same per-arm counts as qualify policies (`genuine`,
`genuine_pass_rate`, `remaining`, ...) and stops the task for every arm; with several arms, combine
them with `&&` or `||` as the comparison needs. In a simulation with six tasks and a cap of 12
(`tests/control/test_difficulty_sampling.py`), the two tasks near 50% got all 12 samples and the four
that were always, never, mostly or rarely solved stopped after 4: 40 trials instead of 72.
## Streaming verified rollouts to a trainer

`nacra rollout follow` prints one JSON line per verified rollout as its verdict is ratified, and a
retraction when a rollout that counted stops counting (a later `VOID` or `STALE`, or an audit that
changes its verdict):

```bash
nacra rollout follow --campaign rl-data --after-seq "$(cat .cursor 2>/dev/null || echo 0)" \
  | python3 consume_rollouts.py --cursor .cursor
```

```json
{"seq": 812, "change": "rollout", "trial": "tr_01...", "campaign": "rl-data", "verdict": "GENUINE_PASS", "reward": 1.0, "task": "t17", "policy_version": "step-1200", "policy_seq": 3, "bundle": {...}}
{"seq": 840, "change": "retract", "trial": "tr_01...", "campaign": "rl-data", "verdict": "VOID"}
```

Only ratified verdicts count, so bind a confirm policy (or ratify by hand) for rollouts to flow.
`examples/consume_rollouts.py` keeps what counts and writes the `seq` of each change it handled to a
cursor file; passing it back as `--after-seq` resumes without duplicates or missed retractions.
Read a rollout's files with `nacra rollout read TRIAL <path>`.

## Sizing notes

These figures were measured on one shared 16-CPU development machine (a VM with a virtual disk)
while other jobs ran on it; they vary with host load and the disk, so compare runs on the same host.
They come from the round-4 soak: one nacrad with `server.db_synchronous: FULL`, two workers with
three slots each (six in all) on short command trials (no work, or 0.05-0.6 s), three reader loops
once a second (`brief`, `results_query`, `trials list` with pages of 1000) and one `events_wait`
follower, for 65 minutes with two restarts; 29,621 trials were committed in all, and the database
held about 25,000 trials in 16 campaigns at the end of the soak (437 MB).

- **Workers:** one `nacra worker --slots N` runs N trials in one process; a fresh worker took about
  170 MB with one slot, 190 MB with two and 230 MB with three (a three-slot worker grew from about
  200 to 250 MB over 80 minutes, and in the round-6 soak a six-slot worker from 247 to 298 MB over
  85 minutes), so prefer one worker per host with more slots over many one-slot workers.
- **Commits:** each trial is 9 events and about 13 small SQLite commits in nacrad with one
  proxied upload (about 10 with the bundle, index, result and trajectory objects of a filesystem
  tier, which used to cost one commit each): the lease, seven phase heartbeats (one event each),
  the upload targets, the commit and the catalog writes it queues; storing an uploaded object
  writes nothing to the database (`scripts/bench_phases.py --commits N` counts them, and
  `--db <home>/nacra.db` prints per-phase medians of a home's trials; phase changes are sent one
  heartbeat request each, so phases shorter than a request measure those round trips). With
  the default `server.db_synchronous: FULL` each one waits for an `fsync`; on disks where that is
  slow (VMs, network block storage) `NORMAL` is far cheaper, and survives a crash of nacrad but can
  lose the last commits on a power loss or an OS crash. On the virtual disk above the in-process
  write benchmark has run between about 250 and 790 trials per minute with `FULL` (the disk's
  `fsync` latency varied between runs) and about 3,600 to 5,200 with `NORMAL`.
- **Throughput ceiling:** one nacrad is one Python process, and a trial costs it about 0.11
  core-seconds. With `FULL` and no readers six slots committed about 500 trials per minute with
  nacrad at about one core (three slots: 427, one slot: 220); on a disk with slow `fsync` the disk
  is the limit first (300-308 per minute at half a core in an earlier run). SQLite and Parquet work
  runs outside Python's interpreter lock. Trials that run for seconds or minutes stay far below
  that; campaigns of near-instant trials are bounded by it. The soak held 307-364 per minute (mean
  344) for 65 minutes with the readers and the follower below, with no downward trend.
- **Queues that cannot run:** 2000 queued trials that no host could run (a placement policy that is
  false), 2000 that a token cap held back (`max_concurrent_trials` 0) and 1000 behind a cap of 2,
  all at a higher priority, left the rate of the campaigns behind them unchanged (352 per minute
  against 336-347 before), and a `max_usd_per_day` cap far from reached cost nothing measurable (490
  against 499 per minute). Idle with such trials queued, nacrad used about 1% of a core. A scan
  reads such trials from an index without parsing them and remembers refused placement groups and
  held tokens. A placement policy that names `trial` costs one evaluation per trial and host: a trial
  it refused is skipped on that host's later polls (after one row read) until the trial or the host
  changes.
- **Planning:** a dry run or apply lists the tasks its spec selects and reads every version from the
  git task store, about 0.8 s per 400 tasks in-process (more under load: the soak saw 1.5-3.6 s).
  That runs before the write transaction; inside it the plan only checks that no task head moved
  meanwhile (one ref listing, else it lists again), then diffs the campaign's trials, judges the
  approval class and records the plan: a median of 68 ms of the write lock for a dry run of 400
  tasks (800 trials) against 800 ms before, in-process on this machine
  (`scripts/profile_plan.py --tasks 400 --runs 3`). Dry runs are still not free: under load each one
  costs about as much CPU as the listing.
- **Reads:** reads never wait for writes, and writes never wait for catalog queries (a commit
  appends catalog part files; compaction runs in the background), but they share nacrad's one
  Python process with them, so every reader costs commits (one process for everything is a known
  limit of this version). With six slots and `FULL`, the three readers at one call a second cut the
  commit rate by about 15%, and three clients looping with no pause cut it by 16% over `brief`, by
  47% over `results_query` (nacrad then used more than three cores: DuckDB runs its own threads)
  and by 84% over `trials list` with pages of 1000 (0.4 s and 2 MB a page). A global `brief` reads
  every campaign: in the soak it took about 150 ms early and 300-430 ms once the home held about
  25,000 trials, against 20 ms for `brief(scope='campaign:<name>')`. In round 8's soak (about 37,000
  trials, 340 commits a minute) a global `brief` took a median of 169-175 ms and a p99 of 494-606 ms
  (round 7: 83-117 and 260-302 ms; the other load on the shared host differed, so the comparison is
  rough). Its database reads now use
  indexes bounded by what they count: on a copy of the soak's database (37,201 trials in 24
  campaigns) they took a median of 230 ms before that change and 28 ms after, in-process
  (`scripts/profile_brief.py`, 15 runs each); on a copy of round 8's soak database (36,701 trials in
  21 campaigns, 34,196 trial leases) a median of 36-38 ms, the same before and after round 8's
  per-host, indexed lapse check, which itself took 1.5 ms against 3.3 ms for the fleet-wide scan it
  replaced (47 hosts). A loop should
  still ask for the campaign it works on. A `brief` is cached per caller until the next commit (or
  for 1 s), so repeating it between commits is cheap, but under a steady stream of commits, and for
  `trials list` and queries, every call is computed again. `trials list` returns pages of at most
  1000 trials (`--after` continues); prefer `results_query` aggregates or `campaign_get` counts to
  paging through trials.
- **Request bodies:** nacrad reads a request body of at most `limits.request_max_bytes` (4 MiB by
  default) on `/v1` and `/mcp`, and parsing JSON costs far more than its size. In the round-7
  red-team run a 4 MiB body of small values took 117-360 ms to parse and 122-185 MB of memory at its
  peak (about 30-45 times the body), and one viewer token sending such bodies from four threads
  slowed every other request about 100 times (`/healthz` at a median of 479 ms, an owner's
  `trials list` 541 ms, against 4 ms). `/v1` now parses a body in a worker thread, never on the event
  loop, and bodies over 64 KiB one at a time in a slot of their own, so a flood of them neither takes
  the request threads nor parses several at once. A parse still holds Python's interpreter lock all
  along, so other requests still wait for the parse that runs: in-process on a shared machine, with
  four such threads, `/healthz` answered at a median of 6-34 ms against 29-273 ms before, and an
  owner's `trials list` took 0.3-0.8 s against 0.6-0.9 s. The MCP SDK parses `/mcp` messages on the
  event loop. The bound that helps is the size: on a small control host, or one whose tokens people
  you do not fully trust hold, lower `limits.request_max_bytes` (at least
  `limits.outcome_max_bytes` plus 1 MiB, about 1.1 MiB by default).
- **Waiting:** wait with `events_wait` instead of polling. It answers as soon as one matching event
  exists, so under a steady stream of commits a caught-up follower with no `kinds` filter makes one
  call per event: in the soak one such follower made about 50 calls a second and cut the commit rate
  by about 23% (324-331 against 423-425 per minute). Pass `linger_s` (0.5 s collects the events of
  half a second in one page, about two calls a second) or a `kinds` filter such as
  `trial.committed`. The MCP `events_wait` tool and `nacra events --follow` linger 0.5 s by
  default; `/v1` answers at once unless a client passes `linger_s`. A call lingers until `linger_s`
  after its first event was appended, so the events appended during the previous answer's round trip
  wait for the rest of their window; only a backlog comes back at once: a full page, or events older
  than `linger_s` (a follower catching up). In round 7's soak, before that rule, a caught-up `/v1`
  follower with a 0.5 s linger answered the round trip's 1-2 events at once and alternated them with
  lingered pages: 2.55-2.67 calls a second at 21 events a call, 28-31% of the calls with 2 events or
  fewer. With the rule, in-process at 54 events a second (the soak's rate), it made 2.0 calls a
  second at 26.5 events a call and no call with 2 events or fewer, against 2.3-2.5 calls and 21-23
  events before in the same runs (not yet measured in a soak). A lingering call sleeps through
  the commits of its window and reads the log once at its end (earlier only when enough commits
  came that the page could be full), checking the caller's token once a second, so its cost is
  about one page read and one token check per call. Until this change it read the log and checked
  the token once per new event, and in the round-5 soak a 0.5 s follower then still took 5-12% of
  a core and 4-9% of the commit rate (about half of what one without a linger took). In the
  round-6 soak (6 slots, 1 Hz readers, adjacent windows) a `/v1` follower with a 0.5 s linger made
  1.88 calls a second with 29 events a call and cost 2.2% of the commit rate and 2 points of CPU
  against no follower (357.6 against 365.5 commits a minute), and one with no linger about 14% and
  21 points (313.6 a minute); the MCP tool's default linger made 1.83 calls a second.
- **Memory:** nacrad's resident memory grows with the size of the home, with how many requests
  run at once and with its uptime, and no soak so far saw it level off. In round 4's soak (18-29
  minutes per process) a process on a fresh home went from 195 MB to 530 MB in 18 minutes; after
  loops of heavy queries the high-water mark was 1,025 MB (725 MB at rest). Rounds 5 and 6 (6 slots,
  1 Hz readers and a follower) measured 5-9 and 5.1 MB a minute. The round-7 soak ran a heavier load
  (6 slots on 4 workers, 1 Hz readers, a 0.5 s follower and 40 more hosts polling, about 360 commits
  a minute) and measured, by default, 9.2 MB a minute over 35 minutes, from 403 MB to a peak of 748
  MB at 30 minutes, with a high-water mark of 816 MB; a restarted process went from 215 to 463 MB in
  its first 30 seconds (101 threads within 10 s) and reached a high-water mark of 865 MB within 7
  minutes. The round-8 soak, at round 7's load and rate (341 commits a minute), measured 5.2 MB a
  minute by default over 52 minutes, with a high-water mark of 839 MB; the round-10 soak, at 346
  commits a minute, measured 9.7 MB a minute by default over 40 minutes (10.5 over the first half),
  with a high-water mark of 911 MB: expect about 5-10 MB a minute by default and a high-water mark
  up to about 0.9 GB within the first hour at about 350 commits a minute (load on the shared host
  differed between rounds). The growth is resident memory in
  glibc's per-thread allocator arenas (fragmentation), not
  live objects. nacrad serves requests on up to 256 threads (100-170 were in use in round 7), glibc
  gives each thread that allocates its own arena (up to eight per CPU: 127-136 there), and the churn
  of large transient buffers (pages of trials of about 2 MB, event pages, plans) leaves free chunks
  pinned between live ones, so the arenas' resident size keeps rising: their heaps went from 21 to
  338 MB, the whole slope, while the traced Python heap (7.4-8.4 MB), SQLite's allocator (5.8-6.2
  MB), the catalog's DuckDB (0.7-2.1 MB) and glibc's main heap (31-38 MB) stayed flat. Over 3
  minutes of one report window glibc counted only 76-88 MB in use while the arenas' resident heaps
  grew from 194 to 322 MB: free memory that stays resident, not live data. Stopping the load for 100
  s gave back 26 MB in round 6. The benchmark's `rss` scenario below shows the same arenas: 128 of
  them held about 420 MB, 90% of it free. nacrad changes no allocator setting by default (the
  default is an owner decision still open: capping the arenas, or fewer request threads, which long
  polls need); what to do:
  - For a home that runs for long, cap glibc's arenas: `server.malloc_arena_max: 2` in
    `config.yaml`, which makes nacrad call `mallopt` for the cap when it starts, or
    `MALLOC_ARENA_MAX=2` in nacrad's environment (for a systemd unit,
    `Environment=MALLOC_ARENA_MAX=2`). The environment variable wins when glibc takes it as a cap:
    a whole number from 1 read as glibc reads it (leading spaces and a `+` allowed, `0x2` hex and
    `010` octal count, nothing may follow the digits). One that is set but empty, `0`, negative,
    `2 ` with a trailing space, `08`, too large for 64 bits or not a number caps nothing in glibc,
    so nacrad then applies the setting and warns. glibc only, ignored with a warning elsewhere. In round 7 the cap of 2 cut the slope to a third (3.0 MB a
    minute, 2.9 over the last 10 minutes; round 6: 2.8-3.2) at 14 more points of CPU (108% of a core
    against 94% at the same commit rate), and the growth moved into glibc's main heap (59 to 106
    MB), but did not stop. nacrad also asks glibc to give free arena memory back every minute
    (`malloc_trim`), which takes 20-130 MB off in the benchmark and little in the soak. A fixed mmap
    threshold (`MALLOC_MMAP_THRESHOLD_=131072` in the environment) grew 4.2 MB a minute (1.9 over
    its last 10 of 18 minutes) at 12 more points of CPU: an option to try where the arena cap does
    not help, but not measured long enough to recommend. Both together (`MALLOC_ARENA_MAX=2` with
    `MALLOC_MMAP_THRESHOLD_=131072`) grew 3.2 MB a minute over 52 minutes in round 8 (4.4 over its
    last 10) at about 16 more points of CPU (121% of a core against 105%). With the arena cap, alone
    or with the threshold, expect about 3-4 MB a minute at about 15% more CPU; neither levels off.
  - Run nacrad under a service manager that restarts it, with a memory cap above your budget (for
    systemd, `Restart=always` with `MemoryMax=`), or restart it on a schedule. Restart grace keeps
    every active trial lease for one TTL from the restart (it extends leases with a longer TTL, such
    as a workspace's task-edit lease or a controller lease, only by the time nacrad was down: all
    of it after a clean stop (SIGTERM, SIGINT), and after a crash a lower bound of it, from one
    `leases.heartbeat_s` after its last liveness tick, so an abandoned one still lapses even in a
    crash loop: docs/INTERFACES.md section 4) and workers and agents retry, so a
    restart costs a few seconds: in the round-5 soak nacrad answered again 2.6-3.6 s after a
    kill -9 or a SIGTERM (round 6: 2.6 and 3.8 s), and every trial in flight committed on its first
    attempt.
  - Budget by rate, not by a fixed size: under a load like round 7's (about 360 commits a minute
    with readers and a follower) count about 10 MB a minute of uptime by default (about 3-4 with the
    arena cap) on top of a start of 200-400 MB, which reaches 1 GB within one to two hours, and set
    the service manager's cap and restart policy from that. Add catalog queries, which can use up to
    their DuckDB memory limit on top (`limits.query_memory_limit`, 1GB by default; a size such as
    `512MB` or a share such as `25%`; lower it on a small control host, but to no less than about
    128MB: nacrad's start-up check refuses a limit under which a fresh catalog cannot be queried and
    compacted, anything under about 100MB with DuckDB 2.0), and 160-300 MB per worker
    process (a six-slot worker went from 247 to 298 MB over 85 minutes in round 6; round 7's workers
    held 162-197 MB).
  - To find what grows, start nacrad with `NACRA_DEBUG_MEMORY=<seconds>` (off by default) for a
    short run: from once the app is built it traces Python allocations (`tracemalloc`, one frame per
    allocation unless `NACRA_DEBUG_MEMORY_FRAMES=<n>` asks for more, up to 100) and logs a report
    that often, with the 20 allocation sites that grew most since the last one (with more than one
    frame, also the call chains of the first three), next to resident memory, glibc's arenas (the
    address space they mapped, which can exceed resident memory, and on Linux their resident size,
    the figure that tracks the growth), the garbage collector, the database read pool and the memory
    of the catalog's DuckDB (which `tracemalloc` does not see). The report's `traced since tracing
    began` figure counts only what was allocated since tracing started and is still live (7.4-8.4
    MB in round 7), not the whole Python heap. The cost is large, so a traced run is not a
    representative soak: in the round-7 soak (the load above) one frame cut the commit rate by about
    half (176 against 355-366 a minute), each report paused nacrad for 2-5 s (the longest commit
    gap around it; 12-14 s in round 6, when tracing started with the interpreter), and resident
    memory rose 22 MB a minute while traced (round 6: 25-28); in round 6's soak 25 frames made
    nacrad about 17 times slower (about 21 commits a minute), with 23-50 s pauses, worker lease
    polls that timed out and 120-130 MB a minute. A
    longer interval helps little, since most of the cost is paid per allocation: use 300 s or more,
    keep the run to minutes, and ask for more frames only in a short run once you know which site
    grows.
- `uv run python scripts/bench_control_db.py` measures the write (with events and commits per
  trial), read, contention, query, memory and unplaceable-queue paths on your machine (the last with
  2000 unplaceable and 2000 held trials ahead of a placeable campaign; see its `--help`). Its `rss`
  scenario reports, per round of reader threads next to a writer, where nacrad's memory is:
  resident and high-water, anonymous and file-backed, the Python heap, and glibc's arenas with the
  free memory they hold.

## Backup and restore

A home holds `nacra.db` (SQLite in WAL mode: the event log and every projection), `tasks.git`
(the task store), `store/` (the default filesystem tier of the rollout store), `catalog/` (Parquet
derived from the database and the store), and small files (`config.yaml`, `policies/`,
`campaigns/`, open workspaces under `ws/`). Copying `nacra.db` with `cp` while nacrad writes to
it is not guaranteed to give a consistent database. There is no `nacra backup` command yet; this
is the procedure.

- **With nacrad stopped** (Ctrl-C, or `kill $(cat ~/.nacra/run/nacrad.pid)`), a plain copy of the
  paths below is consistent (`nacra.db-wal` included, if present). Workers keep finished results
  and retry their upload and commit for `worker.result_retry_s` (an hour); agents retry.
- **With nacrad running**, copy the database first with SQLite's online backup (a consistent
  snapshot), then the rest. Content-addressed objects and task commits are only ever added, so
  what you copy after the snapshot holds at least everything it refers to:

```bash
B=/backups/nacra-$(date +%F-%H%M); umask 077; mkdir -p "$B"    # the copy is as private as the home
python3 -c 'import sqlite3, sys; sqlite3.connect(sys.argv[1]).backup(sqlite3.connect(sys.argv[2]))' \
  ~/.nacra/nacra.db "$B/nacra.db"      # or: sqlite3 ~/.nacra/nacra.db ".backup '$B/nacra.db'"
cd ~/.nacra && cp -a tasks.git store policies campaigns ws "$B"/ && rm -rf "$B/store/.nacra-tmp"
cp -a config.yaml "$B"/ 2>/dev/null || true    # if you have one
git -C "$B/tasks.git" fsck --connectivity-only --no-dangling   # copy tasks.git again if this exits non-zero
```

`git fsck` exits 0 for a good copy; without `--no-dangling` it also lists `dangling` objects
(leftovers of rewritten or abandoned commits), which are harmless.

Leave out `catalog/` (rebuilt below), `run/`, `logs/`, `adapters/` (rebuilt on demand) and a
worker's spool (`work/`). Token files kept in the home (`owner.token` from the quick start,
`agents/` from `nacra hookup`) are secrets: they are not in this copy; keep them where they are.
A store tier on an object store is backed up by that store's own means (versioning, replication),
after the database too.

To restore:

1. First stop every worker whose work dir is inside the home (the quick start's worker runs trials
   in `~/.nacra/work`): moving the home takes the spool away from under a running trial, which
   then loses its `result.json` and its run (the worker hands it back as `infra/work-dir-gone`,
   which uses no attempt, and it runs again from the start). A SIGTERM (Ctrl-C in its terminal)
   drains such a worker: its running trials finish first, and a second SIGTERM hands them back at
   once as `infra/worker-shutdown`, which uses no attempt. Or run `nacra pause` (no new trials
   start), let the running ones finish, then stop those workers. Workers whose work dir is outside
   the home can keep running.
2. Stop nacrad, move the home away (`mv ~/.nacra ~/.nacra.before-restore`), copy the backup to
   `~/.nacra`, copy your token files back, and move the worker spool back
   (`mv ~/.nacra.before-restore/work ~/.nacra/`), so a restarted worker cleans up what its last
   run left there (processes, labelled containers, credential homes).
3. Start nacrad and check it, then start the workers you stopped:

```bash
nacra events verify && nacra store verify --deep && nacra catalog rebuild
```

`events verify` checks the hash chain, `store verify --deep` re-hashes every stored bundle
(committed and release bundles) and content-addressed object, and `catalog rebuild` rewrites the Parquet catalog from the database and
the store. For a setup that lives long, give workers a work dir outside the home
(`nacra worker --work-dir DIR`, or `NACRA_WORK_DIR`), so a restore never moves their spool.

What happened after the backup is gone from the log: trials committed or started since are back in
the state they had then. Every lease active in the restored database gets one lease TTL (75 s by
default) from the restart, also one whose time had already run out by the clock. A trial whose
worker still runs it under that lease renews it and goes on, and a worker that still holds a
finished result under that lease commits it (a worker whose work dir is outside the home; one
inside it was stopped in step 1). Every other such lease expires after that TTL as `lease_lost`, which uses up an attempt (unless
no worker ever renewed it: one granted just before the backup does not): the trial
runs again, or fails if that was its last attempt (with `max_attempts: 1`, for example;
`nacra trials retry` runs a failed trial again). Users, tokens, plans and op_ids recorded after
the backup are unknown (mint such tokens again; a resent request runs as a new one). A task head
that `tasks.git` has and the database has not seen is recorded at start (`task.version_created`,
origin `recovered`).

## Documentation

- [docs/design.md](docs/design.md): architecture and data model
- [docs/INTERFACES.md](docs/INTERFACES.md): module contracts, HTTP API, MCP tools, bundle format
- [AGENTS.md](AGENTS.md): how agents should use Nacra and contribute to it
- [examples/](examples/): a toy task, two campaign specs and example policies (placeholders only;
  `nacra examples DIR` copies them out of an installed Nacra)

## Development

```bash
uv sync
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
```

## License

Apache-2.0. See [LICENSE](LICENSE).
