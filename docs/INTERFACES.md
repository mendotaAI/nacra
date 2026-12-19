# Nacra v0.1 interface contracts

This document is the contract between the six module owners of the parallel build phase. The code in
`src/nacra/core/` is the normative form of everything below; when this text and the code disagree,
the code wins and the scaffold owner fixes the text.

- Plan and scope: [`BUILD_PLAN.md`](BUILD_PLAN.md) (authoritative). Architecture: [`design.md`](design.md).
- Shared code: `nacra.core.*` (owned by the scaffold; everyone else reads only).
- `pyproject.toml` and `uv.lock` are frozen: every v0.1 dependency is already declared (section 9).

## 0. Ownership and rules of the parallel phase

| Owner | Directories | Implements (from `nacra.core.interfaces`) |
|---|---|---|
| scaffold | `src/nacra/core/`, `tests/core/`, `tests/conftest.py`, `pyproject.toml`, docs | models, ids, config, errors, wire contracts |
| control | `src/nacra/control/`, `tests/control/` | `EventLog`, `OpLedger`, `LeaseManager`, `ControlAPI` (service), `WorkerAPI` (service), FastAPI app, `HttpControlClient`, `nacrad` |
| tasks | `src/nacra/tasks/`, `tests/tasks/` | `TaskStore` |
| store | `src/nacra/store/`, `tests/store/` | `BlobStore`, `BundleBuilder`, `BundleReader`, `Scrubber`, `Catalog` |
| policy | `src/nacra/policy/`, `tests/policy/` | `PolicyEngine`, `VerdictMachine` |
| worker+adapters | `src/nacra/worker/`, `src/nacra/adapters/`, `tests/worker/`, `tests/adapters/` | `HostProbe`, `CredentialBroker`, `Adapter`, `AdapterFactory`, worker loop |
| mcp+cli | `src/nacra/mcp/`, `src/nacra/cli/`, `tests/mcp/`, `tests/cli/` | MCP server (`MCP_TOOLS`), Typer CLI |
| integration | `tests/e2e/` | end-to-end test on the `command` adapter |

Rules:

1. Edit only your own directories. Need a change in `core`? Ask the scaffold owner; do not patch
   `core` locally. Additive changes (a new optional field, a new event kind) are cheap; renames are not.
2. Depend on other modules only through `nacra.core.interfaces` and `nacra.core` models. Never import
   another module's internals. Wiring happens in `nacra.control` (service construction) and in
   `nacra.cli` (process entry points).
3. Test against fakes of the other protocols (write them in your own `tests/<module>/conftest.py`).
4. No secret values in code, tests, fixtures, logs, events, bundles or MCP output. Use obviously fake
   values such as `sk-test-FAKE` in tests.
5. `uv run pytest -q` and `uv run ruff check .` pass before you hand off. Do not add `__init__.py` under
   `tests/` (we use `--import-mode=importlib`; a `tests/mcp` package could shadow the MCP SDK).
6. The core is policy-neutral: no thresholds, qualification rules, placement rules or model names in
   code. Examples use `model-a`, `X`, `Y`.

## 1. Shared conventions

**Synchronous protocols.** All protocols are synchronous. Async hosts (FastAPI, the MCP server) call
them through `anyio.to_thread.run_sync`, so a 55 s long-poll never blocks an event loop.

**Time.** Aware UTC datetimes only (`nacra.core.clock`). Code that deals with TTLs takes a `Clock`;
tests use `FakeClock` instead of sleeping. Canonical text form: `2026-01-02T03:04:05.123456Z`.

**Ids** (`nacra.core.ids`). Entities: `<prefix>_<ULID>` with prefixes `tr` trial, `cmp` campaign,
`ls` lease, `ws` workspace, `wi` work item, `pl` plan, `h` host, `jn` journal note, `job`, `ses`
session, `up` upload, `tok` token. Decisions: `D-<n>`. Task versions and subtrees: git object ids
(40 or 64 lowercase hex). Digests: `blake3:<64 hex>` over raw bytes or over `canonical_json(obj)`.

**op_id.** Every mutation takes `op_id = "<intent>:<key>"`, built with
`make_op_id(intent, *inputs)` from the inputs that identify the request (never timestamps or random
values), so a retry after a crash or a context reset is the same op_id. op_ids are scoped to the
human user: the ledger key is `(user, op_id)`. The request digest covers the operation, the body
without `op_id` and the caller's agent session. Same user + same op_id + same digest replays the
stored response with `replayed=true`; a different digest (other arguments, or another session of the
same user) raises `OpIdReused` with a `fix` and `reason`: `other_session` when another session of the
user sent the same request under that op_id (`other_session` names it, `null` for the user's own
token; the fix says to include the agent session in the op_id when several agents of one user act,
or to pass `--op-id` with the CLI), `other_arguments` otherwise (an entry recorded before the ledger
kept its sender has no `reason`). The scope stays per user, a safe default: dedupe per session would
change replay for named sessions. A recorded result that no longer holds is never
replayed: a lease grant whose lease ended (`controller_acquire`), a closed workspace
(`workspace_open`), a claim that is no longer held (`work_claim`), a dry-run plan that expired, was
applied, names a task whose head moved since or whose spec now selects other tasks
(`campaign_apply`), a policy or account put whose version is no longer the current one (a later
put replaced it, so re-putting the first content, a revert, is not answered with the first put's
version: `policy_put`, `account_put`; the CLI then sends it again under a fresh op_id, which meets
the `if_version` conflict), a token that was revoked or expired since (`token_create`), a retry while a requested trial can be retried again (it failed
again: `trial_retry`), a cancel while a requested trial is not ended (it was retried:
`trial_cancel`), a proposal that is no longer the trial's open proposal or verdict (it was ratified
or replaced: `verdict_propose`), an import whose version is no longer the task's head (it moved
since, by the same principal: `task_import`; moved by someone else, the same op_id is a `conflict`
instead, see `task_import` below), a commit whose open workspace's files changed since (the
snapshot is no longer the recorded `version`: `workspace_commit`), and a journal note or checkpoint
after which its author (the same user and agent session, or the same user without one) wrote a
newer entry of the same kind in the same scope, the campaign or the global journal
(`journal_append`: the same text again after the author's own newer entry, A, B, then A, is a new
entry; a resend with nothing newer replays, also when another session or user wrote in between,
since the sender had not seen it: a caller that read it since keys a new op_id on the newer cursor;
the CLI, which cannot tell whether its human read it, checks a replayed checkpoint itself:
`nacra journal checkpoint` writes it again, under the next key of the stale chain, when anyone but
the sending session wrote a newer checkpoint in the scope since, and keeps a note's replay, an owner
default of round 6, see section 9)
raise
`OpIdReused` with `stale` set (and `stale_result_id`, the id of the recorded result when it has
one: a plan, lease, journal entry, workspace, task version or token); derive a new op_id (for these
requests the key should include the
`brief` cursor the caller saw). Results that change nothing are not recorded, so the same op_id acts
once there is something to do: an empty `work_claim` and a `workspace_commit` with nothing to commit
(`tree_identical`). An op_id without an intent prefix is accepted with a warning that quotes the
`<intent>:<hash of the inputs>` form. Retention: 14 days.

**Optimistic concurrency.** Rows with a `version` field (starts at 1, +1 per write) accept
`if_version`; a mismatch raises `Conflict(current=..., expected=...)` ("policy 'p' is at version 2
(expected version 1)", or "does not exist (expected version 1)" with `current: null` and the fix to
send it without `if_version`). A put without `if_version` of a name that exists is a `Conflict`
whose fix says to pass `if_version=<current>` (CLI `--if-version`) or choose another name.

**Principals (Amendment 4: team-ready data model).** `Principal` = `user` (the human; always set),
`role` (the role used for this call), `agent_session` (`ses_...` when an agent acted), `harness`
(e.g. `claude-code`), `token_id`, and `host` for worker principals. The control plane builds it from
the presented token; callers never assert it. It is recorded on every event, lease (`holder`), work
item, workspace, task version (`author`), decision, verdict record, plan, campaign and account
(`registered_by`). Tokens are issued per human user; agents get per-agent sub-tokens (`TokenInfo.parent`).
Several users may hold any role, including `owner`. "Human only" operations (ratify, approve
owner-class plans, pause/resume, register accounts, users and tokens; the full list is in section 9)
need `Principal.is_human` (no agent session).
Accounts are owned by one user (`Account.owner`) and are usable only for trials that user launched
(`Trial.launched_by.user`); rule id `core.account.owner`.

**Errors** (`nacra.core.errors`). Wire form: `{"error": {"code", "message", ...details}}`;
`error_from_dict` rebuilds the class on the client side.

| Class | code | HTTP | Details |
|---|---|---|---|
| `InvalidRequest` | `invalid` | 422 | schema errors, bad op_id, CEL parse error |
| `RequestTooLarge` | `invalid` | 413 | `max_bytes`, `size` (the `Content-Length`, when sent), `fix`: a `/v1` body over `limits.request_max_bytes` (a client rebuilds it as `InvalidRequest`; `/mcp` answers the same limit as an `invalid` tool or JSON-RPC error) |
| `RequestTimeout` | `timeout` | 408 | `limit` (`limits.request_body_timeout_s` or `limits.request_body_total_s`), `idle_s` or `total_s`, `received` (bytes read by then), `fix`: a request body that stopped coming (section 4, HTTP API); sent with `Connection: close`, nothing was done, so sending it again is safe |
| `InvalidConfig` | `invalid` | - | a `config.yaml` that cannot be read or does not validate: one line per problem in the message (section 3; raised locally, never on the wire; CLI and `nacrad` exit code 2) |
| `TokenSourceError` | `usage` | - | `field`, `fix`: a token no request can carry (raised by the client side before anything is sent, never on the wire; CLI exit code 2); its subclass `EmptyTokenVariable` is a set but empty `NACRA_TOKEN` (section 3) |
| `Unauthorized` | `unauthorized` | 401 | |
| `Forbidden` | `forbidden` | 403 | `role`, `required` (role gate, not policy); `held` (the roles the user holds, `token_create`) |
| `PolicyDenied` | `policy_denied` | 403 | `rule`, `fix`, `decision`, `policy_hash` |
| `NotFound` | `not_found` | 404 | `kind`, `id` |
| `Conflict` | `conflict` | 409 | `current`, `expected`, `preview` (workspace 3-way preview) |
| `CampaignControlled` | `campaign_controlled` | 409 | `campaign`, `holder`, `expires_at`, `fix` |
| `OpIdReused` | `op_id_reused` | 409 | `op_id` |
| `LeaseLost` | `lease_lost` | 409 | `lease_id`, `resource`, `epoch`, `current_epoch` |
| `Paused` | `paused` | 503 | |
| `Unavailable` | `unavailable` | 503 | `component` (a component this control plane was started without, or one that is down: `database` with `reason: disk` and `error` when nacrad cannot write its database) |

`PolicyDenied.rule` is a user policy name or a built-in rule id (`core.<area>.<name>`); `fix` tells
the caller what would make the operation acceptable. Agents act on `fix`; they never work around it.
Every refusal carries a `fix`: the raise site gives one where it knows better, and every class but
`InvalidRequest` (whose sites say what was wrong, e.g. the op_id grammar or the spec fields at fault)
fills in a default (`Forbidden`: a token with one of the `required` roles, which lists only roles a
user can hold and use, never `system` (not issued) or `deliverer` (reserved), and the role gate says
whose: one of the caller's own tokens for a human (`nacra token list`), a sub-token the human mints
for an agent session on a route agents may call, and for a `HUMAN_ONLY` route that no agent session
can, whatever its role, with the CLI command a human runs; every other `forbidden` names its own
next step, for example the roles a user holds and how roles are given when `token_create` asks for
one it lacks, or who mints another user's agent sub-tokens; `LeaseLost`: stop, read
`brief`, acquire again with a new op_id, and `state` when the caller's own lease already ended;
`NotFound`: per `kind`, the MCP tool and the CLI command that list what exists, for example `check the
path: results_query "SELECT path, size FROM files WHERE trial_id = '<trial>'" lists the bundle's
files (CLI: nacra rollout ls <trial>)` for a `bundle member`, with a generic text only for kinds
without one (`nacra.core.errors.NOT_FOUND_FIXES`); `Conflict`: read the current state and decide
again, for optimistic-concurrency failures; conflicts with a specific remedy, such as a workspace
that moved, a task that moved, a corrupt read, a home of another format or a ratify of another
verdict, carry their own).

## 2. Domain model (`nacra.core.models`)

- **Verdict**: `GENUINE_PASS`, `GENUINE_FAIL`, `VOID`, `INFRA`, `STALE`, `PENDING`. Only the two
  `GENUINE_*` verdicts carry a reward. **VOID and INFRA carry no reward: absent (`None`), never 0**, and
  never count as pass or fail. VOID/INFRA need a `reason` a reader can see: one of only spaces, or
  of zero-width and other invisible characters (`nacra.core.text.has_visible`), is no reason when
  the verdict is proposed or ratified (`invalid`, `field: reason`; a stored record with one still
  loads). `VERDICT_TRANSITIONS[from][to]` = "needs a
  ratified decision"; anything not in the table is invalid.
- **Outcome vs verdict**: the adapter reports an `Outcome` (`status`, `reward`, `passed`, ...) and a
  `Classification` (`ok` | `infra` | `void`, `reason`, `retryable`, `account_cooldown_until`). The
  verdict is decided by the verdict machine (section 6).
- **TrialState**: `queued -> leased -> running -> uploading -> committed`, plus `quarantined`,
  `cancelled`, `failed` (terminal). `-> queued` from `leased/running/uploading` means a new attempt
  (lease lost, or INFRA and retryable, up to `max_attempts`); the old attempt is appended to
  `Trial.history` as an `AttemptRecord` (`counted: false` for one that did not use up an attempt:
  host-local releases and fenced releases after a control-plane outage, section 4).
  `TRIAL_TRANSITIONS` is the full table. `TrialPhase` is heartbeat-level progress. A `failed` or `quarantined` trial is done (it counts in `ArmStats.failed`
  / `quarantined`, never as pending or remaining) until an explicit `trial_retry` requeues it as a new
  attempt with a fresh attempt budget (`Trial.attempt_base` = the attempts made before the retry;
  `attempts_left` = `max_attempts - (attempt - attempt_base)`); the ended attempts stay in `history`.
  `Trial.verdict_by` is the principal that ratified the current verdict (a human, or the system for
  confirm policies, retries and STALE marking; `None` while the trial has its initial PENDING).
- **Tasks**: `TaskVersion.id` = git tree id of the task dir; `subtrees` holds the ids of
  `instruction.md`, `task.toml`, `environment/`, `tests/`, `solution/` (`None` if absent) and
  `other`: the git tree id of a tree holding only the remaining top-level entries (for example the
  `agent.py` a `command` harness runs; `None` when there are none).
- **Dep keys**: `compute_dep_key(subtrees, kind)` hashes exactly `DEP_SUBTREES[kind]`:
  oracle = environment+tests+solution+other, nop = environment+tests+other, agent =
  instruction+environment+tests+config+other. Editing `solution/` keeps agent evidence; editing
  `tests/` or any top-level file outside the named subtrees makes dependent evidence STALE (unknown
  files may affect any evidence, so `other` is in every key). The file mode of `instruction.md` and
  `task.toml` is part of the version id but of no subtree id. Adding `other` changed every dep key, so
  it came with home format 2 (section 3): a home made before it is refused, not migrated. Evidence is
  current only while its dep key is the (projected) task head's: a trial that commits, or whose
  proposal is ratified, as GENUINE_* after the task moved past what it depends on is marked STALE in
  that same event, so it never counts as current evidence.
- **Trial identity**: `TrialSpec.key()` = `trial_key(campaign, arm, arm_hash, task, dep_key, kind,
  index)`. Applying the same campaign spec again finds the same keys and creates nothing (a key is
  satisfied by any trial of it that is neither cancelled nor STALE).
- **Campaign spec** (`CampaignSpec`, file `campaign.yaml`, example in `examples/campaign.yaml`):
  `version: 1`, `name`, `tasks` (names / labels / CEL `expr`), `arms[]` (`name`, `harness{kind,
  version, agent, agent_version, command, transforms, options, resources}` (`resources{memory_mb,
  cpus, from_task}`, optional: what one trial needs from its host, MiB and fractional CPUs, at
  least one of them or `from_task`; with `from_task: true` each task's `task.toml`
  `[environment]` `memory_mb` (a whole number) and `cpus` fill in what the arm leaves out, the arm's
  values winning; each trial's spec carries the values it resolved to, never `from_task`, and none
  when that leaves nothing; carried on every trial of the arm for placement and for an adapter to
  apply; omitted from the spec's wire form and trial keys when unset, and `from_task` when false), `model`, `accounts[]` (the launching
  user's own), `k`, `kinds`, `env` (non-secret; secret-looking names are rejected, and so is a value
  no exec can take: a NUL byte, a lone surrogate, or `KEY=VALUE` of 131072 bytes or more, the Linux
  `MAX_ARG_STRLEN` with its NUL; each error is at `arms.N.env.<key>`), `timeout_s`,
  `setup_timeout_s` (optional: the adapter's `prepare` budget, apart from the run's `timeout_s`;
  unset, the worker's prepare timeout, 3600 s, applies; part of the trial key only when set),
  `policy_version` (optional: the policy (model) version the arm samples from now, for
  asynchronous RL: a checkpoint id, a training step or a digest, 1-128 characters of
  `A-Za-z0-9._:/@+-` starting with a letter or digit; part of no trial key, so applying a new one
  cancels and creates nothing; each trial records the version current when it is leased, see
  `Trial.policy_version`; omitted from the spec's wire form when unset)),
  `policies{placement, qualify, verdict, confirm, approval}` (policy names), `params` (constants for
  CEL, e.g. `x`, `y`), `budget{max_trials, max_concurrent, max_usd}` (trials planned, trials active
  at once, and the reported cost of every attempt of its trials that ended, a total in USD, see
  section 4, control-plane choices), `stop_when` (`complete` |
  `decided` | `{mode: expr, expr: <CEL>}`), `max_attempts`, `priority`, `labels`, `members` (other
  users who may control the campaign besides its creator). Every int in a spec (`priority`,
  `budget.max_trials`, a `params` value, an arm's timeouts or harness options) must be in the
  signed 64-bit range that CEL and the store hold: `campaign_apply` (dry run and apply) refuses
  another as `invalid` with `field` naming it (`params.X`, `arms[0].harness.options.n`;
  `CampaignSpec.reported_problem`); a larger number fits a float param (`1e30`). A float in
  `params` or a harness option must be finite: YAML `.nan`, `.inf` or `-.inf` is a schema error at
  its key (`params.X`) (round 10, C15). Text shown to users and read by policies is checked too
  (`CampaignSpec.text_problem`, round 10, C14): campaign and arm label values, an arm's `model`,
  its harness's `version`, `agent` and `agent_version` (placement refusals quote them; round 11,
  C05), and `params` keys and string values are one line of plain text, so a control character (line
  feed included), a bidirectional, tag or format (`Cf`, such as a zero-width space) character is
  refused as `invalid` with `field` naming it (`labels.note`, `arms[0].model`,
  `arms[0].harness.version`, `params.X`, or `params` for a key); `description` may hold line feeds and tabs but no other control,
  bidirectional or tag character. Arm `env` values, `harness.command` arguments and
  `harness.options` are program input: passed to the adapter verbatim and shown escaped. This
  split is the safe default pending an owner decision (`SPEC_TEXT_FIELDS`); a spec stored before
  the check still loads.
- **Accounts (bring your own)**: `Account{name, owner, provider, credential: CredentialRef, base_url,
  max_concurrency (default 1), identity, cooldown_until}`. `CredentialRef{source: env|file|keyring,
  locator, inject_env | inject_file, writeback}` names where the user's credential lives on the worker
  host; it never holds a value (value-looking locators are rejected). `inject_env` may not start with
  `NACRA_`, the prefix of the variables Nacra sets in a trial (`NACRA_OUTPUT_DIR`,
  `NACRA_MODEL_API_KEY_ENV`, ...), which would override the key: `account_put` (and `nacra
  account add` before sending) refuses it as `invalid` with `field: credential.inject_env`. Only
  that prefix is reserved; other names (`HOME`, `PATH`, ...) are the user's choice. For an account stored before this check the command adapter leaves
  `NACRA_MODEL_API_KEY_ENV` unset for that key and logs a WARNING naming the account (owner
  decision pending on which names to reserve; this is the safe default). Providers: `claude-code`,
  `codex`, `gemini-cli`, `antigravity`, `anthropic-api`, `openai-api`, `openrouter`, `gemini-api`,
  `openai-compatible`. No rotation or quota-evasion features. `base_url` names the endpoint only:
  `account_put` refuses (`invalid`, `field: base_url`) a URL that is not `http`/`https` with a host,
  that has a user name or password, a query, fragment or path parameter (`/v1;key=...`) named
  like a credential (`key`, `api_key`, `token`, `secret`, `password`, `pass`, `auth`, `bearer`,
  `session`, `sid`, `jwt`, `sig`, `signature`, `credential` and a few more, with any `_`/`-`/`.`
  prefix) or holding a secret-shaped or opaque value (items are split on `&` and `;`; a bare item
  such as `?<token>` or `#<token>` is checked as a value, and as the items it decodes to when it
  holds an encoded `=`, `?sig%3D...`), a path segment that is secret-shaped or random-looking, or
  other secret-shaped text, percent-encoded or not (`sk%2D...` in the path), or that is longer
  than 2048 characters or has an unsafe character (`Account.reported_problem`,
  `nacra.core.secrets.url_credential_problem`). Opaque means 40+ characters of a key alphabet, or
  random-looking: 32+ characters holding a run of 24+ letters and digits that mixes lower- and
  upper-case letters with digits (lower-case hex ids, dashed UUIDs and model names pass). It is a
  shape check with limits: a short credential under an ordinary name (`?q=hunter2`), a lower-case
  32-39 character token or a lower-case 40+ character path segment is not recognised, so keep keys
  in the account's credential. Every user reads `base_url`
  in `account.set` events and the trial gets it as `NACRA_MODEL_BASE_URL`. The HTTP client sends
  `base_url` as given (a request body is the only dump that does not redact it:
  `model_dump(context={"raw_base_url": True})`), so the server refuses it rather than storing a
  rewrite, and `HttpControlClient.account_put` (so `nacra account add` too) refuses it with the
  same field and text before sending it, since a server older than this check would store it.
  An account stored before this check still loads; its `base_url` is shown (account lists, `events_wait`) and sent
  to the worker with the user name and password dropped and those values replaced by `REDACTED`
  (`nacra.core.secrets.redact_url`).
- **Leases**: `Lease{id, kind, resource, holder: Principal, epoch, ttl_s, acquired_at, renewed_at,
  expires_at}`. Resources: `campaign:<name>` (controller), `trial:<id>`, `account:<name>#<slot>`,
  `work:<id>`, `task:<name>` (task edit). `epoch` increases on every grant of the same resource.
- **Events**: `Event{seq, kind, ts, op_id, principal, subject, campaign, data, prev_hash, hash}` with
  `hash = event_hash(...)` (BLAKE3 over canonical JSON of all other fields; `prev_hash=None` only for
  seq 1). Kinds are in `nacra.core.events.EventKind`; `kind_matches` implements filters (exact kind
  or prefix ending in `.`). `events_wait` refuses a filter that matches no kind of `EventKind` (a
  misspelling such as `trail.`, or `trial` without the dot) with `invalid` (`field: kinds`,
  `unknown`, `prefixes`) instead of waiting for nothing. One event per mutation: trials are created inside `campaign.applied`
  (its data lists them; there is no separate `trial.created`), and STALE records travel inside
  `workspace.committed` / `task.version_created`, and inside the `trial.committed` or
  `verdict.ratified` that ratified GENUINE_* evidence of a task that had moved (data `stale`; no
  separate `verdict.stale`). System consequences
  are their own system-principal events (`campaign.decided`, `controller.expired`, `work.released`,
  `trial.requeued`, `host.offline`, `workspace.expired`, `task.version_created` with
  `origin: recovered`). `user.created`, `token.created` and `token.revoked` let users and tokens be
  rebuilt from the log: `token.created` stores the token's digest (never the token), and
  `token.revoked` lists the derived tokens it revoked too (`subtree`). No read path shows the digest:
  `events_wait` returns `token.created` with `data.token.secret_hash` set to `null` (such an event's
  `hash` covers the stored data, so check the chain with `events_verify`, which runs on the server); runtime state (op ledger, lease renewals, upload tokens,
  host `last_seen`) is not. Store integrity is recorded the same way: `store.corrupt` (subject: the
  object key or trial; data: `what`, `digest`, `quarantined`, the committed `trials` that reference
  it, `found_by`, the failure's `reason` when it has one, and for a trial's own issue
  `failures_total`, how many of its bundles failed that pass) and `store.repaired` (a later verification of that subject passed); `brief` shows
  every `store.corrupt` not yet followed by `store.repaired` as a `store` attention item, and one
  more while the write tier fails (section 8, `/healthz`).
- **Coordination**: `WorkItem` (claim lease; `lease_id` and `lease_epoch` are what `work_complete`
  takes), `Decision` (`D-n`, agents propose, humans ratify),
  `JournalNote` (`note` | `checkpoint`), `Brief`, `Plan`, `PlacementExplanation`, `User`, `TokenInfo`
  (`parent`: the token an agent sub-token was derived from; `minted_by`: the capped token that minted
  a non-agent token; `derives_from` is whichever is set, and caps and revocation follow it).

## 3. Home directory and configuration (`nacra.core.config`)

`$NACRA_HOME` (default `~/.nacra`): `config.yaml`, `nacra.db` (SQLite WAL; it and its `-wal`/`-shm`
files are 0600), `tasks.git/`,
`ws/<ws_id>/`, `store/` (default fs tier), `catalog/` (Parquet), `policies/*.cel`, `campaigns/`,
`work/` (worker spool), `adapters/` (uv envs keyed by lock hash), `run/`, `logs/`.
**Home format**: `nacra.db` records the format of the data the home holds
(`meta.home_format`, `nacra.control.db.HOME_FORMAT`, currently 2: dep keys include the `other`
subtree; format 1 is a home made before the format was recorded). A new home gets the current
format. Nacra 0.1 is unreleased and does not migrate development homes: `nacrad`, `nacra init`
and `up` (and `nacra.control.db.Database` itself) refuse a home of another format before they create
anything in it or switch its database to WAL, so a refused home is left as it was (`HomeFormatError`,
exit code 1; `conflict` with `reason: home_format`, `current` the format found and `expected` the one
this version reads, from the CLI), with a message that says to export what you
need with the version that made it (`nacra query` over the catalog views; the Parquet parts under
`catalog/` hold every revision of a row, see **Catalog** in section 8), move the home away and run
`nacra init` again. `nacra serve` checks the home the same way before it prints
the agent hookup, so a refused home prints only the refusal.
`load_config(home=None, env=None) -> NacraConfig`; `ensure_home(cfg)` creates the dirs (0700).
A `config.yaml` that cannot be read or does not validate (with the overrides below) is
`InvalidConfig` (an `InvalidRequest`, code `invalid`): a first line naming the file, then one line
per problem, `<field>: <why>` (`worker.adapters: adapter 'mine': argv[4] is empty`); `nacrad`
and every `nacra` command (`serve`, `worker` included) print it without a traceback and exit 2.
Env overrides: `NACRA_HOME`, `NACRA_URL`, `NACRA_HOST`, `NACRA_PORT`, `NACRA_WORK_DIR`,
`NACRA_LOG_LEVEL`. The API token comes only from `NACRA_TOKEN` or `client.token_file`
(`ClientConfig.read_token()`, lazily; a `NACRA_TOKEN` that is set but empty or blank, such as a
failed `$(cat file)`, is `EmptyTokenVariable`, code `usage`, CLI exit code 2, never a fall back to
the file, which usually holds the owner's token: unset the variable to use the file, an owner default
of round 5; surrounding whitespace of the variable and of the file is stripped, and a token with a
space, line feed, control or non-ASCII character inside, or a token file that is empty or blank, is
`TokenSourceError`, code `usage`, the same exit code 2, naming the variable or the file and never
the value, before any request is sent; a request the HTTP library refuses to send because a header
of the client cannot be sent (`LocalProtocolError`) is that error for the token, `invalid` for
another header, never `unavailable`; `nacra worker --token-file` reads the file and drops
`NACRA_TOKEN`; the `nacra mcp` shim reads only `NACRA_TOKEN` or its own `--token-file`; on POSIX
a token file whose mode lets its group or others read or write it is still used, with one WARNING
per file and mode per process naming the file and its mode and saying to `chmod 600` it, never the
value). Defaults: port 7733; trial lease TTL 75 s, heartbeat 15 s, controller lease 300 s;
hosts offline after `leases.host_offline_s` without contact (default 2 x the trial lease TTL);
CEL policies at most `limits.policy_max_nodes` (10000) syntax nodes, `limits.policy_macro_depth` (3)
nested comprehension macros, `limits.policy_eval_steps` (20000) steps and
`limits.policy_eval_timeout_s` (1 s) per evaluation, and `limits.policy_request_timeout_s` (5 s) of
time spent inside the evaluations of one request that evaluates per task, host or queued trial
(section 6);
`events_wait` <= 55 s; `results_query` 2000 rows / 10 s, its DuckDB `memory_limit`
`limits.query_memory_limit` (`1GB`, shared by concurrent queries; DuckDB's syntax: a positive size
with a unit from `KB` to `TiB`, such as `512MB` or `2GiB`, or a share of the machine's memory up
to `100%`, such as `25%`, in ASCII digits, spaces and letters; anything else is refused when the
config loads, and a size under which DuckDB cannot query and compact a small catalog at its most
fragmented, such as `256KB` or `16MB`, is refused when the catalog opens: section 8);
`rollout_read` 64 KiB; `rollout_list`
10000 entries per page (`limits.rollout_list_max`); MCP results 256 KiB
(`limits.mcp_result_max_bytes`, events shortened above `limits.mcp_event_max_bytes` = 16 KiB); plan TTL 600 s;
op_id retention 14 days; account cooldowns capped at `limits.account_cooldown_max_s` (8 days);
a committed outcome at most `limits.outcome_max_bytes` (64 KiB) serialized; a request body on `/v1`
(JSON) and on `/mcp` at most `limits.request_max_bytes` (4 MiB; the one setting bounds both endpoints;
at least `limits.outcome_max_bytes` plus 1 MiB, else the config is refused; proxied upload `PUT`s are
bounded by their announced size instead, section 8; parsing a JSON body of small values takes about
30-45 times its size in memory at its peak and holds nacrad's interpreter for 0.1-0.3 s per 4 MiB, so
lower it on a small or shared control host); the next bytes of a request body (`/v1`, `/mcp` and
proxied upload `PUT`s) awaited at most `limits.request_body_timeout_s` (30 s), and a JSON body
(`/v1`, `/mcp`) read whole within `limits.request_body_total_s` (120 s), else HTTP 408
`RequestTimeout` (code `timeout`; an upload `PUT` may take as long as it needs while it keeps
sending; both are owner defaults of round 7, resource bounds to change in `config.yaml`); one
adapter RPC message or command `result.json` at most `limits.adapter_message_max_bytes` (16 MiB); a finished result's
upload and commit retried for `worker.result_retry_s` (3600 s); an upload `PUT` (presigned or
through nacrad) that makes no progress for `worker.upload_stall_s` (120 s, per socket write or
read, so independent of the object's size) fails as a transient error and is retried in that window;
each captured output stream (a command program's stdout and stderr, an adapter program's stderr
and its RPC transcript `adapter/rpc.jsonl`, Harbor's own logs) at most `worker.capture_max_bytes`
(16 MiB) on disk, marker included (and all of an attempt's spool, the output dir included, at
most `worker.output_max_bytes`, 16 GiB, by apparent size: an owner default of round 8, `0` for no
bound; section 7): the first half and the end around a marker line naming the bytes
left out (the tail gives up the marker's room), which the outcome reports as
`metrics["capture.<stream>_omitted_bytes"]` (`capture.adapter_rpc_omitted_bytes` for the
transcript, which keeps whole entries and marks the cut with a `{"dir": "omitted", "bytes": N}`
entry, so it stays JSON lines); `trial_list` pages of at most `limits.trial_page_max`
(1000) trials. A `limit` (or `max_rows`) below 1 on `trial_list`, `events_wait`, `rollout_list`,
`rollout_read`, `results_query` or `store_verify` is `invalid` (field `limit`); above the cap it is
cut to the cap. `nacra.db` has one write
connection and `server.db_read_connections` (4; 0 = reads share the write connection) pooled
read-only connections; `server.db_synchronous` is `FULL` (the default: the WAL is synced on every
commit) or `NORMAL` (synced at checkpoints: survives a crash of nacrad, but a power loss or an OS
crash can lose the last commits). `server.malloc_arena_max` (unset by default: glibc's own limit of
eight arenas per CPU) caps glibc's malloc arenas when nacrad starts (section 4, Daemon); the README
Sizing notes recommend 2, with a service manager's memory cap and restart, for a home that runs for
long (it cut the memory growth of round 7's soak to a third at 14 more points of CPU). Whether
nacrad caps them by default is an owner decision still open; until then it changes nothing.
`server.limit_concurrency` (unset by default, an owner default of round 7: no cap) is passed to
uvicorn's `limit_concurrency`: with more connections and requests open than that, new requests are
answered 503. Every long-poll (`events_wait`, a worker's lease poll, an MCP event stream) holds a
connection, so set it above the workers, followers and agent sessions the home serves at once.
`worker.command_allow` (default empty: no command trial runs) lists the programs the command harness
may start (`"*"`: any); `worker.command_sandbox` is an argv prefix every command trial runs under;
`worker.adapters` (`{kind: argv}`) registers third-party adapter programs (section 7).
`worker.loopback_ports` (unset by default) is a `"FIRST-LAST"` range of `127.0.0.1` ports (within
1024-65535) the worker hands out to adapters that ask for ports (section 7, slots and ports). Worker
processes of one OS user may share or overlap ranges (they claim ports with lock files in
`worker.loopback_lock_dir`); give workers of different OS users on one host disjoint ranges.
`worker.loopback_lock_dir` (unset by default: `/tmp/nacra-loopback-ports-<uid>`, the OS `/tmp`, not
`$TMPDIR`, so workers started with different `TMPDIR` values still share it) is the owner-only
directory those lock files live in; every worker whose range overlaps another's must use the same
one (set it on hosts whose workers do not share `/tmp`). It must be an absolute path (`~` is
expanded; a relative one is refused when the config loads). The worker logs the directory at start.
A worker with `worker.loopback_ports` whose lock dir cannot be created, or is not a directory of its
user with no access for others (a symlink, or a directory another local user created first), does
not start: `invalid`, `field: worker.loopback_lock_dir`, with the fix to set an owner-only
directory (`nacra worker` exits 1). Only a platform without `flock` runs with the bind check alone.
Where the default lives is an owner decision still open (round 9, C04).
`worker.accept_from` (default empty: only the registering user's own trials) lists other users whose
trials the worker runs (`"*"`: anyone); it is reported in `register_host` as `Host.accepts`. It
protects the worker's owner; a launcher keeps their trials on their own hosts with a placement policy
(section 6).
`control.human_only_policy_hooks` (default `[approval, confirm, verdict]`) lists the hooks whose
policies only a human may write (section 4). `control.mcp_require_sub_token` (default `false`)
decides what `/mcp` does with a human's own token, one that is no agent sub-token: accept it with a
warning (section 9), or, when `true`, refuse it (`policy_denied`, rule `core.mcp.sub_token`) as the
`nacra mcp` shim does unless `--allow-human-token`. `policies.required` (default empty) binds policy names,
per hook (`{placement, qualify, verdict, confirm, approval}`), to every campaign on top of its spec's
`policies`; it lives on the control host, so whoever applies a spec cannot drop them, and every name
it lists (under any hook) is for a human owner to create or replace, so neither an agent nor a
non-owner human can define a required policy that is missing or rewrite one (section 4). A name counts
only while its content is a human owner's: loaded from `policies/<name>.cel`, recorded by the control
plane, or last put by a human with the owner role (`nacra.control.repo.policy_writer`). A policy an
agent session or a non-owner wrote before the name was listed fails closed like an undefined one
until a human owner puts it again (`nacra policy show <name> > <name>.cel`, review, then `nacra
policy put <name>.cel --if-version <v>`: the same content after review is enough). Storage backend
credentials never go in the config (OpenDAL reads the backend's standard environment/credential
chain).

## 4. control

**Mutation path** (every mutation, one SQLite transaction): authenticate -> build `Principal` ->
role gate (`ROUTES[].roles`) -> op ledger lookup `(user, op_id, digest)` -> validate -> policy hooks
-> append exactly one event + update projections -> queue the catalog writes it owes
(`catalog_pending`) -> record ledger entry -> commit -> notify waiters -> flush the queued catalog
writes. Every change of a trial's state, verdict or reward (commit, quarantine, requeue, failure,
cancel, `stop_when`, verdict proposal and ratification, STALE marking) re-ingests the trial, read at
flush time, so the catalog's `trials` view follows the control plane. A queued row that indexes a
bundle records the attempt it was queued for (the attempt the mutation ended), so an attempt that
ends before the row is flushed does not take its place in the `files` view; a trial the catalog lost
(`check_catalog`) is queued with every attempt's bundle, as a rebuild lists them. A flush that fails
or never ran (a crash between commit and flush) stays queued; `ControlPlane.start()` and the
daemon's sweeper (every 30 s) write the backlog, in batches of 250 rows so a mutation's own flush
waits for one batch at most. A flush that fails on a disk error (`EFBIG`, `ENOSPC`, `EDQUOT` or
`EIO`, also raised from inside the Parquet writer) is an outage like the database's: it logs one
WARNING line naming the error, at most once a minute (the next one counts those not logged), with
no traceback; any other failure logs its traceback at ERROR (`CATALOG_DISK_ERRNOS` and
`CATALOG_DISK_LOG_S` in `control/plane.py`). A flush appends Parquet part files and never waits for catalog queries (compaction runs in
a background thread, see section 8), so a long `results_query` never holds up a commit response, and
the commit is in the catalog when the response returns. "Rebuild projections from events" is a CI
test, not a runtime dependency.

**Reads** never wait for the write lock: outside a transaction they use a pooled read-only
connection, and one `Database.read()` block is one snapshot of the last commit (WAL); inside a
transaction they use the write connection and see its uncommitted writes. Campaign statistics
(`campaign_get`, `campaign_list`, `stop_when`) are counted in SQL without loading trials, `brief`
selects only the pending owner-class plans in SQL, and
`trial_list(campaign, state, verdict, limit, after)` returns trials in creation order, one page at
a time: pass the last trial id of a page as `after` to get the next (an unknown id is
`InvalidRequest`).

**Protocols**: `EventLog.append/read/wait/head_seq/verify_chain`, `OpLedger.lookup/record/prune`
(per user), `LeaseManager.acquire/renew/check/release/expire_due/held_by/active`, `ControlAPI`,
`WorkerAPI` (signatures in `nacra/core/interfaces.py`).

**Leases**: controller lease per campaign (a second session gets `CampaignControlled{holder,
expires_at, fix}` and is read-only for that campaign; a held task-edit lease is a `Conflict` with
`expires_at` and `fix` too); trial leases TTL 75 s, heartbeat 15 s, stale epoch -> `LeaseLost` (the holder of a cancelled
trial's lease gets `lease '<id>' lost: trial <id> was cancelled` with the detail `trial_state:
cancelled`, from a heartbeat, a commit, a release and the proxied upload path (`PUT
/v1/uploads/<token>`) alike; the holder of a lease that expired gets `lease '<id>' lost: it
expired at <expires_at> (no renewal within its <ttl>s TTL); the trial was requeued, or failed when
out of attempts` with the detail `lease_state: expired` once a sweep expired it, and `...; the trial
will be requeued, or failed when out of attempts, by the next sweep` while it is past due but not
yet swept; any other caller gets the plain
`LeaseLost`, which says nothing about the lease); after
a restart every active lease with a TTL of at most `leases.trial_ttl_s` (trial and account leases)
gets one TTL of grace from the restart (`system.started` event, `leases_extended`, `lease_grace_s`),
also one whose time the clock already ended, since its worker may still run it (after a restore
from a backup, a restored lease that no worker renews then expires one TTL later as `lease_lost`,
which uses an attempt unless no worker ever renewed it, see leases their host never renewed;
README, Backup and restore). A lease with a longer TTL (a task-edit lease, 3600 s, and by default
the controller lease, 300 s, and a work-item claim, 900 s) expires later only by a lower bound of
the outage instead, at most one TTL from the restart, as after a freeze. The outage runs from the
last sign of life before the restart (see fenced releases after a control-plane outage) to the
restart (`system.started` `outage_s`); the lease is credited the part of it nacrad certainly did
not run (`system.started` `credited_s`): after a crash, from one `leases.heartbeat_s` after its
last liveness tick (its sweeper records one that often while writes work, so it may have run that
long after it; from one `leases.heartbeat_s` after the last sign of life when that is later) to the
restart, and after a clean stop (SIGTERM or SIGINT: `nacrad` records the stop as its last tick,
`meta` `stopped_at`, once its server and sweeper have stopped) the whole outage. So under frequent
restarts (README, Sizing notes) the lease of a holder that is gone still lapses within one TTL of
running time, as each restart never credits up-time as outage (a crash restart may instead take up
to one heartbeat interval of running time off it, so such a lease can lapse that much earlier per
crash), and the `expires_at` a conflict names moves only by the outages, not to a whole TTL after
each restart. When no sign of life was recorded, it gets one TTL too. (Owner decision pending: this outage-based grace for leases longer than a trial lease is the
safe default; a slow holder of such a lease no longer gets a whole TTL after every restart. It is
`SqliteLeaseManager.grant_restart_grace`'s `trial_ttl_s` comparison, with no constant of its own.)
A freeze of the process is
made up for too (also under `leases.restart_grace`, and logged): nacrad's watchdog thread
ticks every second, and when a sweep or the watchdog finds the last tick more than 10 s old (SIGSTOP,
a paused VM, a suspended laptop), every active lease expires later by the time the process can have
been frozen, the gap less one tick (it may have run for a tick after the last one), at most one TTL
from now, before anything expires. So the workers' calls queued during the freeze keep their trials
and finished results, while the lease of a worker that died still expires within one TTL of running
time however often such freezes recur. A freeze whose extension cannot be written (the database
refuses writes at the thaw, see **Daemon**) is applied once writes work again: the time leases are
owed compensation for the refused writes then begins at the freeze's start, so meanwhile a lease
live when the freeze began answers `unavailable`, not `lease_lost`, and afterwards it expires later
by the freeze and the outage together (at most one TTL from then), before anything expires; the
log line says the extension is owed. A gap of 10 s or less is not made up for: its frozen time
counts as running time (a lease expires that much earlier, never later). A worker that fenced itself
during such an outage (no renewal for a TTL) gets its attempt back: see fenced releases after a
control-plane outage. Account leases enforce
`Account.max_concurrency`, `cooldown_until` and `core.account.owner`. A fencing pair is not a secret
(events show it), so writes under a lease are accepted only from its holder: a trial lease from the
worker token that leased it (same user and `token_id`) for `heartbeat`, `upload_targets`,
`PUT /v1/uploads/{token}`, `commit_trial`, `quarantine_trial` and `release_trial`; a work-item claim
from the claiming user and agent session (`work_complete`; a human owner may complete it instead, and
the event records `override_of`). Anyone else gets the same `LeaseLost` as for an unknown lease.
Events of the worker routes record the lease holder, host included. `trial_get`/`trial_list` show a
trial's `lease_id`/`lease_epoch` only to owners and to the user whose worker holds the lease.

**Reconciler**: `campaign_apply(dry_run=True)` computes a `Plan` (create / cancel / keep by trial key,
approval class from approval policies, warnings, and `task_versions`: the head version of every task
it selected) and stores it for `plan_ttl_s`. The selection (listing the tasks and reading each
version from the task store, the slow part, and `tasks.expr`) runs before the write transaction of
`campaign_apply` and `plan_approve`, with the task stamp read before it: every head commit
(`TaskStore.heads()`, one ref listing) and the seq of the last `task.version_created`. Inside the
transaction the stamp is read again; while it is unchanged the selection is reused, else the tasks
are listed again there. The staleness checks of a stored plan (below) read the task heads from that
selection too. A plan is stale once its spec selects other tasks than
`task_versions` lists (a task imported or relabelled after the dry run matches, or one stopped
matching: "the tasks the spec selects changed since the plan was made (new: ...; gone: ...)"), one
of those heads moved (for a plan stored before `task_versions`, the versions its trials were planned
on), or what its approval class was judged on changed: `Plan.approval_basis` records the hash of
every approval policy the campaign binds (`approval:<name>`, `undefined` while it is not defined),
every required policy that fails closed (`required:<hook>:<name>`) and the applied campaign's
version (`campaign`: `v<version>`, which every apply raises and nothing lowers; `new` for a name
nobody applied), so a bound approval policy that was relaxed or tightened ("approval policy 'x'
changed since the plan was made"), a required policy that started or stopped failing closed, or
another apply of the campaign makes the plan stale, for good: a later apply that brings back the
spec the plan was made on does not make it applicable again. Applying or approving
a stale plan by `plan_id` is a `conflict` with `reason: plan_stale` (run a new dry
run; the fix gives the CLI form, and when the campaign was applied since it names the plan that
applied it, also in `applied_by_plan`, and says a new dry run shows what is left to change, so an
owner is not sent to approve a plan that may have nothing left to do), and a dry run repeated with the same op_id is `op_id_reused` with `stale`, so the CLI plans
afresh; so a stored plan is applied under its stored class (or the applier's stricter one) only
while that basis holds. A stored plan is
pruned once it expired more than `limits.op_id_retention_days` ago: each `campaign.planned` and
`campaign.applied` event carries that cutoff (`prune_plans_before`), so a rebuild prunes the same
plans, and a pruned `plan_id` is `NotFound`. A spec is at most `CAMPAIGN_SPEC_MAX_CHARS` (200,000)
characters, of YAML text on MCP or of its compact JSON without default values (an object on MCP,
any spec over HTTP): a larger one is `invalid` (`max_chars`, fix: keep large data in task files),
since the plan and its `campaign.planned` event store the spec in full. YAML text (MCP and `nacra
campaign apply FILE`) is also measured once parsed, with every alias written out where it is used
(an alias repeats all its anchor holds; strings count their length plus one, other values two): a
text that expands past the cap, or an anchor that contains itself, is `invalid` before the schema is
checked (fix: fewer aliases); a text without aliases never counts more than its own length. The
count charges every item as it is queued and stops at the cap, so it holds at most that many items
in memory whatever the text (an anchor holding itself thousands of times is refused at once). YAML
text nested deeper than `nacra.core.yaml_load.YAML_MAX_DEPTH` (64) levels is `invalid` with its
position (`max_depth`, fix: flatten the spec) while it is parsed, before PyYAML's per-level
recursion could exhaust the stack (so is such a `config.yaml`). Every plan and trial
uses the union of the home's `policies.required` and the spec's bindings (required first); a required
policy that is not defined for its hook, or whose content was last set by an agent session or a
non-owner (section 3), makes every plan owner-class (fail closed, listed in `approval_policies` with a
warning that names who set it and the `nacra policy put` command that ends it), is a `core.policy`
placement violation, denies verdict changes (`core.policy`) instead of being skipped, confirms nothing,
and keeps `stop_when` from stopping; `brief` lists each such name as an `error` item
(`policies.required/<name>`). Applying needs the
controller lease and either `dry_run=False` (class `auto`/`controller`) or an owner's `plan_approve`
(class `owner`; for a stored plan, the stricter of its class and the class for the applier). Arms whose accounts are not owned by the caller are refused (`core.account.owner`).
`stop_when` is evaluated after every verdict change. A decision (`campaign.decided`: `task`,
`task_version` = the head it was made on, `qualified`, the trials it cancelled) stops planning that
task until its evidence goes STALE: an import or workspace commit that marks any of the campaign's
trials of that task STALE drops the decision (`CampaignStatus.qualified` is evaluated again, a
re-apply plans the new version and `stop_when` decides again on its verdicts).

**Scheduling**: `lease_trial` picks the best queued trial for the polling host: host state active,
free slots, runtime present, every bound placement policy true (`explain_placement` returns the same
evaluation), account slot available. A trial that uses accounts goes only to hosts registered by the
account owner (`core.account.owner`): the worker resolves the credential on its own host, so another
user's worker would use its own user's credential. Every trial, with accounts or without, goes only
to hosts that accept its launcher (`core.host.accepts`): the registering user's own hosts, or hosts
whose worker lists that user (or `"*"`) in `worker.accept_from`, since a trial runs its program and
the task's code as the worker's OS user. Ties: priority, then age; the trials one apply creates are
equally old and go in the order of its plan, sample index first (every task's sample 0 of every arm,
then every sample 1, ...), so a `stop_when` that decides a task early cancels its later samples
before they run (difficulty-aware sampling). A queued trial has its
campaign's current `priority`: re-applying the spec with another priority re-prioritises the
campaign's queued trials in the apply's own event (`campaign.applied`; a rebuild gives the same), and
a trial queued again later (a release, a retry) takes it too; leased and ended trials keep theirs
until they are queued again (a safe default; owner decision pending). A poll scans on a read
snapshot (the read pool; it never holds the write lock) and leases its choice in a short write
transaction that checks everything again (the trial unchanged and still queued, host, slots,
campaign cap, placement, token caps, account slot); if anything changed it scans again. The scan
visits campaigns in scheduling order (the priority, then the age, of their queued trials) and gives
each its own share of the poll's budget (2000 trials, at least 64 per campaign): the head of the
campaign's queue on every poll, then the rest from where this host's previous scan of that campaign
stopped, wrapping around at the end. So trials no host can run never hide another campaign's, nor
the rest of their own campaign (each queued trial is looked at within a bounded number of polls).
Campaigns at their `budget.max_concurrent`, and those whose `budget.max_usd` the reported cost of
their trials reached (`core.budget.usd`), are skipped without reading their trials. Trials of one
campaign with the same arm, task version, task labels and launcher form a placement group: once one of
them fails a check the whole group shares (anything but `core.backoff`, `core.avoid` and placement
policies whose source names `trial`), the scan skips the rest of the group. Placement policies that
do not name `trial` are evaluated once per distinct context (host, campaign, arm, task, labels,
launcher, free slots) and their results kept in a bounded memo keyed by the policies' hashes, so
trials no host can run cost about one evaluation per group and host, not one per trial and poll.
Policies that name `trial` are evaluated per trial, with their results kept in a memo of their own
keyed by the whole context (`trial` included), and a trial such a policy refuses on a host is
remembered for that host with a digest of the trial's stored row, under the same conditions as a
refused group (below: the host's record, its free slots, the campaign's record and the bound
placement policies): later scans of the host read that row only (no parse, no evaluation) and skip
the trial while nothing of this changed. A requeue (a new attempt), a retry or any other change to
the trial places it again; so such a policy costs one evaluation per trial and host, not one per
trial and poll. An evaluation that ran out of time (`limits.policy_eval_timeout_s`), of a policy
that names `trial` or of one that does not, is neither kept in a memo nor remembered as a refusal
of the trial or of its group: it may pass on a less busy poll. These refusals are kept in a bounded
memo (16384 trial and host pairs; a pair that dropped out is placed again) and, unlike refused
groups, still take part of the scan budget. A scan reads queued rows in pages (16 rows, then twice
as many each time, up to 512), each trial's placement group and launcher token from its row, and
parses the trial only when neither rules it out: trials whose token a cap holds back
(`core.token.cap`, worked out once per token and scan) are skipped unread, and each page leaves out
the refused groups and held tokens found so far. Refused groups are remembered per host and campaign while the host's record (not its
`last_seen`), its free slots, the campaign's record and the bound placement policies stay the same,
and the launcher tokens seen in each campaign's queue are remembered too, so later scans leave
refused groups and held tokens' trials out in SQL: they cost no parse and no evaluation per poll and
take no part of the scan budget. A waiting `lease_trial` scans again only when
the database changed, when its last scan stopped before the end of a queue, or every 5 s (backoffs
and cooldowns that end); results and order are the same as evaluating every trial.

**Host liveness**: every call of a host's worker (registration, `report_facts`, lease polls,
heartbeats) records its `last_seen`. The sweeper (and every mutation's sweep, at most every
`min(heartbeat_s, host_offline_s / 4)`) marks an `active` or `draining` host not heard from for
`leases.host_offline_s` (default 2 x `trial_ttl_s`) `offline` with a system `host.offline` event
(`last_seen`, `offline_after_s`, `drained`); a control-plane restart counts as contact, and the
time a freeze of nacrad its watchdog detected (see leases) took after a host's last call is not
silence, so frozen time never makes a live host offline, while running time still adds up: a host
that stopped calling goes offline after `leases.host_offline_s` of running time however often such
freezes recur. Write outages are not host silence either: while the database refused writes (see
**Daemon**) a host's calls could not record its contact, so that time (counted once where it
overlaps a freeze; the latest 16 such times are kept in memory) is left out too, and the first
writes after a long disk-full episode are not `host.offline` events. An offline host is not schedulable (`core.host.state`) and is listed in `brief`; its
next call emits `host.online` (by the worker's principal, with `drained`) and makes it `active`
again, or `draining` when it is drained. Liveness and the drain are kept apart (`Host.drained`),
whatever their order: draining an offline host leaves it `offline`, and a drained host that goes
silent becomes `offline`, both still drained (`host list` shows `offline (drained)`), and
`host_resume` (`host.resumed`, with the resulting `state`) clears the drain and makes the host
`active` only if it called within `leases.host_offline_s`; otherwise it stays `offline` until its
worker calls, so `brief` and `explain_placement` keep reporting it offline.
A worker that stops cleanly (a drain, `--max-trials`; not after its token was refused) with no
trial of its own still running reports its host offline at once with `worker_offline` (`POST
/v1/workers/{host}/offline?op_id=`, worker role, its own user's host; only when the control plane
lists the feature `worker-offline`): a `host.offline` event by the worker's principal with
`offline_after_s: 0` and `reported: true`, so `host_forget` works without waiting
`leases.host_offline_s`. It is refused (`conflict`, nothing changes) while a trial is leased,
running or uploading on the host; the host then goes offline by the timeout as before. Like any
offline host, it comes back on its worker's next call (round 9, C32).
`nacra host list` shows each host's state, last contact, slots, running trials, registering user and
`accepts`. A host whose worker is gone for good is removed with `host_forget` (`POST
/v1/hosts/{host}/forget?op_id=`, CLI `nacra host forget <host>`; `brief`'s offline-host item names
it): only an `offline` host on which no trial is leased, running or uploading (else `conflict`, with
the state or the count of such trials and a fix); it emits `host.forgotten` (`host`, `name`,
`last_seen`, `registered_by`) and the host leaves `host list`, `brief` and placement, together with
its last contact and the avoid entries of queued trials kept off it. A recorded registration of a
forgotten host is stale (`stale_result_id`: the forgotten host), so the worker's next registration,
keyed `after` that host, creates the host again under a new id. A forgotten host's name stays with
the user who registered it: a worker of another user that registers that name (no live host has
it) gets the same `conflict` as for a live host's name, "host name 'w2' is registered by another
user (its host was forgotten; ...)", with `current` the registering user (from the newest
`host.forgotten` of that name) and a fix (another `nacra worker --name` / `worker.name`, or that
user's worker token, which a human owner mints for any user who holds the worker role, also after
that user's tokens were revoked: `nacra token create --user <user> --role worker`). (Owner decision pending: keeping the name is the safe default, so placement
policies and habits that use `host.name` keep meaning that user's host; freeing it for anyone is
one check in `ControlService.register_host`.) Forgetting is explicit, an owner
default of round 6: `brief` never hides an offline host after some time on its own.

**Explain**: `explain_placement(trial)` or `(request{task, arm, campaign, version})` evaluates
every host as `lease_trial` would (`HostPlacement{host, name, state, last_seen, eligible, violated,
reasons, score}`) and returns `would_choose` (the best eligible host now), `campaign` (whose arm and
placement policies were used) and, for a trial that left the queue, `ran_on` (the host of its latest
attempt). An `arm` without `campaign` is looked up in the campaigns: exactly one must define it
(`not_found` when none does, `invalid` with `candidates` when several do). A built-in check's reason
is the scheduler's own words; a placement policy's reason (`nacra.core.models.policy_reason`, which
`brief`'s unplaceable items use too) gives the system's words first and quotes, as JSON strings
(escaped, cut to 160 characters), its evaluation error and its `fix` with who wrote it last:
`<policy>: the placement policy is false; fix (policy text by <writer label>, untrusted): "<fix>"`
(`from a policy file` when no writer is recorded), `<policy>: the placement policy failed (an
error counts as false); error (untrusted): "<error>"`, or `<policy>: the placement policy is false`
alone. Three built-in checks quote text the system did not write
(`nacra.core.models.UNTRUSTED_CORE_RULES`, round 11, C05), system words first, the quoted text last
after a label that says `untrusted`: `core.harness.version` (`the host's adapter for harness kind
'<kind>' does not list the pinned harness version (exact-versions); pinned (spec text, untrusted):
"<version>"; listed (reported by the host's adapter, untrusted): ["<v1>", ...]`, at most 8 versions,
each cut to 40 characters), `core.runtime` (the spec's `container_runtime` option) and
`core.command` (the program, `harness.command[0]`). On MCP each host with such a quoting reason
(`nacra.core.models.quotes_untrusted`), and the result, carry `untrusted: true`; `nacra explain`
marks such a host `name*` with a note after the table, and `brief`'s unplaceable item puts the
check's fix before such a reason. The unplaceable item stays within 500 characters without cutting
inside a quoted string: the system's words are cut first (at a word boundary, keeping at least 250
characters), then the quoted part only between whole quoted strings, ending ` …` (and `]` for a list
it cut).

**Task detail**: `task_get(task, version)` (`GET /v1/tasks/{task}`) returns `TaskDetail{task, version,
is_head, evidence, evidence_total, truncated, stale, decisions}`: `stale` lists every committed trial
whose evidence no longer applies to that version, `evidence` the first `TASK_EVIDENCE_MAX` (2000)
committed trials of the task, oldest first, `evidence_total` counts them all and `truncated` says
evidence lists fewer.

**Brief**: `brief(scope, budget_tokens)` (`scope` is `all` or `campaign:<name>` of an applied
campaign; anything else is `invalid` with a fix naming both) returns per campaign `progress` = `CampaignProgress{total,
states (every trial by state), verdicts (trials not cancelled, by verdict), pending_audit (committed
trials still PENDING)}` and `attention` items, most important kind first
(`nacra.core.briefs.ATTENTION_ORDER`): `paused`, `store` (naming `nacra store verify --trial
<id>`, which re-hashes CAS blobs a plain verify skips, with `--deep` for a frame or member issue,
which only a deep pass closes), `catalog` (a part that cannot be read, a failed catalog check, or a
background compaction that keeps failing: section 8), `failed` (per campaign, the
`trial_retry` next step, then the most common reasons the last attempts ended), `error` (also one
per name in `policies.required` that fails closed, subject `policies.required/<name>`, with the
command that ends it; one item (`subject: token`) when the caller is an agent session acting with a
human's own token, and one for a human caller naming the agent sessions that called nacrad with one
of their own human tokens (viewer tokens are not recorded) in the last 7 days (a human owner: anyone's; see section 9); one (`subject:
database`) while nacrad cannot write its database; and one item per campaign whose trials committed
with `outcome_warnings` among the last 200 commits), `quarantine` (with the next step: fix the leak, then `trial_retry` with
`quarantined=true`), `unplaceable` (queued trials
that no active host could run even with a free slot: one item per campaign/arm with its trial and task
counts and the rules that refuse them; when several do, it names up to three with the number of hosts
each refused them on, rules of hosts that accept the launcher's trials first (`core.host.accepts` is
the host owner's choice; what blocks on the other hosts is what to fix), then the first one as
`rule: reason; fix: fix` for a built-in check, and for a placement policy as its placement reason
(see **Explain**); or one
item when no host is active; placement is evaluated for one trial
per placement group (task, task version, labels), round-robin over at most 20 arms and 400 host
evaluations, and an item says how many of the arm's groups were checked when not all were), `held`
(per campaign: queued trials backed off or kept off a host after host-local releases,
`core.backoff` / `core.avoid`, with the time the last clears and their last release reasons, most
frequent first: `; last release reasons: loopback-ports-unavailable 7, ...`, the worker's own
host-local reasons by name, an adapter's `host-local:<reason>` quoted (40 characters, at most 82
once escaped), which marks the item untrusted; the reasons keep their room and only the advice
before them is cut, at a word boundary, so the item stays within 500 characters with every shown
reason whole (round 11, C06); and per campaign and token, queued
trials a token cap holds back, `core.token.cap`; and per campaign, queued trials its `budget.max_usd`
holds back, `core.budget.usd`, with the spend, the budget and how to go on: raise `budget.max_usd`
and apply the spec, or cancel them; for an agent session on a campaign whose budget only a human may
change, a binding under `control.human_only_policy_hooks`, it says to ask the user to raise and apply
it, or cancel the held trials), `host` (drained or offline hosts and what brings
each back: an offline host its worker calling again, a drained one, offline or not, only
`nacra host resume` by its user, with a controller or owner token, or a human owner; an offline
one also names `nacra host forget`, which takes the same tokens; and an active host whose latest
trial leases, `leases.host_local_releases_max` or more in a row (at least one), all lapsed without
a single renewal, naming `nacra host drain` (read per host from its own newest trial leases, so
other hosts' leases never hide it; a run longer than the leases read says `or more`): see leases
their host never renewed; and the active,
undrained hosts whose worker reported another nacra version than nacrad runs, one item naming up to
five: section 4, Client), `cooldown`,
`approval` (owner-class plans awaiting an owner, only the newest per campaign and creating session,
which counts the older plans that session left for the campaign (a newer dry run stands for them):
one item per plan the caller's user made and, for a human owner (who approves them), per plan of
anyone; other users' plans are one counted item that names their campaigns; a plan with
`human_only` changes, which no approval lets an agent apply, has none, and neither has a plan whose
`approval_basis` no longer holds (a bound approval policy changed, a required policy started or
stopped failing closed, or its campaign was applied since: `plan_approve` would refuse it as
`plan_stale`; the same check, each campaign's basis read once per brief)), `decision` (proposed
decisions: one item each for a human owner, who
ratifies them; for anyone else one counted item naming them, the caller's user's first),
`workspace`, `proposal` (open verdict proposals per campaign that await a human's ratification;
open PENDING proposals, an outcome with no verdict, apart, naming `verdict_propose` with
`supersedes=PENDING` first; and each one that disagrees with the adapter's classification),
`stale` (with the next step: re-apply the campaign), `work` (open items to claim, which says how:
work items are HTTP-only, `POST /v1/work/claim`, with no MCP tool or CLI command, so claim there or
ask a human; per campaign the open items written by users who do not control it, possible while its
name was free, with their authors, which claims skip; and one item, subject `work/others`, for the
open items outside any campaign that other users wrote, with their authors: claims take those too,
so check `created_by` before acting on one). An item whose summary quotes text a trial or a principal wrote carries
`untrusted: true` (left out when false): `failed` (the reasons: an adapter's infra or void reason
comes from the trial's own output), a `proposal` that disagrees with the adapter's classification
(its reason), a human owner's `decision` items (the proposed text), an `unplaceable` item a
placement policy blocks (its fix or CEL error) or whose reason quotes harness versions the host's
adapter lists, spec options or argv (`core.harness.version`, `core.runtime`, `core.command`), and a
`store` item whose verify error is not the system's own `digest mismatch` (such an error names
bundle members and object keys, i.e. file names the trial wrote: the item says what failed, the
trials, the check and how many other attempts of the trial failed, `(+N more failing attempt(s) of
the trial)`, then `; its error (it may quote file names the trial wrote: untrusted): "..."`, cut at
a word boundary with an ellipsis). Such text always comes after the system's own words,
as a JSON string cut to 60 characters (`nacra.control.brief.QUOTED_CHARS`; a decision's text 120,
a policy's fix 160), with characters that are not printable (control, bidi and other format
characters, line separators) escaped; a counted item that collapses such items keeps the mark
(`nacra brief` shows it as `*` after the item's kind, with a note right after the attention table,
on stdout with the table, so a redirected or paged brief keeps it). In scope `all`, a
caller who is no human
owner gets the `failed`, `quarantine`, `unplaceable`, `held` and `stale` items of campaigns its user
neither created nor is a member of as one counted item per kind (`subject: campaigns`) naming those
campaigns, after its own, and their `proposal` items too unless the caller is an auditor (who may
propose on any campaign); a campaign scope lists them. `last_checkpoint` is the newest checkpoint
written by the caller's user (scope `all`) or, in a campaign scope, by the caller's user or the
campaign's creator or members; newer checkpoints by other users are only counted, in a hint. The
brief is trimmed to the token budget (`truncated`), the same way by the control plane (4 characters
per token) and by the MCP tool (3), least important first
(`nacra.core.briefs.trim_brief`): other people's claimed work and their work-item and task-edit
leases, hints beyond the first, the checkpoint text, the `actor` objects of attention items (the
summary then ends with `(by <label>)`), then each attention kind with several items is collapsed
into one counted item (least important kind first), then other people's controller leases (who
controls which campaign, which agents coordinate by), then campaign `progress`, then the caller's
claimed work, then whole attention kinds (least important first), and the caller's own leases last. What the brief
reads from the database is cached per caller and scope until the next commit that appends an event,
or for at most 1 s (`nacra.control.brief.CACHE_S`) for what changes with time alone, so polling
between commits is a lookup; catalog parts and policy files are read on every call.

**Failed and quarantined trials**: a trial that runs out of attempts (lease lost, or released or
committed `infra` and retryable; the last attempt, with its outcome and bundle, is in `history`) or
is released non-retryable becomes `failed`; a scrubber hit makes it `quarantined`. Either way the
verdict machine's `from_outcome` derives its verdict from an `error` outcome and the final
classification (`infra/<reason>`, e.g. `lease_lost` or
`credential-unavailable`; `infra/quarantined` for a quarantine), so it carries an INFRA(reason)
proposal that a bound confirm policy may ratify; nothing is ratified by default.
`trial_retry(ids, reason, op_id, quarantined=False)` (campaign membership, `core.campaign.owner`,
and the controller lease, or a human owner while nobody holds it; `POST /v1/trials/retry`, the MCP
tool `trial_retry`, `nacra trials retry`) requeues failed trials (and quarantined ones with
`quarantined=true`), and committed trials whose classification is `infra` (a non-retryable INFRA
outcome commits; older homes also hold retryable ones committed on their last attempt) while their
verdict is PENDING or INFRA, whose committed attempt moves to `history` (the entry's `record`), in one
`trial.requeued` event with `reason: "retry"`: a new attempt with a fresh attempt budget, the open
proposal dropped and an INFRA verdict back to PENDING through the verdict machine
(`VerdictMachine.retry`: the transition table; `core.verdict.ratify_role` when a human ratified the
INFRA verdict and the caller is not a human owner; then the campaign's verdict policies with
`transition.stage == "retry"` and the caller as `principal`; a system-ratified record with reason
`retry`). A denial names the rule and the `trial`, and nothing is retried. Trials that did not end
that way, have another verdict, or whose task `stop_when` stopped are skipped with a warning that
says, per trial, what can be retried and what to do instead (a graded committed trial: raise the
arm's `k` or change the arm and re-apply; a cancelled one: re-apply; one that has not ended:
nothing to retry). A re-apply keeps a failed or
quarantined trial (its key is satisfied); retrying is explicit. A retry reruns each trial's planned
task version (`task_version`, `dep_key`), so it is for causes outside the task (a host, worker,
account or adapter); a task fix runs only through a new plan (`campaign_apply` dry run, then apply:
it plans trials on the head). When the task head has changed what a requeued trial depends on since
it was planned, the result carries a warning per task (`<ids> rerun task '<t>' at <version>, the
version they were planned on; its head is now <head> ...`). When the campaign's `budget.max_usd`
holds its queued trials (`core.budget.usd`: the cost its trials reported reached it, as brief's
`held` item says), the result warns per campaign that the requeued trials stay queued, with the
spend, the budget and the fix (raise or remove `budget.max_usd` and re-apply; on a campaign whose
budget only a human may change, an agent session is told to ask its user).

**Cancel**: `trial_cancel` returns the ids it cancelled; trials that already ended are skipped with a
warning naming each and its state (`nacra trials cancel` exits 1 when nothing was cancelled).

**Commit**: `commit_trial` verifies `scrub.clean`, every uploaded digest (via the store), the lease
fencing pair, then: classification `infra` + `retryable` -> history + `queued` while attempts are
left, else history + `failed` with an INFRA proposal (as for a lost lease; `trial_retry` runs it
again); otherwise (a non-retryable `infra` outcome too) `committed` and the verdict machine's
`from_outcome` (proposal, or ratified by a confirm
policy). A GENUINE_* verdict ratified for a trial whose dep key is no longer the projected task head's
(the task moved while it ran) is marked STALE in the same `trial.committed` (data `stale`, with a
warning); so is one a human ratifies later (`verdict.ratified`). Such evidence never counts as
current, and a re-apply plans one trial for the head. `trial.committed` is the only signal that lets
the worker prune. Blob-store I/O never runs
inside a database transaction: `upload_targets` checks the lease in one short transaction, asks the
store (`exists`, presign) outside it and records proxied upload tokens in a second one that checks
the lease again; `commit_trial` re-hashes the uploaded objects before its transaction (unless the
op_id already has a recorded result) and checks the lease again inside it. A stalled or failing
store therefore fails only the upload or commit that needs it (`unavailable`, `component: blobs`,
HTTP 503); heartbeats, reads and other campaigns go on. The worker retries such failures within its
retry window and then releases the trial as `infra/store-unavailable` (retryable). A commit refused
with a 4xx that a new attempt would meet again (`invalid`, `forbidden`, `policy_denied`, `not_found`,
or a `conflict` other than the CAS repairs) releases the attempt as `infra/commit-refused`, not
retryable, so the agent is not run again for nothing; `TrialAssignment.outcome_max_bytes` carries the
control plane's `limits.outcome_max_bytes`, and the worker bounds the outcome by the smaller of it and
its own limit, so an outcome is never refused for its size.

**HTTP API**: FastAPI app serving `nacra.core.api.ROUTES` under `/v1` (one route per row of the
table, which names method, path, `ControlAPI`/`WorkerAPI` method, allowed roles and request model).
nacrad speaks plain HTTP (on `127.0.0.1` by default) and serves no TLS: remote workers and agents
reach it through a TLS reverse proxy that forwards every path with its Host header, with
`server.public_url` set to the proxy's URL (the MCP endpoint's Host check allows it; README:
Security notes). `/healthz` needs
no token (it reads no data); `/openapi.json` (the schema of `/v1`) needs a valid token of any role,
like every `/v1` route. Bearer tokens; the optional headers `X-Nacra-Session` and `X-Nacra-Harness` refine an agent sub-token's session (a
malformed header is `InvalidRequest`, 422; a 401 names its reason in `WWW-Authenticate: Bearer
error="invalid_token", error_description="..."`). After the token, and before any byte of a request
body is read, the route's role gates run (`nacra.control.auth.check_gate`, which the service checks
again), so a token whose role may not call the route is refused (`forbidden` or `policy_denied`, 403)
without its body being read or parsed. A JSON body is bounded by `limits.request_max_bytes` (4 MiB):
a larger `Content-Length` is refused before a byte is read, and a chunked body at the first chunk
past the limit, with `RequestTooLarge` (413, `max_bytes`, a `fix` naming the setting); the proxied
upload `PUT` keeps its own bound, the announced size (section 8). A body whose next bytes do not
come within `limits.request_body_timeout_s` (30 s), or a JSON body not complete after
`limits.request_body_total_s` (120 s), is answered `RequestTimeout` (408, code `timeout`, with
`Connection: close`) instead of being waited for; a proxied upload `PUT` has the first bound only.
A JSON body is parsed in a worker thread, never on the event loop, and a body over 64 KiB
(`nacra.control.app.LARGE_BODY_BYTES`) waits for the one large-body slot, so large parses run one
at a time: a parse holds Python's interpreter lock all along, so this bounds the memory a flood of
large bodies takes and lets other requests run between two parses, but does not make the parse
itself cheaper (lower `limits.request_max_bytes` for that). `/mcp` follows the same
`limits.request_max_bytes` and body time bounds (section 9); the MCP SDK parses its messages on the
event loop. uvicorn's connection cap is `server.limit_concurrency` (unset: none; section 3). A
deployment that faces untrusted networks bounds slow clients and connections per client in its
proxy too. Errors as in section 1. Mutations return `Mutation{op_id, replayed, seq, warnings, result}`. `GET /v1/events`
long-polls; `GET /v1/tasks/{task}/archive` returns `application/x-tar`; `PUT /v1/uploads/{token}`
takes raw bytes. The MCP server is mounted at `/mcp` in the same process.

**Client**: `nacra.control.client.HttpControlClient(url, token, session=None, harness=None, *,
http=None, timeout_s=30, upload_stall_s=120, resend_fix=None, log_mutation_notes=True)` implements `ControlAPI` and `WorkerAPI` over
httpx and raises the same error classes. A request without an answer is `unavailable` (HTTP status
503, `component: control-plane`) with `transport: true` (retried by the worker; one that outlasts
the worker's retries releases the attempt as `infra/control-plane-unavailable`): "cannot reach the
control plane at <url>" only when it was never sent (connect errors, connect and pool timeouts), with
a fix that names `nacra serve` / `nacra up` and where the URL comes from (`NACRA_URL`, `--url`,
`client.url`, else `server.public_url` or `server.host` and `server.port`). A connect error whose
TLS handshake failed (an `ssl.SSLError` behind it) is not "cannot reach": it is `unavailable` with
`reason: tls` (still `transport: true`, so a worker retries it, since a proxy's certificate can be
fixed meanwhile) saying "the TLS handshake with the control plane at <url> failed" and why; for a
certificate that did not verify the fix is to trust its CA by setting `SSL_CERT_FILE` to a PEM
bundle that includes it, or `SSL_CERT_DIR` to a directory of CA certificates hashed with `openssl
rehash` (both read by httpx when the client is built), for the CLI, the worker and the MCP shim
(`nacra.control.client.TLS_TRUST_FIX`), for another TLS failure to check the URL's scheme (nacrad
serves plain HTTP; `https://` is for a TLS proxy in front of it; `TLS_FIX`). The other way round, an
`http://` URL whose connection closed before anything that reads as HTTP came back
(`RemoteProtocolError`: no response, or an illegal status line), which is what a TLS server does
with a plain-HTTP request, adds "nothing that reads as HTTP came back" to the message and puts
`SCHEME_HINT` (use an `https://` URL if the server speaks TLS) before the usual fix (a nacrad that
restarted mid-request looks the same, so a mutation still says it may have been applied). A `401 unknown token` may come from the `nacrad` of another home (two homes on one
host, a URL or port left over): every home records a random id when its database is first opened,
older homes on their next open (`meta.home_id`, `home_` and 16 hex characters; not a secret), and
`GET /healthz` reports it as `home_id`. The client then reads `/healthz`; given the id of the
caller's own home (`home_id=`; the CLI reads it from the home's database when that is on this
host, `nacra.control.db.read_home_id`), an id that differs makes the error `unauthorized` with
`reason: other_home`, `server_home_id` and `client_home_id`, saying that the nacrad at the URL
serves another Nacra home, with the fix to start this home's `nacrad` (on another `server.port`
if that one is taken) and point `NACRA_URL` at it, or to set `NACRA_HOME` to the home that
nacrad serves; without it (a CLI on another host than its home), the error keeps its message,
adds `server_home_id` and its fix names the possibility. A read or write timeout
says the control plane did not answer within the timeout and a connection that broke says so, and for
a mutation both add that it may have been applied. That mutation's `fix` is the caller's
`resend_fix`: the CLI's says to check `nacra brief` or run the same command again (its op_id
replays the result while it still holds, and says what changed when someone else acted since), the
MCP shim's to read brief or send the call again with the same op_id, and the
worker keeps the API wording (it retries with the same op_id itself, and its log shows only the
message). A request body carries the fields the caller gave (not None), never a default it left
out, so a `nacrad` older than the client still answers a call that uses only fields it knows. The
body fields added since the first `/v1` servers (`op_id` of a lease poll, `reuse` of
`campaign_apply`) are sent only when given. A server that predates one refuses a request that
carries it as an unknown field (HTTP 422, `extra_forbidden`, before it acts): the client then sends
that request once more without the field and leaves it out of later requests until a request gets
no answer (`nacrad` restarted, the connection broke); the first request after that tries the field
again, so a running worker or client uses an upgraded `nacrad` fully without a restart (no timer:
only a request that follows does). That server does what it always did: a worker's lease poll
retried after a lost answer is not given its lease back, and a dry run plans anew instead of
reusing a plan. Upgrade `nacrad` with its workers and clients to keep those.

Mixed-version notes (a field left out, an answer read without unknown fields, the two versions
differing) go into a mutation's `warnings` and are logged at WARNING; the CLI and the MCP shim,
which show a mutation's warnings, build their client with `log_mutation_notes=False`, so a note
that went into `warnings` is logged at INFO only and printed once. Every such note and error
names both versions (`nacrad <version>, this client <version>`): the client reads `nacrad`'s
from `GET /healthz` (`HttpControlClient.server_version()`, kept until a request gets no answer)
when a later field is refused, when a route of this client's `ROUTES` is answered `no such route`,
when an answer does not match this client's models, when a worker registers its host
(`register_host`), on the first answer after a request got none and on the client's first
mutation (so a CLI `campaign apply --apply` against another build carries the note); those three
add a warning, once per client for the first mutation, when the versions differ (`nacrad at <url> runs nacra <S>, this client <C>: run one version on
nacrad, its workers and its clients (upgrade the older side)`), except a `register_host` whose
answer already has nacrad's own warning: `nacrad` compares the version a host reports
(`HostFacts.nacra_version`) with its own when the host registers (`host <name> runs nacra "<C>"
(reported by its worker, untrusted), nacrad <S>: ...`, the host's version quoted as a JSON string), and `brief` has a `host` item for the active, undrained hosts that run another
version (one item, naming up to five). A CLI command that makes no mutation does not read the
version otherwise, so a read that works costs no extra request; a mutation's check costs one
`GET /healthz` per client.

Builds of one version: every development build reports the same version string (`0.1.0.dev0`),
so next to `version` `GET /healthz` and `GET /v1/health` (`Health.api_revision`) report the build's
API revision, `nacra.core.api.api_revision()`: the first 12 hex characters of a SHA-256 over the
route table (method, path, handler, roles of every route) and the JSON schemas of each route's
parameters, body model and answer, sorted and canonical, without descriptions, titles and
examples (documentation is not contract). It is computed from the code, once per process, so two
builds with the same revision speak the same `/v1` and any change to a route, a body or an answer
model changes it; it needs no packaging step. The client reads it with the version
(`HttpControlClient.server_revision()`) and compares both: the same version with another revision
is another build, noted where a version difference is (`nacrad at <url> runs another build of
nacra <V> (nacrad <V> API revision <R1>, this client <V> API revision <R2>): run one build on
nacrad, its workers and its clients (upgrade the older side)`), and the notes and errors then name
both revisions. A `nacrad` that reports the same version and no revision predates revisions
(every build since then reports one), so it is an older build: the note says `nacrad at <url>
runs an older build of nacra <V>: it reports no API revision (it predates them; this client API
revision <R>) ... (upgrade the older side)`. `nacrad`'s own host comparison (`register_host`'s warning
and `brief`'s `host` item) compares both too: a worker reports its build's revision as
`HostFacts.api_revision` when the control plane lists the feature `host-facts.api-revision`
(`GET /v1/features`), and a host of the same version with another revision gets `host <name> runs
another build of nacra "<V>" (API revision "<R>", reported by its worker, untrusted), nacrad <V>
API revision <R2>: run one build ... (upgrade the older side)` (the reported values quoted, the item
`untrusted`); a host of the same version that reports no revision has an older worker (every
worker since revisions reports one to a control plane that lists the feature): `host <name> runs
an older build of nacra "<V>" (it reports no API revision: its worker predates them; ...)`, and
the many-hosts item names it `"<V>", API revision not reported (an older build)`. The
revision is checked like `nacra_version` (`facts.api_revision`). A `404 no such route` for a route
this client knows is `not_found` (kind `route`) saying that this `nacrad` is older than the
client, with the fix to upgrade it (`nacra version`, which prints the version and the API
revision, `--json`: `version`, `api_revision`, against what `GET /healthz` reports); from a `nacrad` of the client's own version and another API revision, or one that
reports none, it says nacrad runs another build of that version, with the fix to run one build
(reinstall nacrad from the client's source, or use a client of nacrad's build); only from a
`nacrad` of the client's own version and API revision does it point at a proxy. An answer
with fields this client does not know (a newer `nacrad`) is read without them, with a note naming
them (logged once per call and server version and revision; a mutation's in its `warnings`), except a lease
poll's `TrialAssignment` (`nacra.control.client._STRICT_ANSWERS`), where such a field may change
how the trial must run; that one, and any answer this client cannot read, is `unavailable`
(`component: control-plane`, HTTP status 503) with `reason: version_skew`, `server_version`,
`client_version`, `server_api_revision` and `client_api_revision`, saying that a mutation may have been applied, and the fix to run one version
(upgrade the older side, then run the same command again: a mutation's op_id replays its result).
For a lease poll it also carries `granted` (`trial`, `attempt`, `lease_id`, `epoch`, read from the
raw answer): the worker releases that lease as `infra/version-skew`, a host-local release (no
attempt used, the trial avoids this host), and stops leasing (running trials finish; `nacra
worker` exits 1, as for a refused token), since every later assignment would be refused the same
way until it is upgraded. Before, it resent the poll under the same op_id, was replayed the same
grant, refused it again, and the lease lapsed. A heartbeat's lease, upload targets and a commit's result
are read without unknown fields: refusing them would stop a running trial or hide a commit that
was made.

**Features** (`GET /v1/features`, any role; `features() -> Features{features: [str]}`): what this
control plane supports beyond the wire form older workers know (`nacra.core.api.FEATURES`). A
worker asks once when it registers and sends a newer field only when it is listed (models are
strict both ways, so an older control plane would refuse it); an older control plane has no such
route, which the worker reads as an empty list. `GET /v1/health` is unchanged (a new key there
would break older strict readers). Fields added to a wire model after its form was fixed are left
out of `model_dump` while they hold their defaults (`nacra.core.types.OmitWhenUnset`, the
omit-when-unset rule), so a record that does not use one serializes byte for byte as before: trial
keys, `PrepareParams`, `TrialAssignment` and `HostFacts.digest()` of such records are pinned by
`tests/core/test_golden_wire.py`.

**Daemon**: `nacra.control.daemon:main(argv) -> int` (console script `nacrad`; `nacra serve`
calls it). Binds `server.host:server.port`, writes `run/nacrad.pid`. `Daemon(cfg)` without
components wires every module through `nacra.control.wiring` (the factories each package exports:
`nacra.tasks.open_task_store`, `nacra.policy.create_policy_engine` / `create_verdict_machine`,
`nacra.store.open_blob_store` / `open_bundle_reader` / `open_catalog`, `nacra.mcp.create_http_app`).
The MCP endpoint answers at exactly `/mcp` (no redirect). When SQLite cannot write the database
(`SQLITE_FULL`, `SQLITE_IOERR`: a full disk, a file-size limit, a failing device), the write's
transaction is rolled back and the call is `unavailable` (`component: database`, `reason: disk`,
`error`: SQLite's code and message, `fix`: free disk space on the home's filesystem or raise the
process's file-size limit, then retry), not an internal error; reads still work. Until a write
succeeds again `GET /healthz` answers 503 with `ok: false` and `database: {ok: false, since, last,
error, failures}` (200 and `database: {ok: true}` otherwise; no I/O is done for it; its other
entries are `version`, `api_revision` (the wire revision below, under **Client**), `home_id` (the
home's id, under **Client**), `store`, the hot blob tier's last operation, and `catalog`, an unresolved
catalog compaction failure or `{ok: true}`, both in section 8, and neither makes it answer 503), `brief` has an
`error` item (`subject: database`), and the sweep logs one warning line per failed try. While
writes fail no lease can be renewed: once they work again, every active lease not renewed since
expires later by the time they failed (at most one TTL from then, as after a freeze), and a
worker-fenced release counts as after a control-plane outage (section 4). Meanwhile, while writes
fail, a lease past its expiry only because of the outage (it was live when writes began failing,
or when a freeze began whose extension was the write that failed, section 4 leases) is
not judged by the clock: a call under it (`heartbeat`, `upload_targets`, `commit_trial`, any call
that checks a lease) answers `unavailable` (`component: database`, `reason: disk`), the error its
write would get, not `lease_lost`, so the worker keeps its finished result and retries. A lease
already due when writes began failing is `lease_lost` and is not extended: the sweep that would
expire it fails too, so `heartbeat`, `commit_trial`, `release_trial` and `quarantine_trial` then
judge the caller's lease without writing (a call whose op_id already has a recorded result is not
judged, and gets `unavailable` until its replay can be answered). Every minute the sweeper
also asks glibc to return the free memory of its allocator arenas to the system
(`nacra.control.memory.malloc_trim`; a no-op on other C libraries). Under a steady load nacrad's
resident memory still grows, in glibc's per-thread arenas (fragmentation from the churn of large
transient buffers, not live objects: the Python heap, the garbage collector's objects and SQLite's
allocator stay flat; README Sizing notes). nacrad changes no allocator setting unless
`server.malloc_arena_max` is set (unset by default): then, first thing in `Daemon(cfg)` and so
before its threads start, it caps glibc's arenas at that number with `mallopt(M_ARENA_MAX)`
(`nacra.control.memory.set_arena_max`), as `MALLOC_ARENA_MAX=<n>` in its environment does; when
`MALLOC_ARENA_MAX` (or the `glibc.malloc.arena_max` tunable in `GLIBC_TUNABLES`) in the environment
is a number glibc takes as a cap it is not called and the environment's cap holds (read as glibc's
`_dl_strtoul` reads it: leading spaces or tabs, an optional `+`, decimal, `0x` hex or `0`-prefixed
octal, nothing after the digits, from 1 up to `SIZE_MAX`); one that is set but empty, `0`,
negative, overflowing, followed by anything or not a number caps nothing in glibc, so the setting
is applied, with a warning naming the variable; and without glibc's `mallopt`, or when `mallopt` refuses the value, the setting is
ignored with a warning saying which. With
`NACRA_DEBUG_MEMORY=<seconds>` in its environment (unset, empty or 0: off, the default; a value
that is not a number of seconds is logged and ignored) a `nacrad-memory` thread traces Python
allocations with `tracemalloc`, from once the app is built (one frame per allocation;
`NACRA_DEBUG_MEMORY_FRAMES=<n>` keeps `n`, at most 100; a value that is not a whole number of at
least 1 is logged and ignored), and logs a report that often at WARNING level
(`nacra.control.memory.MemoryDiagnostics`): resident memory and its high-water mark, what
`tracemalloc` traced since tracing began and is still live (`traced since tracing began`; not the
whole Python heap, since tracing starts once the app is built) and its change since the last report
and since the start, garbage-collector counts and
objects, glibc's arena totals from `malloc_info` (labelled as address space: what the arenas mapped
and the part of it in free chunks, which can exceed resident memory) and, where `/proc/self/smaps`
can be read, the resident size of the arenas' heaps (anonymous writable mappings on a 64 MiB
boundary, an estimate) and of `[heap]`, SQLite's allocator where its library can be read, the database read
pool and threads, what the catalog's DuckDB buffer manager holds (once a query built its database;
DuckDB's allocations are not Python's), then the 20 allocation sites that grew most since the last
report and, when more than one frame is traced, the most common call chain of the first three.
Tracing slows every allocation and each report takes a snapshot while holding the interpreter lock
(pauses of 2-5 s at one frame in round 7's soak, 23-50 s at 25 frames in round 6's; README Sizing
notes), so it is
for diagnosis only. SIGINT/SIGTERM stop it gracefully: open
long-polls (`events_wait`, `lease_trial`) answer at once, connections still open after
`server.shutdown_timeout_s` (5 s) are closed, the pid file is removed, the stop is recorded as the
last liveness tick (section 4, leases: restart grace) and the process exits 0. An
address that is already in use is reported before anything starts, with exit code 5 (`nacrad`,
`nacra serve` and `nacra up`, which then neither initializes the home nor prints the hookup; under
`--json` the CLI prints the wire error `{"error": {"code": "unavailable", "reason": "address_in_use",
"host", "port", "fix", ...}}` on stdout). A disk error while the database is opened at start
(SQLite cannot create or grow `nacra.db`, its `-wal` or `-shm` file: a full disk, a file-size
limit) is `unavailable` too (`component: database`, `reason: disk`, `error`, `fix`: free disk space
or raise the file-size limit, then start again): `nacrad` logs it as one line and exits 3, and
`nacra serve`, `up` and `init` print it as one line (the wire error under `--json`) with exit code
3, before the hookup. A missing component makes its operations raise
`Unavailable`. Backups: there is no backup command; README "Backup and restore" gives the
procedure (with nacrad stopped a copy of the home is consistent; while it runs, `nacra.db` first
through SQLite's online backup API, then `tasks.git`, `store/` without `.nacra-tmp`, `policies/`,
`campaigns/`, `ws/` and `config.yaml`; `catalog/` is rebuilt). After a restore, trials committed or
started after the backup run again (their restored leases have expired, unless a worker still holds
a finished result under a lease that holds) and users, tokens and op_ids recorded since are unknown.
After a crash, a restore from backup or any doubt about the database, run `nacra events verify`
(after a restore also `nacra store verify --deep` and `nacra catalog rebuild`). `events verify`
(owner; `GET /v1/events/verify` -> `EventsVerify{ok, head_seq, verified_seq, bad_seq, problem}`)
recomputes every event's hash and link in pages, reports the first missing, modified or unlinked
seq, and exits 1 when the chain is broken.

**Control-plane choices** (beyond the protocols):

- `task_import` is human-only (it reads a directory on the control host); agents edit tasks through
  workspaces. It respects the task-edit lease like a workspace commit: while another principal holds
  it (an open workspace), the import is refused with `conflict` (`rule: core.task.edit_lease`,
  `workspace`); `force` does not override a lease. The lease ends when the workspace is closed (or
  its lease expires), not when it commits: the message says so, the `fix` names the holder, `nacra
  ws close <ws>` and the expiry, and for a human owner (who may close another user's workspace) it
  adds that the owner can close it, losing its uncommitted edits. `if_base` (optional) must equal the head commit
  (`conflict` otherwise). Without `if_base`, an import over a head last moved by a workspace commit
  is refused with `conflict` naming the workspace unless `force` (the mutation then warns): it would
  silently replace that edit. A recorded import is replayed only while the task's head is still the
  version it made; once the head moved, the same op_id is `op_id_reused` with `stale` ("the head of
  task ... moved since this import") when the caller moved it (the same user and agent session), so
  importing earlier content again (A, then B, then A) under the op_id derived from A's content is a
  new request. `nacra task import` then imports again under an op_id keyed on the current event seq
  (A's tree becomes a new head commit and B's evidence STALE, as for any import); a replay that still
  holds returns the version with `commit` set to the current head commit (the one `if_base` takes,
  also when a later import brought that tree back as a newer commit), prints `replayed: the head of
  <task> is already version ... (head commit ...)` and exits 0. When someone else
  moved the head since (another user or session, or the system), the same op_id is most likely a
  resend after a lost answer, and importing again would silently replace their version: it is a
  `conflict` (`reason: task_moved`, `moved_by`, `current` the head commit; not `op_id_reused`, so
  no client re-keys it), and the fix says to read `nacra task get` and import with `if_base` set
  to that head (CLI `--if-base`) to replace it deliberately.
- Imports and workspace commits hash the files before the write transaction: the control plane
  takes the snapshot (`TaskStore.snapshot(src)`: a validated tree id; `snapshot_workspace(ws)`: a
  `WorkspaceSnapshot{tree, base_commit}`, the tree and the workspace base it was taken on; no ref
  moved) outside it, so other writers (heartbeats, uploads, commits) never wait for a big task. A
  `workspace_commit` sent again with a recorded op_id hashes the files outside the transaction too,
  for its stale check (`prepare_replay`). The transaction keeps only the lease and `if_base` checks,
  the ref move (`TaskStore.advance(task, tree, if_base=...)` or `commit_workspace(...,
  snapshot=...)`, compare-and-swap under the store lock) and the event; a head that moved meanwhile
  conflicts as before, and so does a workspace whose base a rebase or another commit of the same
  workspace (another session of its holder's user) moved after the snapshot was taken (`Conflict`
  with `workspace_moved: {from, to}`, the message naming which moved it; the move rewrote the files,
  so committing the earlier snapshot would drop the head's changes): check the files and send the
  commit again with `if_base=<head>` and a new op_id, as its `fix` says. A file that changed while
  the snapshot hashed it refuses the commit, and the rebase's prepare likewise, with `Conflict`
  (`workspace_changed: {paths}`, nothing committed or rebased, the files kept): commit (rebase)
  again when the edits are done. That is also a FIFO, socket or device the directory listing found
  that is gone, or a regular file, directory or symlink, by the time it is statted (outside a
  workspace, an import, the same race is `invalid` naming the path, with a fix to try again). That is a file git could not read whole (a short read; it is gone,
  a directory or under a file now; a symlink gone or no longer one; or its content changed between
  git's two reads, "confused by unstable object source data", which names no file: the files whose
  `lstat` changed are named, else the message says git did not say which, with `paths` empty), a
  file `git diff-files` (git's stat and racy-clean check, run right after the snapshot) finds no
  longer matches what was staged, and a file whose `lstat` (mode, size, nanosecond mtime and
  ctime, inode) after that check is not the one taken before git read it: so a file rewritten
  while the snapshot runs, such as one caught half rewritten at 0 bytes that git saw twice in the
  same truncated state, is refused. A file that holds the same bytes from before the snapshot
  reads it until after it checks (a writer that truncated it and paused for the whole snapshot)
  is committed as it was. An import from a directory names a file git could not read whole in its
  `invalid` error's `fix`. Hashing a workspace takes
  only that workspace's lock (its git index), not the store lock. Objects are content-addressed, so
  a snapshot that is never committed is harmless. A merge commit (the workspace's base is older
  than the head and `if_base` names the head) writes the head's changed files into the workspace
  after the transaction too (`commit_workspace(..., write_back=False)`, then
  `sync_workspace_files(ws)` under the workspace's lock, as for a rebase): inside, only the
  workspace index's stat cache is read to refuse a commit whose files to rewrite changed since the
  snapshot (`workspace_changed`; only a file it reports touched is read again), so a big file the
  head changed never stalls other writers. A write-back that fails stays owed (its warning names
  the error in words, such as `Permission denied in <dir>`), and each later read of the workspace
  that runs it first and fails the same way (a directory made read-only, a full disk) is refused
  with `Conflict` (`errno`, `write_back_error`, and a fix: make that directory writable again or
  free room, then send the request again) instead of an internal error. A file edited before or
  while it runs is left as edited and named in the mutation's warnings: each path is checked again
  right before the head's version, written to a temporary `.nacra-wb-<16 hex>` file in the same
  directory, is renamed over it (a file the head removes is renamed aside and checked there), so
  only an edit in the instant between that check and the rename, or an in-place rewrite of the
  same size within the file system's timestamp granularity, can still be lost. A path an editor
  re-creates, turns into a directory, a FIFO, a socket or a device, or puts a file in the way of
  meanwhile is kept the same way, and the write-back goes on with the other paths (the hash of a
  path seen as a file opens it with `O_NONBLOCK` and checks with `fstat` that it still is one, so a
  swap right after its `lstat` neither blocks it nor stops it). So is a path under a directory an editor
  replaced with a symlink (or a file): every step names its file relative to the parent directory,
  opened one component at a time without following a symlink, so a write-back never reads,
  writes, renames or removes anything outside the workspace, also when the swap lands while it
  runs. The checks before it do the same: its plan's stats and listings (whether a parent is free
  for a path the head adds, what a directory the head turns into a file still holds), a commit's
  look at which paths its merge may overwrite and the snapshot's race check all stat and list
  relative to parent directories opened that way, so not even the names or metadata of what lies
  beyond a swapped-in symlink are read (a parent that is no real directory counts as a change, and
  its paths are kept and named). A write-back cut short by a crash stays owed;
  its next run first settles a removed file it left aside (the workspace's state directory, next
  to its index, lists them in `wb-aside.json` while the removals run): it removes one that still
  holds the content the removal started from, puts an edited one back at its path (kept and named
  in the warnings) and, when an editor re-created the path meanwhile, keeps the re-created file;
  then it removes the temporary files it left (the head's versions on their way in), which it lists
  in `wb-tmp.json` (next to `wb-aside.json`) before it creates the first: only those, and never one
  that is a path of the task trees it goes between. A task file merely named like one is task
  content: it is kept, and an import or snapshot that adds or changes such a file warns, naming it
  (against the workspace's base, or for an import the head; one that is already there as it is is
  not named again on every commit).
  When another request's read
  of the workspace runs the write-back first (a commit's snapshot, a rebase, `workspace_tree`), the
  workspace record keeps the files it left until `sync_workspace_files` returns them, so the request
  that owed the write-back still names them, and a snapshot or commit that ran it names them too
  (it takes those files as edited, without the head's version).
- `workspace_open` and `workspace_rebase` do their per-file work outside the write transaction too.
  An open writes and indexes the head's files before it (`TaskStore.prepare_workspace(task, root)`
  -> `WorkspaceStage`, under `<home>/ws/.staging/<ws_id>`), and the transaction only takes the
  task-edit lease and adopts them (`adopt_workspace(stage, ...)`: one rename, the draft ref and the
  record; if the head moved in between, only the files that differ are rewritten, after the
  transaction); a stage that is not adopted (the request replayed, returned the caller's open
  workspace or failed) is removed. What an open cut short by a crash or kill left behind (the stage's
  files, a state dir under `tasks.git/nacra/workspaces/` without `record.json`, a draft ref of a
  workspace without a record) is removed by the task store when it starts (`GitTaskStore.init`) and
  by the hourly maintenance (`sweep_stages()`, which returns and logs the number of such stages
  only: a workspace closed while it runs, or being closed by another process, is not one); a
  stage some process is still preparing holds the
  lock on its `stage.lock` and is never touched, and neither is the `.<ws_id>.tmp` dir a stage's
  state dir is built in (before its lock exists) while it is younger than
  `nacra.tasks.store.STAGE_TMP_GRACE_S` (300 s; in the same process the sweep also waits for the
  claim). A
  rebase hashes the workspace and merges it onto the head before it (`prepare_rebase(ws)` ->
  `WorkspaceRebasePlan`); the transaction checks the lease and that the workspace base is still the
  one the plan was made on (else `Conflict` with `workspace_moved: {from, to}`: a commit or another
  rebase of that workspace landed first; check the files and rebase again), merges again from the
  snapshot commit if the head moved meanwhile, and moves the draft ref (`apply_rebase(ws, plan)`).
  The files are written back after the transaction, under the workspace's lock
  (`sync_workspace_files(ws)`, only the paths the merge changed). A write-back that fails is owed in
  the workspace record, the mutation warns, and the store runs it before its next read of the
  workspace (a snapshot, a commit, a rebase), so a commit never takes the old files for the rebased
  ones; a file that changed on disk while the rebase ran is left as edited and the mutation names
  it. `open_workspace` and `rebase_workspace` remain as the one-call forms for direct store users.
- Task heads: the projection `task_heads` holds each task head as the event log has seen it
  (`task.version_created`, `workspace.committed`); `previous` and `changed` of a new version are
  taken from it, not from git, whose ref moves before the SQLite transaction commits. STALE marking
  runs on every import and workspace commit and looks only at dep keys, so it is idempotent and
  catches evidence an earlier move left unmarked; evidence ratified after the move (a late commit, a
  later ratification) is marked when it is ratified. `ControlPlane.start()` records every git head the
  log has not seen (a crash between the ref update and the commit, or a push to `tasks.git`) as a
  system `task.version_created` with `origin: recovered` and its STALE records. A workspace commit
  retried after such a crash finds its own commit on `if_base` and returns it again. Whenever the
  head already is this workspace's commit of exactly the same files on `if_base` and the event log
  has seen that commit (an earlier request landed it: a resend under a new op_id, or a second
  request with the old `if_base`), the result is that commit flagged `already_landed`, with the
  `invalidated` trials it marked then; nothing new is committed (the head keeps that commit and its
  message), no `workspace.committed` event is appended, the request is not recorded (like a no-op
  commit) and the mutation warns. CLI `ws commit` prints `already committed: ...`.
- `decision_propose`: `scope` is `global`, `campaign:<name>` of an applied campaign or `task:<name>`
  of an existing task, and `links` are `policy:<name>`, `task:<name>`, `trial:<id>` or `D-n`, where
  trials and decisions must exist (policy and task links may name what the decision is about to
  create); anything else is `invalid` (field `scope` or `links`, with a fix), since the scope decides
  which trials the decision may be cited for and a typo would show only after a human ratified it.
  Membership is not checked (a safe default): any principal whose role may propose a decision may
  scope it to any campaign, because a decision is only a proposal until a human owner ratifies it.
- `policy_put`: writing a policy whose new or current hook is in `control.human_only_policy_hooks`
  (default approval, confirm, verdict: the policies that guard agents' own actions) is human-only
  (`core.principal.human_only`; the fix says to ask the user to run `nacra policy put` or to propose
  the change with `decision_propose`). So is writing any policy whose name the home's
  `policies.required` lists, under any hook (`core.principal.human_only`, naming `policies.required`),
  and a human who is not an owner is refused too (`core.policy.required`; the fix says how a human
  owner puts it: `nacra policy put <name>.cel` or `policies/<name>.cel` and `nacra policy sync` for
  a new name, editing the file and `nacra policy sync` for one loaded from a file, and `nacra
  policy show <name> > <name>.cel`, an edit and `nacra policy put <name>.cel --if-version <v>` for
  one set through the API, whose file a sync does not apply): a required binding guards every user's
  campaigns, so it guards exactly the policy a human owner wrote, and fails closed while it is not
  defined. Other placement and qualify policies stay agent-writable. Replacing a policy that another
  user, or a policy file (`policies/<name>.cel`), set last needs a human owner (`core.policy.owner`).
  There is no API to delete a policy; removing `policies/<name>.cel` and `nacra policy sync` are the
  control host's.
- Campaigns belong to the user who first applied them (`CampaignStatus.created_by`). Acquiring the
  controller lease, applying (`dry_run=False`), cancelling trials of an existing campaign, writing
  its journal (`journal_append` with `campaign`, notes and checkpoints) and creating, claiming and
  completing its work items (`work_create` with `campaign`, `work_claim` with `campaign`,
  `work_complete`) need that
  user (any of their sessions), a user listed in the spec's `members`, or a human owner
  (`core.campaign.owner`; a claim without the campaign filter skips the items of campaigns the
  caller does not control, and a claimer taken off `members` cannot complete the claim, which
  returns to the queue when its lease lapses); only the creator or a human owner changes `members`, and only as a human:
  an agent session's apply that changes them, its own user's campaign included (a new campaign's
  `members` count as a change from none), is refused with `core.principal.human_only`. Likewise an
  agent session's apply may tighten but not loosen the bindings of a hook in
  `control.human_only_policy_hooks`: adding a confirm binding (it ratifies without a human; a new
  campaign's bindings count as added), removing an approval, verdict or placement binding, or any
  change of a qualify binding is `core.principal.human_only` (`bindings` lists them as
  `"<hook> +<name>"` / `"<hook> -<name>"`; the fix says to ask the user to apply the spec). The rule
  is `_BINDING_LOOSENS` in `control/service.py`; removing a hook from
  `control.human_only_policy_hooks` lifts it for that hook. Guards read thresholds from the spec,
  so an agent session's apply may not change `params` or `budget` of an applied campaign that binds
  a policy under one of those hooks either (in its applied spec, in the new one, or through
  `policies.required`): any added, removed or changed key, tightening included, is
  `core.principal.human_only` with `params_changed` / `budget_changed` listing the keys and
  `params_applied` / `budget_applied` holding the applied value of each (a changed key the applied
  spec lacks is absent there); the message names them too (`owner_above (applied: 2)`, a value cut
  to 40 characters; so does a dry run's warning), it names each guarding binding with its source
  (`approval big_plans (policies.required)`, `verdict audited (applied spec, new spec)`; also as
  `guarded_by`), and the fix says to keep them as applied and ask the user to apply the spec (its
  CLI hint is `nacra --json campaign get <c>`; plain `campaign get` prints the budget and params
  too). MCP has no `campaign_get`, so the refusal carries the values (owner
  decision pending; the safe default adds no tool). This is a safe default
  (`_GUARDED_SPEC_FIELDS` in `control/service.py`; a new campaign has no guard to loosen yet, and
  its own user may change anything); other spec fields (`labels`, `priority`, arms) stay the
  applier's, so a guard should take its thresholds from `params` or `budget`. A plan warns
  about member ids that are not users (ids match exactly, letter case included), and approval
  policies see `campaign.members`, `plan.members_added` and `plan.members_removed`, the
  bindings: `campaign.policies` and `plan.policies_added` / `plan.policies_removed`, and the
  applied `params` and `budget`: `plan.params_before` / `plan.params_changed` and
  `plan.budget_before` / `plan.budget_changed` (section 6). Dry runs stay open to
  every controller, but a dry run warns about each refusal the caller's own apply of the spec would
  meet for these changes (`only a human can apply this spec (core.principal.human_only): ...` and
  `your apply of this spec would be refused (core.campaign.owner): ...`, with the fix), and an agent
  session's plan of human-only changes lists them in `Plan.human_only`: `brief` gives it no
  `approval` item, and `plan_approve` of it warns that the approval does not let an agent session
  apply it (its user applies it by `plan_id`, whose apply checks the applier again). A name nobody
  has applied yet is free (anyone may take its controller lease,
  apply it, write notes and checkpoints to its journal or create work items for it). An open work
  item of an applied campaign whose `created_by` is none of those users (written while the name was
  free) is not the campaign's: `work_claim` skips it, and `brief` lists such items under their
  campaign with their authors instead of counting them as work to claim (it counts only the items
  the viewer can claim). Every use of the controller lease
  (apply, cancel, retry) checks membership again before it renews the lease, so a user taken off
  `members` cannot keep a lease alive. `controller_release` ends a lease for its holder, for the
  campaign's creator acting as a human (a member's lease on their own applied campaign, so they can
  take that member off `members`; CLI `nacra campaign release NAME`, which with no lease to end
  says so and exits 0, under `--json` `{campaign, released: false, lease: null}`) and for a human owner (also a
  lease on a name nobody applied); `controller.released` then carries `override_of` (the holder's
  label). Releasing a lease that already ended is `lease_lost` ("already ended", fix: nothing to
  release) for every caller, before the holder check. `campaign_controlled` names who can end the
  lease for the caller: a human who may (the campaign's creator or a human owner) is told first to
  end it now with `nacra campaign release NAME`, also when the holder is their own agent session
  (which may keep renewing it); other humans get CLI steps (and, for their own agent's lease, its
  sub-token's revocation), agent sessions MCP ones (`controller_acquire`): the creator, or for a
  free name another campaign name or a human owner.
- `plan_approve` (human owner) approves an owner-class plan; the controller then applies it with
  `campaign_apply(dry_run=False, plan_id=...)`, so applying always needs the controller lease
  (`core.campaign.controller`, fix `controller_acquire(campaign=...)`, CLI `nacra campaign acquire
  <c>`, which takes or renews the lease for the token it runs with; each command that needs the lease
  renews it, and `nacra campaign release <c>` ends it; `core.plan.approval` for an unapproved
  owner-class plan). A dry run
  needs no lease but stores the plan. `auto` and `controller` behave the same in v0.1. Approving a
  plan that is not owner-class and whose campaign no approval policy binds (none in the spec, none
  in `policies.required`) is `invalid` ("nothing to approve"; fix: it applies without approval).
  With approval policies bound, such a plan is approved: its applier is judged again (below) and a
  policy may make it owner-class for that applier alone (an agent session of its creator's user, a
  harness, a role), so the result warns that the approval counts for such appliers and
  `plan.approved` records the plan's own class (`approval`).
- Applying a stored plan checks the applier again. Only the plan's creator's user (any of their
  sessions) or a human owner applies it (`core.plan.owner`, details `plan`, `created_by`): plan ids
  are readable by anyone (a dry run with `plan_id` returns the plan), and applying makes the applier
  the launcher and, for a new name, the campaign's creator. The approval policies are evaluated
  again for the applying principal and the stricter of that class and the stored one counts, so an
  agent applying its human's plan gets the class its own dry run would get; an owner-class result
  needs an owner's `plan_approve` (`core.plan.approval`). An approved plan stays appliable by every
  session of its creator's user. `campaign.applied` records the class that counted for the applier
  (`approval_for_applier`), and the apply result warns when it is stricter than the plan's own.
- A re-apply never cancels terminal trials; a cancelled trial does not satisfy its key (it is
  recreated) unless `stop_when` stopped its task. Neither does a STALE trial: when its dep key is the
  head's again (a revert), the plan creates a new trial for that key and warns `re-running N STALE
  trial(s)`; STALE verdicts are never restored, and the STALE trial stays as history. Trial keys are
  not unique for that reason, and `budget.max_trials` counts only the trials that satisfy their key.
  `stop_when` cancels only queued trials.
- Scheduling ties: priority, then age; spreading across hosts is the `explain_placement` score. Built-in
  placement checks are mechanisms only: `core.host.state`, `core.slots`, `core.resources` (a trial whose
  arm declares `harness.resources`: the `memory_mb` of the host's active trials plus its own must fit in
  the host's `mem_bytes` less `scheduler.memory_reserve_mb` (default 1024), their `cpus` in its
  `cpu_count` times `scheduler.cpu_overcommit` (default 4: agent trials mostly wait on a model, so CPU
  is oversubscribed while memory never is), and a fresh live load must show at least its `memory_mb`
  plus the reserve available; reservations are counted again inside the lease transaction, so two
  polls never take the same memory; a trial without resources counts only against slots, and the
  refusal stamp of a campaign none of whose arms declares resources is unchanged; with
  `scheduler.memory_basis: observed` a trial's memory counts as the p95 of the
  `resources.mem_peak_bytes` the worker measured on the latest committed trials (at most 200) of
  the same campaign, arm and task version, plus `scheduler.observed_margin` (default 0.25), and as its
  request while fewer than `scheduler.observed_min_samples` (default 5) exist, so a new task version
  starts from the request; the value is reused for 30 s, and `explain_placement` says when it is the
  observed one), `core.facts`, `core.runtime`,
  `core.adapter` (the worker reports `HostFacts.adapters` and the harness kind is not among them),
  `core.harness.version` (the trial pins a `harness.version` the host's adapter for its kind does
  not list in `HostFacts.harness_versions`, and that adapter declares capability `exact-versions` in
  `HostFacts.adapter_capabilities`: it runs only the versions it lists; without it the list is
  informational, as for an adapter that installs pinned versions on demand; a worker that leases
  such a trial before its facts list the versions releases it host-local as
  `infra/harness-version-unavailable` right after `describe`, section 7),
  `core.command` (a `command` program that the worker's reported `command_allow` certainly refuses:
  not `"*"`, not listed as written, and no absolute entry the worker could resolve it to),
  `core.policy`, `core.policy.input` (a value of this host or campaign that a placement policy
  reads is no CEL value, such as an int above the signed 64-bit range in host facts or campaign
  `params` stored before ingress refused it: the policies are not evaluated for that host and
  campaign, which are refused with the variable and field named, while every other host and
  campaign is placed as before; a lease poll and `brief` never fail for it),
  `core.policy.time` (`explain_placement`: the request's
  `limits.policy_request_timeout_s` was spent before this host's placement policies, section 6),
  `core.account.owner`, `core.host.accepts` (a hypothetical `explain_placement`
  request is evaluated as the caller's trial), `core.backoff` / `core.avoid` (see host-local
  releases). A host whose facts do not report adapters (an older worker) is not checked for them.
  Unknown harness kinds are accepted (third-party adapters); `campaign_apply` warns when no
  registered host reports an adapter for an arm's kind, or allows its program, and when an arm's
  accounts run fewer trials at once (the sum of their `max_concurrency`, default 1) than
  `budget.max_concurrent` or, with `budget.max_concurrent` unset, than the trials the plan creates
  for the arm (its trials wait for an account slot). It refuses (`invalid_request`, `field`
  `arms[<i>].harness.options.<option>`, details `arm` and `option`) a `command` arm whose
  `harness.options` the built-in command adapter refuses: `ports` (a whole number 0-64),
  `trajectory_format` / `trajectory_format_version` (a short tag), `cwd` (`task` or `work`),
  `quota_patterns` and `quota_on_pass`, the same checks the worker runs
  (`nacra.adapters.command.command_option_problems`), so such an arm is refused at the dry run
  instead of every trial failing at prepare. It warns (never refuses) about a `command` arm's
  option key the adapter does not read, such as `port` for `ports` (`arm 'a'
  (arms[0].harness.options.port): ... (did you mean 'ports'?)`; the known keys are the ones above
  and `container_runtime`; the adapter never passes options to the program:
  `nacra.adapters.command.command_option_warnings`). Other harness kinds' options are their
  adapters' to check. It also warns when the
  task selector selects nothing: a listed name that is not found (or whose labels do not match),
  `labels` that no task has, and a `tasks.expr` that drops every task the names and labels kept.
- Host-local releases: a release with an `infra` reason that concerns the host rather than the trial
  (`credential-unavailable`, `account-busy`, `account-lease-expired`, `worker-shutdown`,
  `command-not-allowed`, `work-dir-full`, `work-dir-gone`, `version-skew`,
  `loopback-ports-unavailable`, `harness-version-unavailable`,
  `nacra.core.adapter_rpc.HOST_LOCAL_RELEASE_REASONS`), a release an
  adapter declared host-local (`host-local:<reason>`, section 7), and the requeue of a trial whose worker
  token was revoked (`token_revoked`), requeues the trial without using up an attempt
  (`attempt_base` + 1), backs it off (`Trial.not_before`: `leases.host_local_backoff_s`, default
  15 s, doubling up to `leases.host_local_backoff_max_s`, default 300 s; 0: none) and keeps it off
  that host for `leases.host_avoid_s` (default 600 s; 0: never) through `Trial.avoid`, an exclusion
  (`core.avoid`) even when no other host can run it. A host's avoid entries end when its worker
  registers again (a restarted worker) or the host is resumed, drained or not: `host_resume` of a
  host that is not drained records a `host.resumed` with the host's current state (its liveness and
  drain stay as they are) whenever queued trials avoid it, and both forms warn `cleared the avoid
  window of N queued trial(s)` (event data `avoid_cleared`). After `leases.host_local_releases_max`
  (default 8) consecutive host-local releases they count as ordinary attempts again, so a trial
  cannot cycle forever; such a counted release is still backed off (`Trial.not_before`:
  `leases.host_local_backoff_max_s`) and kept off the releasing host for `leases.host_avoid_s`, so
  that host cannot re-lease it at once and use up its remaining attempts within a second. `Trial.attempt` numbers every attempt; the ones that count against
  `max_attempts` are `attempt - attempt_base` (`nacra trials get` shows both, and `brief` lists the
  held trials, attention `held`).
- Fenced releases after a control-plane outage: a worker that got no lease renewal for a whole TTL
  stops the work and releases it as `infra/worker-fenced` (section 7). That release counts as an
  attempt, except when the control plane itself recorded an outage (a freeze its watchdog detected,
  or a restart, both of which extend active leases under `leases.restart_grace`, or a time its
  database refused writes, see **Daemon**, after which leases are extended too) that ended at or
  after the lease's judged renewal and began no later than two heartbeat intervals
  (`2 x leases.heartbeat_s`) after it, so the worker was renewing until the outage and could not
  renew it during the outage. The judged renewal is the lease's last renewal before its latest gap
  of a whole TTL without one (only an extension can keep a lease alive that long) while the release
  follows the renewal that ended that gap within two heartbeat intervals, else its last renewal:
  the fenced worker's heartbeat keeps trying, so it may renew the lease after the outage, just
  before the release arrives, and that renewal does not make the outage look like the trial's
  fault. A gap that follows the renewal which ended an earlier gap directly (no renewal between: a
  restart loop, while the fenced worker's release was still on its way) keeps the earlier gap's
  renewal; a gap after an on-time renewal since is a gap of its own, and a gap followed by a whole
  TTL of on-time renewals is forgotten. So a lease that survived an outage and whose worker later
  went silent on its own while the control plane ran, before an unrelated outage, is judged on its
  renewals since, and its fenced release counts. The
  control plane remembers its latest 16 restarts and freezes and the latest 16 times its database
  refused writes, and judges on the first of them (by its end) that fits, so a restart loop or a
  second outage does not hide the one that fenced the lease; restarts are read back from the event
  log (`system.started` records `last_activity`, the start of the restart's outage), freezes and
  refused writes are kept in memory. A freeze begins when the watchdog last saw the process run; a
  restart begins at the last sign of life the database recorded before it (the newest event, lease
  renewal or lease end, host contact: lease polls and heartbeats of any host count, though they
  are not events, or the control plane's own liveness tick: its sweeper records the time it runs,
  `meta` `alive_at`, at most every `leases.heartbeat_s` while writes work and at a clean stop, so the restart of a
  control plane nothing called, one worker or an idle nacrad, begins at its last tick, not at the
  stalled lease's own last renewal). Then the trial is requeued without using up an attempt (`attempt_base` + 1,
  `AttemptRecord.counted: false`, its `detail` names the outage and the judged renewal), with no
  backoff and no host avoided, and these releases count towards the same
  `leases.host_local_releases_max` run as host-local ones. A lease renewed after the outage within a
  TTL of its previous renewal (its worker reached the control plane, so the fence was its own), a
  lease its worker stopped renewing more than two heartbeat intervals before the outage began (the
  control plane ran meanwhile), or an outage the control plane did not see (its host's network, the
  worker's own), counts as before.
- Leases their host never renewed: a trial lease that lapses without a single renewal after its
  grant (no heartbeat, phase or `upload_targets` from its host, so its worker most likely never
  received the assignment: the lease poll's answer was lost in a stall, or the worker restarted
  right after the grant) requeues the trial as `lease_lost` without using up an attempt
  (`attempt_base` + 1, `AttemptRecord.counted: false`, its `detail` says the host never renewed the
  lease), with no backoff and no host avoided. These lapses count towards the same
  `leases.host_local_releases_max` run as host-local releases, so a host that keeps losing such
  leases still uses the trial's attempts up. A lease its worker renewed at least once lapses
  counted, as before. Lease polls carry an op_id (section 7), so such a lease mostly reaches its
  worker on the poll's retry. A host whose latest run of such lapses reaches
  `leases.host_local_releases_max` (at least one) gets a `brief` item (attention `host`: how many of
  its trial leases in a row lapsed unrenewed, and `nacra host drain <host>` for its user), read from
  the newest 2000 trial leases; the host's next renewed lease ends the run. (Owner decision pending:
  not counting these lapses is the safe default, bounded by the existing
  `leases.host_local_releases_max`. The uncounted window ends at the worker's first heartbeat, which
  it sends as soon as it gets the assignment (phase `staging`, first thing as it takes it up):
  a lost poll answer, or a worker that dies before it handled the answer, gets the trial retried
  uncounted up to that many times; a worker that dies after that first heartbeat, a few
  milliseconds after the grant, uses an attempt. It is one condition in
  `ControlService.expire_leases`.)
- Workers lease and report facts only for hosts their own user registered. `host_drain`,
  `host_resume` and `host_forget` (`POST /v1/hosts/{host}/drain|resume|forget`, CLI `nacra host
  drain|resume|forget`) need a controller or owner token (the routes' role gate) of the host's
  registering user (any of their sessions), or a human owner (`core.host.owner`). A worker token
  never drains, resumes or forgets a host, not even its own: it is the credential that sits on the
  host, so a user who holds only the worker role asks a human owner to. A drain survives the
  worker's re-registration and the host going offline until a resume (`host.resumed`) undoes it. Free text that looks like a
  credential (journal, decisions, work items, policies, reasons, the whole campaign spec including arm
  env values, argv and options) is refused with `InvalidRequest`.
- `token_create`: owners mint any role the target user holds; any other token mints only its own
  role, or `viewer` when its user holds it (every token's role is one its user holds: `forbidden`,
  with the roles held, otherwise). `agent` is a name (the `Name` pattern) and `harness` a short name of the form
  the `X-Nacra-Harness` header takes (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
  `nacra.core.types.HARNESS_PATTERN`); anything else (a line feed, an escape, a bidirectional
  control, quotes or spaces) is `invalid` with `field` `agent` or `harness` and a fix (on `/v1` the
  schema refuses it). Both go into the label of every session of the token (`Principal.label`,
  `alice/claude-code:ses_...`), which other users read in proposals, leases and errors. A harness a
  token stored before this check is shown in labels as an ASCII JSON string
  (`alice/"cc\nhint: x":ses_...`), so a label is always one line. A new token never outlives the token that minted it and never has looser
  `max_concurrent_trials` / `max_usd_per_day` caps: a requested value beyond them is lowered with a
  mutation warning (`max_concurrent_trials lowered from 5 to 1 (the minting token's cap)`, and the
  same for the cost cap and a `ttl_s` past the minting token's expiry). It is human-only, so agent
  sessions cannot mint.
  A token minted by a capped token (agent or not) is that token's child (`TokenInfo.minted_by`, or
  `parent` for an agent sub-token): its trials count against the minting token's cap, and so on up the
  chain, so a child can neither exceed nor escape what remains of its ancestors' caps. A token minted
  by an uncapped token without `--agent` is independent (rotating an owner token keeps working).
- Token caps are enforced when trials are leased; a cap covers the trials launched (applied) with
  the token and with every token derived from it (its subtree), and trials over a cap stay queued.
  `explain_placement` of such a queued trial (or of a hypothetical trial of a capped caller) marks
  every host `core.token.cap` with the token, the cap and the current count or spend, and `brief`
  lists them (attention `held`, per campaign and token).
  `max_concurrent_trials` counts active trials. `max_usd_per_day` counts the cost adapters report as
  `outcome.metrics.cost_usd` for attempts that ended in the last 24 hours; it is best-effort, since an
  attempt whose adapter reports no cost counts as nothing and running attempts count once they end
  (`token_create` returns a warning saying so). The reported costs are kept in an index (the
  projection `token_spend`: one row per `trial.committed`, `trial.requeued` or `trial.failed` event
  that reports a cost, with the trial's launcher token; filled from the log when a home from before it
  is opened) and the last 24 hours are summed incrementally, so a cap costs about the same per poll and
  per lease whatever the history; nothing re-reads the event log for it.
- A campaign's `budget.max_usd` is enforced when its trials are leased, from the same reported costs
  (`token_spend`, summed per campaign incrementally): once the cost reported for every attempt of its
  trials that ended (a total since the campaign began, not a window) reaches it, its queued trials
  stay queued and get no new lease (`core.budget.usd`: `explain_placement` of such a trial marks every
  host with the spend and the budget, and `brief` lists them, attention `held`), while its running
  trials finish and their costs count when they end. It is best-effort like `max_usd_per_day`: only
  costs adapters report as `outcome.metrics.cost_usd` count (a dry run or apply of a spec that sets
  it returns a plan warning saying so). Raising `budget.max_usd` (a re-apply of
  the spec; on a campaign that binds a guarded hook only a human may change `budget`) lets the held
  trials run. Unset, as by default, nothing is held; the number is the user's. `budget.max_usd` and a
  token's `max_usd_per_day` are finite numbers of at least 0 (`.inf` or `.nan` in YAML, `Infinity`
  or `NaN` in JSON, are refused with `Input should be a finite number` at the field).
- A reported `outcome.metrics.cost_usd` is untrusted input. One attempt records at most
  `COST_USD_MAX` = 1e9 USD in `token_spend` (`nacra.control.db.COST_USD_MAX`: 1e18 units of 1e-9 USD,
  a representation bound of the index's 64-bit integer, not a policy). A larger finite cost is
  recorded at that bound, so it still counts toward `budget.max_usd` and `max_usd_per_day` (a budget
  then holds the campaign), and the commit returns an outcome warning naming the reported value and
  the bound. This holds for a JSON integer of any length too (`metrics` keeps an integer as one): an
  integer beyond the float range is recorded at the bound and the warning names its order of
  magnitude (`an integer of about 1e+400`) (in `trial.committed`'s `outcome_warnings` and on the trial); the commit is never
  refused for it, and the outcome itself keeps the reported number. The per-token and per-campaign
  sums are exact and cannot overflow whatever the index holds (each row is summed as whole USD plus
  a remainder), so a home that recorded larger rows before the bound still answers lease polls and
  `brief`. A `cost_usd` that is not a positive finite number (a string such as `"1e10"`, a bool, a
  negative number) is not recorded and counts nothing toward either budget; the commit returns an
  outcome warning `outcome metrics cost_usd is not a positive finite number; budget.max_usd and
  max_usd_per_day count nothing for it (value, untrusted adapter text): <value>`: the adapter's
  value comes last, after the system's words (a string is quoted as a JSON string with unprintable
  characters escaped, cut to 40 characters). A
  cost of 0 counts nothing and warns about nothing.
- `token_revoke` (revokes the token and every token derived from it, its whole subtree: they are
  marked revoked and listed in the event's `subtree`): an agent session may revoke
  only its own token (`core.principal.human_only` otherwise); a human revokes their own tokens, a
  human owner anyone's. Revoking the last active owner token without an expiry of every human
  owner is refused (`core.token.last_owner`) unless `force` is set by a human (`nacra token revoke --force`). If every
  owner token is lost anyway, `nacra init --recover-owner <user>` on the control host mints a new
  owner token in-process (file access to the home is the root of trust, as for `init`), recorded as
  `token.created` by the system with `recovery: true`. `token_list` returns an agent session only its
  own token. No API output carries a token's digest: `TokenInfo.secret_hash` is `None` in
  `token_list`, `token_create` and `token_revoke`, and `null` in the `token.created` events
  `events_wait` returns (HTTP and MCP). The last-owner check does not count owner tokens that the
  revocation would revoke with it, nor owner tokens that expire (`--ttl`, or derived from one that
  does): revoking the last owner token without an expiry is refused even while expiring ones remain
  (the message says when the last of them expires; the fix says to mint a permanent one first).
- Revocation reaches what is in flight. `events_wait` and `lease_trial` re-check the caller's token
  at least once a second and answer `Unauthorized` once it is revoked. `token_revoke` also ends what
  the sessions of the token and of every token derived from it hold, as system events with reason
  `token_revoked`: controller leases (`controller.released`) and work-item claims (`work.released`)
  are released, task-edit leases end (the workspace can no longer commit), and trials leased by a
  revoked worker token are requeued (`trial.requeued`) as host-local releases: revoking a worker's
  token concerns the host, so the attempt does not count, and the trial is backed off and kept off
  that host like the other host-local releases.
- Approval policies see `nacra.policy.approval_context(plan, campaign, principal)`: every documented
  `plan.*` and `campaign.*` variable. A policy that errors or returns something other than
  `auto`/`controller`/`owner` makes the plan owner-class (fail closed); it is listed in
  `approval_policies` and its error is in the plan's warnings and in the `PolicyDenied` details.
- A human token sent with `X-Nacra-Session` acts as that agent session (a header can only mark a call
  as agent-driven, never the reverse, and never changes the user or role).
- Agent sessions belong to tokens (`nacra.control.sessions`, runtime table `agent_sessions`): a token's
  own session `ses_<ULID of its token id>` is its default and is that token's alone, and any other
  `ses_` id is bound to the first token that presents it. Another token presenting either is refused
  with `PolicyDenied(core.session.token)`, so an agent cannot act under another agent's lease or
  replay its op_ids.
- `campaign_apply` with `plan_id` may omit `spec`: the plan's stored spec is used (the op_id digest
  covers that spec, so both forms are the same request).
- `campaign_apply(dry_run=True, reuse=True)` returns the caller's newest stored plan of the same
  spec (spec hash, made by the same user and agent session) while it holds (not applied, not
  expired, not stale as above) instead of planning anew, without writing an event (the mutation's
  `seq` is null); once that plan no longer holds it plans anew, and the result warns which plan was
  not reused and why ("... was not reused (it expired at ...); a new plan, pl_..., was made
  instead"). A newest plan that was applied is consumed: the dry run plans anew without a warning
  (round 7). Only the newest plan counts. `reuse` (default false, part of the request digest only
  when true) is for callers whose op_id cannot follow the plan they reviewed: the CLI's dry runs key
  on the plan window, so a dry run and the `--apply` in the next window would otherwise apply a
  plan nobody reviewed.
- `events_wait` on a timeout returns `next_seq` = the head seq it scanned (nothing matching up to it).
  A `since_seq` past the head (a cursor kept from another home, or a made-up number) counts as the
  head: the events appended next are returned and `next_seq` is never past the head, so a wrong
  cursor never skips events (`brief` shows the current cursor).
- `events_wait(..., linger_s=0)` (`GET /v1/events?linger_s=`): with the default 0 the call answers
  as soon as one matching event exists, so a caught-up follower under a steady stream of commits
  gets one event per call and calls about as often as events arrive. A `linger_s` above 0 (clamped
  to 2 s) is a coalescing window: the call keeps collecting until `linger_s` after its first
  matching event was appended (its `ts`), or until `limit` events are in, and returns them in one
  page (`next_seq` = the last one's seq). A call that waited for its first event lingers for
  `linger_s`; one that finds a few fresh events in the log (appended during its previous answer's
  round trip) lingers for what is left of their window, so a caught-up follower gets about one page
  per window. Only a backlog comes back at once, without a window: a full page, or one whose oldest
  event is older than `linger_s` (a follower catching up after a pause, an agent after a context
  reset). The window sleeps through the commits that come in it and reads the log once at
  its end, earlier only once enough commits came that the page could be full (each commit that
  appends events counts once), and re-checks the caller's token once a second (a revoked token
  ends the poll), so it costs about one page read per call, not one per event. `timeout_s` still
  bounds the whole call, so `timeout_s=0` answers at once with what exists. Followers that can take up to `linger_s` of extra latency should pass one (0.5 s
  turns a 50 Hz loop into about 2 calls a second), or filter with `kinds` (`trial.committed`). The
  default stays 0 on `/v1` so existing clients see no added latency; the MCP `events_wait` tool and
  `nacra events --follow` default to 0.5 s (`core.api.EVENTS_FOLLOW_LINGER_S`; MCP `linger_s=0`,
  CLI `--linger 0` answer per event). `HttpControlClient.events_wait` sends the parameter only when
  it is above 0.
- CAS upload targets are presigned with `if_not_exists=True`, so a presigned URL cannot overwrite a
  stored blob. Verdict and confirm policies see the trial's `campaign` and `params`.

## 5. tasks

`TaskStore` over one bare repo `<home>/tasks.git`:

- Layout: task `<name>` lives at `tasks/<name>/` on ref `refs/tasks/<name>/head`; workspace drafts
  on `refs/tasks/<name>/drafts/<ws_id>`, and a workspace's files from before its latest rebase on
  `refs/tasks/<name>/pre-rebase/<ws_id>` (both deleted when the workspace closes). A Harbor-layout task dir: `instruction.md`, `task.toml`,
  `environment/`, `tests/`, `solution/`.
- `TaskVersion.id = git rev-parse <commit>:tasks/<name>`; subtree ids from the same tree. A
  tree-identical commit keeps the version id (and therefore its evidence). `TaskVersion.commit` is
  the latest commit on the head history with that tree: for the head version the head commit, which
  `if_base` takes, also after a revert brought an older tree back. `first_commit` is the commit that
  first produced the tree; `author` and `created_at` are its.
- Snapshots (`import_dir`, workspace commits) are byte-exact: every regular file and symlink is
  stored as it is on disk; `.gitignore` files are task content, never applied. `.git` entries (in any
  letter case, at any depth: nested repositories' metadata) are skipped and named in the mutation's
  `warnings`; the rest of such a directory is stored. What git cannot store faithfully (empty
  directories, FIFOs, sockets, devices) and names a worker could not stage
  (`nacra.core.paths.member_path_problem`: backslashes, `.`/`..` components, absolute paths, and
  the names git itself will not store: its NTFS and HFS look-alikes of `.git` such as `GIT~1`,
  `.git.`, `.git ` or `.git::$INDEX_ALLOCATION`, and a symlinked `.gitmodules`) are refused with one
  `InvalidRequest` listing every such path (`details["paths"]`), never dropped. After staging the
  snapshot the store also checks that the index holds every scanned path (`git update-index` skips
  a name it refuses and still exits 0), and refuses the missing ones the same way.
- Labels: string values of `task.toml` `[metadata]` merged with labels set through Nacra. A
  `[metadata]` key becomes a label when it is a label key (`^[A-Za-z0-9][A-Za-z0-9._/-]{0,62}$`,
  what `--label` takes) and its value a one-line string of at most 256 characters; an array or a
  table (structured metadata such as Harbor's `tags` list) is never a label. The other keys (a key
  such as `team name` or `_private`, a number or boolean such as `level = 3`, a longer value, a
  string holding a line break: `\n`, `\r`, U+2028 or U+2029, such as a multi-line description)
  stay in `task.toml` but are no labels, so no label selector sees them and no label output prints
  them: an import, and a workspace snapshot or commit that changes `task.toml`, warns naming each
  (escaped) and why, rather than refusing it, so existing tasks with such keys keep importing
  (`nacra.tasks.layout.metadata_label_report`). Skipping a multi-line string, rather than refusing
  it, is an owner default of round 7 (C17); refusing it instead is a change to
  `metadata_label_report` alone. An unquoted dotted key (`gpu.count = "2"`) makes a TOML table, not
  a key holding `.`: a table whose leaves are all strings under label-key paths is named in the
  same warning with the fix to quote the key (`"gpu.count" = "2"`); other tables stay silent. A `task.toml` that is not valid TOML is
  `invalid` with a fix naming the line and column (`details.line`, `details.column`); in the
  `[metadata]` table that is a label problem (`field: label`), and a raw control character there
  gets the fix that a label value is one line of plain text. A new
  label value with an unsafe character (see section 9: a control character, a bidirectional
  control, a lone surrogate or a tag character outside an emoji flag tag sequence, such as an ESC
  sequence or U+202E; in a label set through Nacra also a line feed or a line or paragraph
  separator) is `invalid` (`field: label`, `label: <key>`, the place counted in characters of the
  value: `at character 4 of its value`); the
  format characters of ordinary text (a zero-width joiner or non-joiner, a soft hyphen, a
  zero-width space) are kept: in `task.toml` when an
  import or a workspace commit validates the tree (`check_label_values`), and in labels set through
  `task_import` or `set_labels`. A value stored before this check still loads; the CLI shows it
  escaped; a workspace commit whose `task.toml` still holds it is refused until it is changed.
  (An owner default of round 5: `nacra.core.text.refuse_unsafe` is the one check.)
- `materialize(task, version, dest)`: big files are reflinked from a blob cache where the filesystem
  supports it, else copied (never hardlinked: an in-place write would corrupt every other copy).
- `archive(task, version)`: deterministic POSIX tar (sorted, uid/gid 0, mtime 0, fixed modes).
- Workspaces: `open_workspace` under a `task_edit` lease at `<home>/ws/<ws_id>`; `commit_workspace`
  succeeds only if `if_base` equals the head commit, otherwise `Conflict` with
  `details["preview"]` from `git merge-tree`. An `if_base` that is a version id (a tree id: the
  head's, the workspace base's or an older one) is a `Conflict` without a preview whose message says
  that `if_base` takes the head commit, not the version id, and whose `fix` names the commit(s) to
  pass. It returns `WorkspaceCommit` with `changed` subtrees;
  control fills `invalidated` (trials whose dep key changed become STALE via `VerdictMachine.mark_stale`).
  When `if_base` equals the head but the workspace was opened on an older base, the store merges
  3-way onto the head and commits only a clean merge (otherwise `Conflict` with the preview). The
  merge result is written back into the workspace, touching only the paths the merge changed, after
  the store lock (`write_back=False` leaves it owed for `sync_workspace_files`, which the control
  plane runs after its transaction); when one of them changed on disk since the snapshot the commit
  hashed (an editor wrote it meanwhile, as the workspace index's stat cache tells), the commit is
  refused before the head moves (`Conflict` with `workspace_changed: {paths}`; the edit is kept in
  the workspace): check those files and commit again. A file edited between that check and the
  write-back, or while the write-back runs, is left as it is too, and the commit warns naming it
  (each path is checked right before the rename that replaces it; section 4 has the details), and
  so is a path under a directory an editor replaced with a symlink: the write-back never follows
  one out of the workspace. A
  file that changed while the commit's snapshot hashed it is `workspace_changed` too (section 4). A
  no-change commit writes nothing. `LeaseLost` for workspaces comes from control's task-edit lease
  check around the store call. Needs git >= 2.40 (`merge-tree --write-tree`).
- `rebase_workspace` (control: `workspace_rebase(workspace, op_id)`, builder/owner, under the
  task-edit lease; CLI `ws rebase`; MCP `workspace_rebase`) moves the workspace onto the head: its
  files become the 3-way merge (the workspace is git's "ours", so its side comes first between the
  markers), conflicting text files get conflict markers (`WorkspaceRebase.conflicts`) and the next
  commit passes `if_base=<head>`. Event `workspace.rebased`. A conflict git cannot mark never drops
  a workspace edit: a binary file or a symlink both sides changed, a path one side deleted and the
  other changed (modify/delete), and a path whose type differs (file, symlink, directory) keep
  exactly the workspace's entry, with no `<path>~<commit>` copy left behind; they are listed in
  `WorkspaceRebase.unmerged` as `{path, kind}` (`kind`: `binary`, `symlink`, `modify/delete`,
  `type`), the mutation warns naming them, and the head's version of each stays in the head commit
  (the rebased workspace's `base_commit`). No MCP tool reads a file at a version (`task_get`
  returns metadata only), so this warning, the `workspace_rebase` description and the warning
  naming files a write-back kept as edited say so, and that a human can read it from the task store
  with git (`git --git-dir <home>/tasks.git show <commit>:tasks/<task>/<path>`); the kept-file
  warning adds that an agent can start from the head's files by keeping a copy of its edits,
  closing the workspace and opening it again. Whether to add a tool (and CLI command) that reads a
  task file at a version is an open owner decision; until then the default is no new tool, which
  keeps the MCP tool list small (round 7, C29). The files as they were before the latest rebase stay
  reachable at `refs/tasks/<task>/pre-rebase/<ws_id>` until the workspace is closed (the warning of
  a rebase with conflicts names that commit). The workspace remembers what a rebase left
  unresolved: a later commit in which a file it marked still holds a `<<<<<<< ` line succeeds with a
  warning naming it (markers can be content), and a file is forgotten once a commit or rebase finds
  it resolved; a commit in which an unmerged path is still exactly as the rebase left it succeeds
  too (the default: a rebase and a commit never refuse) and warns that it replaces the head's
  version, naming the head commit. Unmerged paths are settled by that commit (the head then has the
  workspace's version) or by changing the path after the rebase. The workspace keeps that commit's
  warning, so a retry that finds the commit already landed (`already_landed`: the caller's
  transaction failed after the head moved) warns the same way, and the request that reports the
  commit always carries it. `MergePreview` (the
  `details["preview"]` of a commit conflict) tells the two apart the same way: `conflicts` are the
  files a rebase would mark, `unmerged` the paths that would keep the workspace's version.
- `workspace_list(task=None)` (all roles; CLI `ws list`) returns the open workspaces as
  `WorkspaceInfo{workspace, lease: active|expired, expires_at}`. When a task-edit lease lapses the
  sweeper emits system `workspace.expired`; the workspace keeps its files and draft for recovery but
  cannot commit. `workspace_commit` and `workspace_rebase` of an expired workspace are `lease_lost`
  saying `workspace <id> expired` (details `workspace`, `path`), with a fix naming the way on in both
  forms: `workspace_open` (`nacra ws open <task>`), copy the files from `path`, commit there, then
  `workspace_close` (`nacra ws close <id>`). `brief` lists the expired workspaces of the caller's
  user (attention `workspace`) and counts other users'; `workspace_open` warns with the path of the
  caller's expired workspace on that task. Both tell only the agent session that held the workspace
  to copy from it and close it; for another session of the same user (or the user's own token) they
  name that session and leave the workspace to it. `workspace_close` of an expired workspace removes
  its directory and draft ref.
- Extras on `nacra.tasks.GitTaskStore`: `import_git` (copy tasks from an existing repo; version ids
  equal its tree ids), `import_tree`, `maintain`, and the STALE helpers in `nacra.tasks.deps`.
- Maintenance: imports and commits write only loose objects. `GitTaskStore.maintain(timeout_s=900)`
  (the daemon's sweeper calls `ControlPlane.maintain_tasks()` hourly, outside any database
  transaction; called inside one it does nothing) first removes the workspace stages an interrupted
  open left behind (`sweep_stages()`, as at start), then runs `git gc --no-prune` once the repository has
  more than `gc.auto` loose objects or `gc.autoPackLimit` packs (git's own settings and defaults;
  `git config gc.auto 0` on `tasks.git` disables it). It runs without the store lock, next to imports
  and workspace commits, on git's own locking
  (`gc.pid`; repacking without pruning is safe next to writers), and leaves out the steps that lock
  refs writers update (`gc.packRefs=false`, reflogs not expired). Past `timeout_s` git and its
  children get SIGTERM, then SIGKILL (`GitCommandError` with `timed_out`, git's `pid` and
  `group_gone`: a child still there 2 s after git exited is killed too); the repository stays as it
  was. Git arms its lock cleanup only after it created `gc.pid.lock` and after it renamed it to
  `gc.pid`, so a gc stopped in between leaves one behind (a leftover `gc.pid.lock` makes every later
  gc fail): once no process of the stopped gc's group is left, `maintain` removes a `gc.pid.lock` or
  `gc.pid` whose content is git's `<pid> <host>` for that gc's pid and this host's name (a gc of
  another host sharing the repository, or of a reused pid, is left alone), and an empty
  `gc.pid.lock` created since it started that stays unchanged for 0.2 s (a live gc writes its pid
  right after creating it), with a WARNING. One maintenance at a time runs a gc: the store's gc lock
  (an `flock` on the `tasks.git` directory, held across the gc and that cleanup) keeps another
  maintenance, in this process or another, from starting a gc whose fresh `gc.pid.lock` the cleanup
  could take for the stopped one's; a maintenance that finds it held skips its gc (returns false). A
  `git gc` run by hand in `tasks.git` is not covered by that lock. It never
  deletes objects: workspace stat caches may name objects of snapshots that were never
  committed.
- `author` on versions is the committing `Principal`. Git author/committer lines use the principal
  label; no real names or emails are invented.

## 6. policy

`PolicyEngine` on cel-python (`import celpy`). Policies are files `policies/<name>.cel` (or set with
`policy_put`, recorded as `policy.set`). Approval, confirm and verdict policies are written by humans
(`control.human_only_policy_hooks`, section 4), and every policy the home's `policies.required`
names is written by a human owner; a campaign binds its spec's `policies` plus the home's `policies.required` (section 3). Header comments carry metadata:

```
// hook: placement            (placement | qualify | verdict | confirm | approval)
// description: ...           (may repeat on several lines; the lines are joined)
// fix: <returned as PolicyDenied.fix; may repeat too>
// decision: D-3              (optional, repeatable)
<CEL expression>
```

A policy's `source` (and `hash`) is the CEL after the header, whichever way it arrives: `policy_put`
drops leading `//` comment lines from the source it is given, and `nacra policy put FILE...` parses
files with `nacra.policy.files.parse_policy_text`, like the control plane does for `policies/*.cel`.
A CEL parse error (`invalid`, with `line`, `column` and a `fix`) counts lines from the first line of
the expression; for a policy file (`nacra policy put FILE`, `policies/*.cel` at start and on
`policy sync`) and for a `policy_put` source sent with its header lines, the message gives the line
and column in that text ("at line 4, column 24 of broken.cel (line 1 of the expression, after its 3
header line(s))"; details `file`, `file_line`, `file_column`).

A new source (from `policy_put` or a policy file) that holds a raw unsafe character (section 9)
other than line feed and tab (an ESC, U+202E) is `invalid` (field `source`, or the file
under `errors`), with a fix: inside a string literal it can be written as a CEL escape (`\u001b`,
`\u202e`), which means the same; outside one it is not CEL. The message gives the character's line
and column in the policy file, or in the text `policy_put` was sent with its header lines, counted
like a CEL parse error's (`nacra policy put FILE` refuses it before sending). The description and
fix are plain text and are not refused (a right-to-left mark is fine); the CLI shows them escaped.
A policy stored before this check stays in force. (An owner default of round 5, easy to drop:
`nacra.policy.files.refuse_raw_characters`, which `policy_put`, `load_policy_file` and `nacra
policy put` call.)
Policy files are loaded at start and by `nacra policy sync` (human owners; `POST /v1/policies/sync`
`?adopt=a,b` -> `PolicySync{recorded, errors, ignored}`; no op_id: like a start, it re-reads the
directory and records each new or changed file as its own `policy.set`), each file on its own: a
broken file is skipped and named in `brief` attention (`policies/<file>`), the others load. A file
counts only while no API version replaced it: a changed file whose policy was last set through
`policy_put` is never applied implicitly (a stale file would undo a newer API edit at every start);
it is listed in `ignored` (`file -> reason`, naming the API version and its writer) and as a `brief`
item (`policies/<file>`, "not applied: ...") while it lasts (brief judges the file again once it or
its policy changed, so putting the file's content through `policy_put` or removing the file ends the
item without a sync, and another API edit updates the version it names), and a human owner records it over the
API version only explicitly, with `adopt` (CLI: `nacra policy sync --adopt NAME`, repeatable; a
name without a `policies/<name>.cel` is `invalid`, field `adopt`); this is a safe default, kept in
one check of `ControlPlane.sync_policy_files`. `nacra policy show NAME` prints the
policy in force as a policy file (hook, description, fix and decision headers, then the CEL; a first
comment line names the `--if-version` to pass), so `nacra policy show NAME > NAME.cel` and `nacra
policy put NAME.cel --if-version <v>` put the same content (source, hash, description, fix and
decisions) again; `--json` prints the `Policy`. A stored unsafe character (section 9) is printed
as a CEL escape (`nacra.cli.render.cel_safe_source`: `\u001b` inside a string literal,
the UTF-8 bytes as `\xHH` inside a bytes literal, a raw literal rewritten as the cooked literal of
its value, CR and form feed between tokens as spaces, the escape's text in a comment or header), so
a terminal shows what is in force and a redirect gets the same bytes. A comment line and a note on
stderr say what a round trip through `policy put` changes, counted apart: escapes in the CEL record
the same logic under another source hash; escapes in the description or fix, which are plain text
on one header line each (a line break or a run of whitespace becomes one space), are stored as that
escaped one-line text, the literal `\u001b`, while the CEL and its source hash are unchanged. Raw
controls and line breaks in a description or fix are not refused at `policy_put` (plain text by
design; an owner default of round 6: the note and these docs, no new refusal).

CEL variables (absent when not applicable): `task{name, version, labels}`, `host{id, name, state,
labels, facts, free_slots, user, accepts, load}` (`user`: who registered the host; `accepts`: the other
users its worker accepts, `worker.accept_from`; `load`: placement only, and only for a policy whose
source names `load`: the host's live load from its latest lease poll, `HostLoad{mem_available_bytes,
mem_pressure_some_avg10, mem_pressure_full_avg10, cpu_idle_frac}`, absent when the host sent none
within `leases.host_offline_after_s` and each field absent when its OS does not report it, so a
policy tests it with `has()`: `!has(host.load.mem_pressure_some_avg10) ||
host.load.mem_pressure_some_avg10 < 10.0`), `launcher{user}` (placement: whose trial it is, who
applied its plan; for a hypothetical `explain_placement` request, the caller), `arm{name, model,
harness, labels}`, `trial{id, kind, index, attempt,
state, verdict}`, `campaign{name, labels}`, `params` (campaign `params`), `principal{user, role,
agent_session, harness, is_agent}`, `transition{from, to, reason, decision, decision_state,
decision_scope, stage}`,
`outcome{status, reward, passed}`, `plan{campaign, create, cancel, harnesses}`; function
`arm(name)` -> `ArmStats.cel_value()` (`planned`, `genuine_pass`, `genuine_fail`, `genuine`, `void`,
`infra`, `stale`, `pending`, `failed`, `quarantined`, `remaining` = planned minus genuine, void,
failed and quarantined, `genuine_pass_rate` (-1.0 when nothing is counted)). Failed and quarantined
trials count only there, whatever their verdict.

Not every hook gets every variable. Placement, qualify, `stop_when.expr` and `tasks.expr` get a
reduced context the control plane builds itself (the scheduler; `ControlService._qualify_context`
and the `tasks.expr` filter of `campaign_apply`), with `campaign{name, labels}` only; verdict,
confirm and approval get the full shapes of `nacra.policy.context` (`campaign` with every field
listed below). What each one gets (`tests/control/test_r7_policy_contexts.py` checks it):

| Hook | Variables |
|---|---|
| placement | `task{name, version, labels}`, `host{id, name, state, labels, facts, free_slots, user, accepts}` (plus `load` for a policy whose source names `load`), `launcher{user}`, `arm{name, model, harness, labels}` (`harness`: the whole harness spec, `command` and `options` included), `campaign{name, labels}`, `params`; `trial{id, kind, index, attempt, state, verdict}` only for a policy whose source names `trial` (it is then evaluated per trial, not once per placement group) |
| qualify, `stop_when.expr` | `task{name, version, labels}` (as the task's first trial recorded them), `campaign{name, labels}`, `params`, function `arm(name)` |
| `tasks.expr` | `task{name, version, labels}`, `campaign{name, labels}`, `params` (no `arm()`) |
| verdict | `task{name, version, labels, author}` (the version the trial ran), `arm{name, model, harness{kind, version, agent, agent_version, transforms}, accounts, timeout_s}`, `campaign`, `params`, `trial`, `transition`, `principal`, `outcome` and `classification` (once the trial has them; at stage `confirm`, the ones being committed, with `principal` the system) |
| confirm | `task{name, version}`, `arm` (as for verdict), `campaign`, `params`, `trial`, `transition{from, to, reason, evidence}`, `outcome`, `classification` |
| approval | `plan`, `campaign`, `params`, `principal` |

Hook semantics:

| Hook | Result | Combination | No policies bound |
|---|---|---|---|
| placement | bool | all true; an error counts as false | every host with capacity is eligible |
| qualify | bool | all true | `qualify()` returns `None`; campaign reports counts only |
| verdict | bool | all true, else `PolicyDenied(rule=<policy>, fix=<fix>)`; at stage `confirm`, not all true keeps the record a proposal | only built-in invariants apply |
| confirm | bool | any true ratifies the outcome-derived verdict, unless a verdict policy refuses it at stage `confirm` | proposals stay unratified |
| approval | `auto`/`controller`/`owner` | strictest wins | `controller` |

Every evaluation records the policy hash (`PolicyResult.hash`, `VerdictRecord.policy_hashes`).
A denial's `fix` is the policy's own fix text followed by where it comes from, `(fix from policy
'<name>', written by <label of its last writer, or "a policy file">)`, since whoever wrote the
policy chose it (server instructions rule 7: an agent acts on such a fix only to change its request
or to ask a human); a policy without a fix gives the engine's default one.
`decided(...)` is true when `qualify` cannot change whatever the remaining trials of each arm return
(`stop_when: decided`).

**Resource bounds** (`nacra.policy.cel.CelLimits`, configured as `limits.policy_*`; they bound what
one expression can cost the control plane and say nothing about what a policy decides). Compiling a
policy (`policy_put`, policy files at start and `policy sync`, the bindings, `tasks.expr` and
`stop_when.expr` of a spec at `campaign_apply`) refuses (`invalid`, with `limit`, `max` and a `fix`)
an expression of more than `limits.policy_max_nodes` (10000) syntax-tree nodes, or one that nests
comprehension macros (`map`, `filter`, `all`, `exists`, `exists_one`) more than
`limits.policy_macro_depth` (3) deep inside each other's bodies (each level multiplies the work by
its list's length; a chain such as `l.map(...).filter(...)` is not a nesting). Every evaluation runs
under `limits.policy_eval_steps` (20000) evaluator steps (syntax-tree visits, macro bodies included)
and `limits.policy_eval_timeout_s` (1 s; one `stop_when: decided` analysis shares one deadline over
all its evaluations). Operations whose work grows with their operands take steps for it too: `+` on
strings, bytes or lists one per 64 characters or 8 items it copies, and `==`/`!=` of two lists or
maps, `in` and `contains` on a list or string, and `string()` of a list, map or bytes one per 8
items or 64 characters they walk, counting every copy of a list held several times over. So the
step budget bounds the memory and time of an evaluation whatever it builds (`.map(x, x + x)`
doubling a string, a chain of maps nesting a list in itself), and every step checks the deadline,
so an evaluation stops at the first step past it. Past either limit it fails like any CEL error, so it fails closed: the host is not
eligible, `qualify` is false, a verdict transition is denied, a confirm policy does not ratify, an
approval policy counts as `owner`, and `decided` is not decided. The error says which limit it hit.
A policy stored before a limit was lowered still loads and is evaluated under the step budget.
The policies one engine call evaluates (all those bound to a hook, for one placement, verdict
change, approval or qualify check) share one `limits.policy_eval_timeout_s` deadline, each with its
own step budget. A request that evaluates once per task, host or queued trial shares
`limits.policy_request_timeout_s` (5 s) over all of them and stops evaluating once it is spent, so
its evaluations take at most about that plus one evaluation. The budget counts the wall time spent
inside the evaluations (each engine call), summed: listing the tasks from the task store, reading
the database, waiting for the write lock or for other requests is not charged, so a cheap expression
is not refused because the store is slow to list under load. (Summed wall time inside evaluations
is the safe default while the owner has not ruled on the meaning; `PolicyTime` in
`nacra.control.scheduler` defines it.) `campaign_apply` and `plan_approve` evaluate
`tasks.expr` before the write transaction (the transaction reuses the result while the selected
tasks, their versions and labels are unchanged) and are refused (`invalid`, `limit`, `evaluated`,
`tasks`, `fix`) rather than planned on part of the tasks (`evaluated` counts the tasks that pass
evaluated before its time ran out; the transaction raises that same refusal without listing the
tasks again); `explain_placement` reports the hosts it had
no time for as not eligible with `core.policy.time`; a lease poll leaves the rest of that campaign's
queue to its next scan (no refusal remembered) and goes on to the other campaigns; brief's
`unplaceable` check counts that placement group as not checked; and campaign status (`campaign_get`,
`campaign_list`, one budget for all campaigns) shows `qualified: null` for the remaining tasks.
Campaign status reads what its qualify checks need in bulk, a fixed number of grouped reads per
campaign (its tasks, every task's arm counts, every task's first trial), so the uncharged reads
around the evaluations do not grow with a read per task. Placement results the scheduler's memo
already holds cost no time.

Beyond the list above, the hooks that get `nacra.policy.context`'s shapes (verdict, confirm and
approval: see the table) also get `task.author` (verdict), `arm.{accounts, timeout_s}`,
`trial.{max_attempts, attempt_base, task, task_version, campaign, host, account}`,
`campaign.{budget, priority, max_attempts, stop_when, harness_kinds, members, policies}` (`policies`:
the spec's bindings, `{placement, qualify, verdict, confirm, approval}` lists, every hook present),
`principal.{is_human, host}`,
`transition.evidence`, `classification` (verdict and confirm hooks), `transition.decision_state` /
`decision_scope` (the cited decision's state and scope, when its record is known: always at
proposal, at ratification when the ratifier cites one; the core requires a ratified decision only on
edges that need one, so "an agent's VOID cites a ratified decision" is a user policy such as
`examples/policies/agent_void_cites_decision.cel`) and `plan.{keep, tasks, arms,
kinds, harnesses, members_added, members_removed, policies_added, policies_removed, params_before,
params_changed, budget_before, budget_changed}`
(`arms`, `kinds`, `harnesses`, the member lists, which compare the spec's `members` with the applied
campaign's, the binding maps, `{hook: [names]}` the spec binds that the applied campaign did not
and the reverse, a new campaign's all added, and the applied campaign's `params` and `budget` (unset
budget limits absent; both empty for a new campaign) with the sorted keys the spec adds, removes or
sets to another value (with its type: `2` and `2.0` differ) are always present, so
`"command" in plan.harnesses`, `plan.policies_added.confirm != []` and
`"owner_above" in plan.params_changed` need no `has()`; the control plane sets no `plan.est_usd`:
it has no cost estimate of a plan, and what a campaign's trials cost is bounded while they run, by
`budget.max_usd` and the tokens' `max_usd_per_day`, from the costs adapters report). `plan.create` is the size of one plan,
not a total: a campaign grows through several plans (raising `k`, adding arms or tasks), so a guard
that bounds what a campaign asks for compares `plan.create + plan.keep` (the requested trials that
exist, plus those the plan adds) or binds `budget.max_trials`; approval policies see no other
campaign totals (owner decision pending: new total variables would be optional inputs, never a
built-in threshold). Verdict policies run at proposal
(`transition.stage == "propose"`, `principal` = the proposer), again at ratification (`"ratify"`,
`principal` = the ratifier), when `trial_retry` resets an INFRA verdict to PENDING (`"retry"`,
`principal` = the retrier), and before a confirm policy ratifies an outcome-derived verdict
(`"confirm"`, `principal` = system, with the committed `outcome` and `classification`): when a
verdict policy is false or fails there, the record stays a proposal for a human instead of being
ratified, and the commit warns with the policies' names (owner decision pending; this is the safe
default, so a verdict the campaign's verdict policies refuse at proposal, such as a GENUINE_* without
a reward under `examples/policies/genuine_needs_ok_outcome.cel`, is never confirmed). A policy for
one stage only tests `transition.stage`. `worker.accept_from` protects the worker's owner; a launcher who wants
their trials only on their own hosts binds a placement policy such as
`examples/policies/own_hosts_only.cel` (`host.user == launcher.user`); nothing like it is built in.
Bound in a spec, it is the spec author's choice (an agent applying a spec may leave it out), and
placement policies are agent-writable by default (a user's agent sessions may rewrite one that user
wrote last); it holds against the launcher's own agents only when `policies.required` lists it
(human-only under any hook) or `control.human_only_policy_hooks` includes `placement`. Unknown fields are absent (test with `has(...)`), and numbers compare across
int/uint/double (`params.x <= 0.6` works with `x: 1`). `decided` assumes each remaining trial ends as
pass, fail or uncounted (failed and quarantined trials are not remaining); any policy error means
"not decided", so a broken policy never stops trials.
`CelPolicyEngine.stop(...)` also returns `stop_arms` (arms whose remaining trials cannot change the
result). Factories: `nacra.policy.create_policy_engine(cfg)` and
`create_verdict_machine(cfg, engine, context=...)` (`context(trial)` adds CEL variables).

`VerdictMachine` enforces `VERDICT_TRANSITIONS` plus built-in invariants: `core.verdict.transition`,
`core.verdict.decision` (a needs-decision edge requires a ratified `D-n`), `core.verdict.reward`
(only GENUINE_* carry reward; a GENUINE_* record's `reward` is always the adapter's raw
`outcome.reward`, also when the verdict overturns the grade: there is no built-in verdict-to-reward
mapping and no API to supply another reward, so a GENUINE_FAIL of a passed run keeps 1.0 and a
GENUINE_PASS of a failed one 0.0; such a record has `VerdictRecord.contradicts_outcome` true, as
`nacra.policy.verdicts.contradicts_outcome` judges it whichever machine made the record, and
proposing or ratifying it succeeds with a warning that says so; this is the safe default, and the
`verdicts` view carries the flag, as do the trial whose current verdict it is
(`Trial.contradicts_outcome`, `nacra.core.models.verdict_contradicts_outcome`: a computed field,
so the `/v1` trial JSON and `nacra --json trials get|list` carry it, and a trial read back from
JSON ignores the key; `trials get` and `trials list`, which marks the reward `*`, say so), the
`trials` view and MCP's compact trial rows), `core.verdict.evidence` (a GENUINE_* proposal needs a committed
trial with an outcome, so queued, running, cancelled, failed and quarantined trials are refused
with state in the details; a cancelled trial that never produced an outcome takes no proposal at
all; VOID and INFRA need no graded run), `core.verdict.ratify_role` (only human owners or confirm
policies ratify; never an agent session; `retry` resets an INFRA verdict a human ratified only for
a human owner). Separation of duties is not built in (a solo owner ratifies their
own tasks' verdicts); teams express it as a verdict policy that runs at ratification, for example
`examples/policies/ratify_by_another_user.cel`
(`transition.stage != "ratify" || !has(task.author) || principal.user != task.author`;
`ratify(..., policies=...)`). `from_outcome`: infra -> INFRA, void -> VOID,
ok+completed+passed -> GENUINE_PASS, ok+completed+not passed -> GENUINE_FAIL, anything else
(unknown `passed`, or status `error`/`timeout`/`cancelled` whatever `passed` says) -> PENDING;
ratified with
`confirm_policy=<name>` and `ratified_by=Principal.system()` when a confirm policy is true and no
verdict policy refuses it at stage `"confirm"` (a PENDING result is never confirmed). An outcome
value the policies cannot read (an integer outside the signed 64-bit range, such as a metric
`10**29`) does not refuse the commit: the outcome is stored as committed, each bound confirm policy
records an error, the verdict stays a proposal for a human, and the commit's `outcome_warnings`
name the field, with or without a policy bound (owner decision pending on refusing such values at
commit ingress; this is the safe default). Only the parts of the outcome policies read (`status`,
`reward`, `passed`, `exit_code`, `duration_s`, `metrics`) count: such a value in an adapter's extra
outcome key is stored as committed, the verdict is derived and confirmed as usual, and the warning
says policies do not read that key. When a confirm policy was true but a verdict policy kept the
outcome-derived verdict a proposal (at stage `"confirm"`), the commit warning naming those verdict
policies is an outcome warning too (in `trial.committed`'s `outcome_warnings` and on the trial). Ratifying, proposing and retrying such a trial
evaluate the verdict policies on the context without that value (a map variable such as `outcome`
loses the first-level key holding it, `outcome.metrics`; another variable is left out whole): a
policy that may read it (`outcome.metrics`, `outcome["metrics"]`, `outcome` iterated or passed to a
function) is denied with `policy_denied` naming the field, the others run as usual. A new outcome on a trial that already has a verdict is accepted only from
STALE or INFRA. Ratifying needs a human owner (system, worker and agent principals are refused).

A trial keeps one open proposal (`Trial.proposal`). `verdict_propose` over another principal's open
proposal of a different verdict is a `conflict` unless the caller passes `supersedes=<that verdict>`
(recorded as `VerdictRecord.supersedes`); the same principal may replace its own. The system's
open PENDING record (the outcome-derived record of an outcome that gives no verdict) proposes no
verdict, so any proposal replaces it without `supersedes` (`supersedes=PENDING`, which the hints
below name, is accepted too). Proposing on a
trial of an applied campaign under the controller role (or an owner-role agent session) needs the
campaign's creator, a member or a human owner (`core.campaign.owner`, like the other campaign
writes); the auditor role proposes on every user's campaigns (separation of duties; the roles are
`_PROPOSE_ANY_CAMPAIGN` in `control/service.py`). Ratification stays a human owner's either way.
`verdict_ratify(trial, expect, op_id, decision=None, proposal=None)` ratifies the open proposal only
when its verdict is `expect` and, with `proposal`, when its digest (`digest_json` of the record) is
the one the caller read; otherwise `conflict` names the open proposal. Without `decision` the
ratifier cites the proposal's own decision (`--decision` need not repeat it), checked again like a
passed one: ratified where the transition needs one, in scope, never rejected or superseded. Every conflict that names
an open proposal gives the system's words first and complete (`VOID by bob/codex:ses_..., citing
D-1`, then the hint), and quotes the proposal's reason only at the end, as a JSON string (escaped,
cut to 160 characters) marked untrusted with its writer: `; its reason (untrusted, by
bob/codex:ses_...): "..."`, or `(untrusted trial text)` for the system's outcome-derived record,
whose reason is the adapter's classification reason. Its details carry `proposed_by` (the label)
and the whole reason as data, `proposal_reason`. A PENDING proposal (an
`error` or `timeout` outcome, or one without `passed`) has no verdict to ratify: `verdict_ratify` on it
is a `conflict` whose fix is to propose a verdict first (`verdict_propose(..., supersedes=PENDING)`;
CLI: `nacra verdict propose <trial> <VERDICT> --reason <why> --supersedes PENDING`), and `nacra
verdict ratify` refuses it as `invalid` before asking the server. When `expect` differs from the
open proposal, the fix is to ratify the open proposal's verdict or to propose yours first
(`--supersedes <current>`) and ratify that; for an `expect` of GENUINE_* on a trial without a
committed outcome (failed, quarantined, ...), which `core.verdict.evidence` would deny as a
proposal, the fix says so and points at ratifying the open proposal or `trial_retry` (CLI: `nacra
trials retry <trial> --reason <why>`) instead. Conflict hints that name an API
argument also give the CLI flag (`supersedes=X (CLI: --supersedes X)`, `if_version=N (CLI:
--if-version N)`). Proposing or ratifying a GENUINE_* verdict whose outcome did not complete (status
`error`, `timeout`, ...) or has no reward, or that the adapter classified `void`/`infra`, succeeds
with a mutation warning (for a proposal recorded before `core.verdict.evidence`, on a trial without
an outcome, the warning names the trial's state; the adapter's classification reason, which the
trial wrote, ends it, quoted: `; the adapter's reason (untrusted trial text): "..."`). No built-in
rule refuses it (a human may judge a
timeout GENUINE_FAIL); a stricter rule is a user verdict policy such as
`examples/policies/genuine_needs_ok_outcome.cel`, which the proposal warning names: it refuses each
of those (an outcome whose status is not `completed`, one without a reward, a classification other
than `ok`).

## 7. worker + adapters

**Worker loop** (`nacra worker`, uses only `WorkerAPI`):

1. `HostProbe.probe(work_dir)` -> `register_host(facts, op_id=make_op_id("host.register", name, facts.digest()),
   accepts=worker.accept_from)` (a non-empty `accept_from` is also part of the op_id); re-probe every
   `probe_interval_s` (`report_facts`). A trial launched by a user the worker does not accept (an older
   control plane) is released as `infra/not-accepted` (retryable) before staging.
   The facts are what a worker token reports, so `register_host` and `report_facts` check them as
   untrusted input and refuse a bad one (`invalid_request`, `field` naming it, e.g.
   `facts.nacra_version`): `nacra_version` is at most 64 characters of letters, digits and
   `. + ! -` (a PEP 440 version, local part included); `os`, `arch`, `kernel`, `cpu_model`,
   `container_arch` and each `container_runtimes`, `adapters`, `harness_versions` or
   `adapter_capabilities` entry at most 128 characters (the field named per kind, e.g.
   `facts.harness_versions.harbor[1]`),
    `work_disk.path` and each `command_allow` entry at most 4096, and each `labels` value at most
   256 (`facts.labels.<key>`), all one line with no control, bidirectional, tag or other format
   character (`Cf`: a zero-width space, joiner or word joiner too, which no measured fact holds); a
   list at most 1024 entries; every int fact (`cpu_count`, `mem_bytes`, `cgroup_version`,
   `probe_samples`, `work_disk.free_bytes`, `work_disk.total_bytes`) in the signed 64-bit range
   that CEL and the store hold (size bounds on input, `nacra.core.models.HOST_*` and
   `nacra.core.types.INT64_*`, not policies); `slots` 0 to 2^63-1. `register_host`'s separate
   `labels` argument (`Host.labels`, which `host_list` returns and policies read as `host.labels`)
   gets the same per-value check (`field: labels.<key>`). Facts stored before this check
   still load, and the check applies at the host's next registration or report; a placement policy
   that cannot read a stored host's facts refuses that host alone (`core.policy.input`). Wherever `brief` or a warning names a
   host's reported version, it is quoted as a JSON string and marked untrusted (the `host` item has
   `untrusted: true`).
2. `lease_trial(host, free_slots, timeout_s<=55, op_id, load)` -> `TrialAssignment` (trial, lease,
   heartbeat_s, credential leases, task archive route, canary names, `outcome_max_bytes`: the
   control plane's limit, which the worker bounds the committed outcome by when it is below its own)
   or `None`. Each slot sends each poll with an op_id of its own (`trial.lease:<hash of the host, the
   worker's run, the slot and the poll's number>`), and a poll that got no answer (a read timeout, a
   dropped connection: "the request may have been applied") or a 5xx (a proxy's gateway timeout)
   again under the same op_id; any other answer, a 4xx refusal included, moves on to a new one. The control
   plane records the grant of a poll that has an op_id in the op ledger (trial, lease and epoch; no
   credential) and hands that assignment back, built again, to a request with that op_id while the
   lease is active and still the trial's, the caller's (same token and host) and never renewed (its
   worker never heard of it); once the grant no longer holds, the op_id leases anew and records that
   grant instead. Another request of the same poll still waiting gets the same lease, never a second
   one. The same op_id for another host is `op_id_reused`. `op_id` is optional (a poll without one
   is not recorded); a lease that lapses unrenewed anyway does not use an attempt (section 4, leases
   their host never renewed). `load` (optional; a worker sends it only when the control plane lists
   the feature `host-load`) is the host's live load, read from `/proc` (`nacra.worker.load`): the
   control plane keeps the latest one per host in memory only (never in the event log or the host's
   facts, so it changes no facts digest), shows it as `HostPlacement.load` in `explain_placement`,
   and gives it to the placement policies that name `load` as `host.load`; only those policies'
   contexts and refusal stamps include it, so it costs nothing to campaigns whose policies never
   read it. A poll without `load` leaves the last one until it is older than
   `leases.host_offline_after_s`.
3. Heartbeat thread: `heartbeat(trial, lease_id, epoch, phase)` every `heartbeat_s`. Phase changes
   are queued and sent oldest first; one whose heartbeat failed stays queued. On `LeaseLost` (or
   401/403/404/409): cancel the adapter, kill its process group and containers labelled
   `nacra.trial=<id>` (never by name pattern), discard the spool, make no further writes for that
   trial. With no successful renewal for a whole lease TTL (control plane unreachable) the worker
   *fences* itself: it stops a still-running adapter and, once the control plane answers again,
   releases the attempt as `infra/worker-fenced` (retryable) so it is requeued at once (it uses up
   an attempt unless the control plane recorded its own freeze, restart or refused writes after the
   lease's last renewal before it went a whole TTL without one, which began within two heartbeat
   intervals of that renewal, section 4); an attempt
   whose adapter had already finished keeps its result and commits it if the lease still holds
   (epoch fencing decides; restart grace may accept it), else discards it. `unavailable` (a 5xx,
   such as nacrad's database refusing writes, which it answers instead of `lease_lost` for a lease
   past its expiry only because of that, section 4 **Daemon**) is transient like an unreachable
   control plane.
4. Stage: fetch the task archive into `<work_dir>/trials/<trial>/a<attempt>/task/` (read-only).
   The archive is written to `task.tar` in the attempt directory first and unpacked from there
   (removed afterwards), so the worker never holds a whole task in memory: `HttpControlClient`
   streams it (`task_archive_to(task, version, out) -> bytes written`); another `WorkerAPI`
   without that method hands over `task_archive`'s bytes.
   Symlinks must resolve inside the task through the archive's whole link graph, and each created
   link is checked again with `realpath`. Member names follow `nacra.core.paths.member_path_problem`,
   the rule the task store applies at import. An archive the worker refuses is released as
   `infra/stage-refused` (not retryable); a failed fetch as `infra/stage-failed` (retryable).
5. `CredentialBroker.materialize(trial, leases, trial_dir)` -> tmpfs (or 0700 dir) outside the spool,
   read-only, one trial; refuses leases whose `owner` is not both `trial.launched_by.user` and the
   user this worker runs as (`core.account.owner`). The worker's homes live in a 0700 directory of
   its own, `<tmpfs>/nacra-cred-<uid>-<work-dir hash>/`, and each home's path is written to
   `<trial dir>/cred_home` before any value; a worker starting on the work dir wipes (overwrites,
   then removes) the recorded homes and everything left in its own directory, never another
   worker's.
6. Adapter: `describe -> prepare -> run -> collect -> classify`. **Slots and ports**: every
   adapter's `PrepareParams.env` carries `NACRA_SLOT` (the worker slot, `0..slots-1`, running the
   attempt), and `NACRA_POLICY_VERSION` when the trial has a `policy_version` (the arm's version
   when the attempt was leased; a harness may pin its model requests to it). An adapter that needs loopback ports (an environment server per trial) asks for them in
   `describe` (`AdapterDescription.ports`, at most 64; the `command` harness: `harness.options.ports`,
   a whole number 0-64): the worker takes that many ports of its `worker.loopback_ports` range that
   no other attempt of the worker holds, no other worker process of the same OS user on the host
   claimed (an exclusive `flock` on `<worker.loopback_lock_dir>/port-<n>.lock`, by default
   `/tmp/nacra-loopback-ports-<uid>/port-<n>.lock` whatever `TMPDIR` says, held
   until the port is taken back, so worker processes with overlapping ranges never share a port;
   the directory must be owner-only, else the worker does not start; a port whose lock file cannot
   be opened, for want of permission or because it is a symlink, counts as claimed and is not handed
   out, with a WARNING once per port naming the file; any other failure to open one, such as no
   free descriptors, only skips the port that time, and a lock dir removed under a running worker,
   say by a tmp cleaner, is created again owner-only; a lock path that is a directory or a special
   file is unusable like a symlink; a claim counts only while the locked file is still the one at
   the path: a worker re-checks the claims it holds every second and on every port request, and
   claims a removed or replaced lock file again, with a WARNING, or an ERROR naming the port when
   another worker process got it first; a lock file modified less than 3 s ago is not handed out
   until it is older, so its holder claims it again first; the missing lock files of a worker's
   range are created when it starts and wait out that grace too (they are not dated back: a worker
   started while a tmp cleaner had removed a held port's file would otherwise take that port before
   its holder claims it again), so a worker's first trial that asks for ports on new lock files waits
   up to 3 s; this mechanism is the safe default of an owner decision still open, round 11 C02) and
   nothing on the host
   listens on (a bind on `127.0.0.1`), sends them with the slot as `PrepareParams.ports` and `.slot` and in the environment as
   `NACRA_PORTS` (comma-separated), and takes them back after the adapter's `close()`. `slot` and
   `ports` go only to an adapter that asked for ports (an older strict adapter would refuse the
   keys); `ports` is left out of a `describe` answer while 0. A worker without a range, or with too
   few free ports, releases the attempt as `infra/loopback-ports-unavailable`, a host-local release
   (section 4): it runs on a host that has them. The detail counts the range's ports by why they are
   not free (`free F, held here H, claimed by another worker C, in use by another program U`, and
   `, lock file unusable N`, `, lock file not openable now N` (a transient error such as no free
   descriptors) and `, lock file just created N` (waiting out the 3 s grace) when such ports
   exist). When ports this worker's own other attempts hold, or ports whose lock file is just
   created or not openable now, would make up the shortage, the worker first waits for them, the
   lease heartbeating, for at most 60 s (the worker's retry window, a fixed value that is not a
   config key). The lease
   poll asks for trials by free slots only, not free ports (whether it should carry free ports, a
   protocol change, is an owner decision still open, round 9 C22), so slots whose trials together
   ask for more ports than the range has, or ranges overlapping another worker's, lead to such
   releases, each keeping the trial off this host for `leases.host_avoid_s`: size the range for
   `slots` times the ports one trial asks for. Write `trial.json`, `facts.json`,
   `result.json`, `classification.json`, `adapter/` (stderr, RPC transcript) and `output/`. Before
   `prepare`, an environment entry no exec can take (the arm rule above; a spec stored before it)
   releases the attempt as `infra/invalid-env` (not retryable; the detail names the key, never the
   value), since every attempt would fail the same way.
7. Output bound: a stat walk of the spool (nothing is read) adds up the apparent sizes (`st_size`,
   so a sparse file counts at its full length) of its regular files; over `worker.output_max_bytes`
   (default 16 GiB, a resource bound of the host; `0`: no bound) the attempt is released as
   `infra/output-too-large` (not retryable: the same run writes the same), the detail naming the
   total, the bound and the three largest files (paths redacted like log text), without a scrub,
   a bundle or an upload. A 1 TiB sparse file used to keep the scrubber reading zeros for hours.
   Then `Scrubber.scan(src, canaries, exclude=describe.credential_paths, should_stop=...)` with the canaries taken again
   after the adapter finished (a credential file the harness refreshed, such as a rotated OAuth
   token, adds its new values): on a hit, `quarantine_trial` (findings only; never uploaded; local
   copy kept 0700 under `<work_dir>/quarantine/`). The canaries are the trial's own credentials plus
   those of every other trial whose credentials the same worker materialized while this one ran
   (`LocalCredentialBroker.canaries_all()`, named `other-trial:account:<name>:...`): trials that run
   as one OS user can read each other's environment (`/proc/<pid>/environ`) and credential files, so
   a trial that copies a sibling slot's value is quarantined even when it leased no account itself.
   A worker does not know the values of other worker processes on the host; only
   `worker.command_sandbox` (a per-trial OS user, or a container runtime such as Docker or Podman)
   or separate OS users keep trials from reading each other. The scrub and the bundle build
   (`BundleBuilder.build(..., should_stop=...)`) ask `should_stop` between files and after every
   chunk they read (also inside nested archives): once the lease is lost (a cancel included) or
   the worker is stopping (its second signal), they raise `Stopped` and the attempt ends as lost,
   or released as `infra/worker-shutdown`, instead of reading the output through. The scrub, the
   bundle and the upload (a CAS member is uploaded from the spool file itself) each read the live
   spool, so the worker takes a stat stamp of its files (mode, inode, size, modification time) right
   after the size check and compares it after the build and after the upload, and when a build or
   an upload fails: when a file changed (a process the trial left behind, or another program, still
   wrote to it), the attempt is released as `infra/output-changed` (retryable), the detail naming
   up to three changed paths (redacted), instead of committing bytes the scrub did not read, or
   ending as `infra/worker-error` with a traceback when the upload was refused as more bytes than
   announced (round 10, C29). The size check is made on that stamp, and the scrub and the build
   are given its sizes (`Scrubber.scan(..., sizes=...)`, `BundleBuilder.build(..., sizes=...)`,
   relative path to size): they read no file past its stamped size (at most one byte more, to
   notice), refuse a file missing from the stamp or of another size, and end with
   `OutputChanged`, which releases the attempt as `infra/output-changed` at once, so a file a
   writer keeps growing is never read through, whatever its final size (round 11, C03). Without
   `sizes` the bound is the size each one's own walk saw. The upload of a CAS member, which is read
   from the spool file itself, sends exactly the size the bundle announced, with a fixed
   `Content-Length` (not chunked): a file that grew meanwhile ends the upload with `OutputChanged`
   before any byte past that size is read or sent, and the attempt is released as
   `infra/output-changed` (round 11 review). `HttpControlClient.put_upload` sends a
   `Content-Length` for any stream with an integer `content_length` attribute.
8. `BundleBuilder.build` -> `upload_targets` -> PUT each object not `exists` (presigned URL or
   `PUT /v1/uploads/{token}`) -> `commit_trial` -> prune only after it returns. Once the adapter's
   run returned, the result is never re-run for a transient failure: uploads, the commit,
   quarantine and releases retry transport errors and 5xx answers with backoff (up to
   `max_backoff_s`, and never longer than the heartbeat interval; the first heartbeat that reaches
   the control plane again after failing ends the wait at once) for `worker.result_retry_s`
   (default 3600 s) while heartbeats keep the lease;
   a `PUT` with no progress for `worker.upload_stall_s` (default 120 s) is such a transport error
   (logged as stalled); an upload `PUT` without an answer is `unavailable` with `transport`, like
   every other call: component `control-plane` through nacrad, `blobs` for a presigned URL (the
   message names the backend's scheme and host, never the signed path or query);
   only a 4xx answer (`LeaseLost`: discard) ends them early, except a 408 `RequestTimeout` (nacrad
   stopped waiting for a body that stalled, so nothing was done: it is sent again with the same
   op_id, like a transport error), and a hard stop ends them after the current attempt. A blob-store failure that outlasts the window (a presigned backend that does not
   answer included) releases the attempt as `infra/store-unavailable` (retryable), other failures as
   `infra/worker-error`. A worker that cannot write in its work dir because the storage is full
   (`ENOSPC`, `EDQUOT`) or a file passed this host's size limit (`EFBIG`: a file-size rlimit, or the
   file system's largest file), while it fetches or stages the task, writes the spool or builds the
   bundle, releases the attempt as `infra/work-dir-full`, a host-local release (section 4); the
   detail names the errno and the step (`OSError EFBIG (File too large) building the bundle in the
   work dir <dir>`), and every `OSError` in a release detail or log line carries its errno name and
   text, never a file name. An attempt whose directory (`<work_dir>/trials/<trial>/a<attempt>`,
   which the worker holds open while the trial runs) was moved or removed while the trial ran, as
   moving a home that holds the work dir does, lost its output with it: once the adapter returns (or
   a step fails) the worker releases it as `infra/work-dir-gone`, a host-local release (section 4),
   instead of committing what is left (the command adapter's `infra/no-result`, which used up an
   attempt). The worker judges the directory's identity (device and inode of the directory it
   holds, against the one at the path), not what it holds: files the trial's program removes in it
   leave it the same directory, so what is left commits and counts; a program that moves or removes
   its whole attempt directory is released uncounted, at most `leases.host_local_releases_max`
   times in a row. A
   commit the
   control plane refuses with a 4xx that would refuse every attempt the same way (`invalid`,
   `forbidden`, `policy_denied`, `not_found`, a `conflict` other than `cas_mismatch`, `cas_missing`
   and `cas_changed`, which re-upload the blob and commit again) releases the attempt as
   `infra/commit-refused` (not retryable; the detail names the error), so the agent is not run again
   on every attempt only to be refused again. Before every
   terminal write (commit, quarantine, release) the queued phase changes are sent, so the control
   plane records every phase in order before it; heartbeats refused after that write stay quiet.
9. Prepare failures, shutdown or cancel: `release_trial(classification, detail, bundle=None)`.
   `detail` is the scrubbed reason, which the worker sends with the same characters escaped and
   cut the same way (at most 500 characters); the control plane keeps it in the
   attempt record (`Trial.history[].detail`) and its events with every control, bidi, tag and line
   character escaped (`\x1b`, `\u202e`, `\n`) and cut to 500 characters without splitting an
   escape; both sides keep the worker's trailing note (`; logs withheld: ...`, `; logs not kept:
   ...`) whole and cut the adapter's text before it, which escaping may have lengthened
   (`nacra.core.text.escape_bounded_note`), or as `[withheld: the detail looked like a credential]` when it looks like one. When
   the worker's note says its scan of the attempt's logs found a credential (`logs withheld: the
   scrubber found canary:...`), the text before that note is stored as `[withheld: the attempt's
   logs held a credential]`, since it may echo the credential in a form the worker's redaction
   missed; the note itself is kept. A
   release after the adapter started and left logs (a failed `prepare` or `describe`) also keeps
   them: the worker writes `result.json` (an `error` outcome naming the release), `classification.json`, `trial.json` and `facts.json` into the
   spool, scrubs it, builds and uploads a bundle of it (`adapter/stderr.log`, `adapter/rpc.jsonl`,
   `output/`; uploads retried for 60 s, a fixed window that is not a config key, not for
   `worker.result_retry_s`) and passes it as
   `bundle`, which the control plane verifies like a commit's (another attempt's key is `invalid`,
   a missing or corrupt object `conflict`) and keeps in the attempt record
   (`Trial.history[].bundle`, indexed in the catalog's `files` view). Only when the control plane
   lists the feature `release-bundle` (`GET /v1/features`; the client also drops the field for an
   older one); a scrub finding, a failure to build or upload, or a lost lease leaves the release
   without one. On a scrub finding the spool is moved, never uploaded, to
   `<work_dir>/quarantine/<trial>/a<attempt>` (0700, as for a commit's quarantine) and the detail
   gets `logs withheld: the scrubber found <rule names>` (rule names only, never values), so the
   attempt record and `trials get` say why the logs are missing. With every such note the worker
   also sends `release_trial`'s `logs` (`withheld` for a scrub finding, `not_kept` otherwise), kept
   as `AttemptRecord.logs`: the structured record of what the worker did (round 11 review; the
   client leaves the field out for an older control plane, which then records none). `brief`'s
   `failed` item of the campaign counts its failed trials' attempts with `logs` recorded (`N of
   their attempt(s) were released with logs withheld ... or not kept`, pointing at `trials get`),
   never text in the detail, which starts with what the adapter wrote; the attempt is released
   as it would be otherwise (it does not end the trial as a commit's finding does: that is an owner
   decision still open, round 9 C05). When the control plane refuses the bundle (`conflict` or
   `invalid`, not a lost lease or a transport failure), the worker uploads a CAS blob named
   `cas_mismatch`, `cas_missing` or `cas_changed` once more and sends the release again with the
   bundle; otherwise, or when that is refused too, it sends the release without the bundle (a new
   op_id) with the detail suffix `(logs not kept: <code>: <message>)`, keeping the classification.
   A release without its bundle for another cause says why in the detail too (round 10, C09):
   `logs not kept: output <N> bytes over worker.output_max_bytes (<bound>)`, `logs not kept:
   output changed after it was checked` (the stamp of step 7), `logs not kept: stopped while
   scrubbing or bundling`, or `logs not kept: <code>` for a failed build or upload (the error code,
   such as `unavailable`, or an errno name; no message or value).
   Before, the refusal failed the release and the attempt only ended when its lease expired. The
   release bundle keeps the commit's bounds (step 4): a spool over
   `worker.output_max_bytes` gets no bundle and is not read, the scrub and the build stop when the
   lease is lost, the trial cancelled or the worker stopped, and the adapter's declared
   `credential_paths` are left out of the scrub and the bundle. A trial that the in-flight long-poll returns after the drain
   started is released at once as `infra/worker-shutdown` (retryable, host-local: it uses no
   attempt) without starting.

Entry point: `nacra.worker.run_worker(cfg, api, *, max_trials=None, environ=None,
container_runtimes=None, ...) -> int` (what `nacra worker` calls); it builds the store's scrubber
and builder with `nacra.store.create_scrubber(cfg)` / `create_bundle_builder(cfg)` and adds the
worker's own token as a canary. It makes the process non-dumpable (`harden_process()`, Linux
`PR_SET_DUMPABLE`), so trials running as the same OS user cannot read its memory or
`/proc/<pid>/environ`, and drops `NACRA_TOKEN` from its environment. The first SIGINT/SIGTERM
drains, the second cancels running trials. A lease long-poll (`worker.poll_timeout_s`, 30 s) is
sent as polls of at most `worker.lease_poll_slice_s` (5 s) and the drain is checked between them,
so an idle worker stops within one slice; the waits after a failed lease request or while the
control plane is paused end at the drain too. A lease long-poll refused with `Unauthorized` because the
token was revoked or expired (or three 401s in a row) stops the worker: it cancels its trials and
`run_worker` returns 1 (0 on a normal stop, 2 when another worker holds the work dir). A
registration the control plane refuses with a `conflict` (a host name another user's live or
forgotten host holds) also returns 1: the worker logs one line with the error's code and message,
then its details as the CLI shows an error (`current`, ..., the `fix` last), each escaped onto that
line. A registration that fails with `unavailable` (the control plane not reachable or restarting, a
TLS or protocol mismatch at a proxy), including the registration's `GET /v1/features` read (a
control plane with no such route is read as listing none; one that cannot answer it is not, since
the worker would then leave `api_revision` and its adapter descriptions out of its facts and be
shown as an older build), is retried, logging each failure, with a backoff from 1 s
doubling to 30 s, until it succeeds or the worker is stopped (a signal then returns 0); only a
certificate that does not verify (`reason: tls` with the fix to trust its CA) is raised at once,
which `nacra worker` prints with the fix and exits 3: a configuration error waiting does not fix
(for a service manager, `RestartPreventExitStatus=3` or a long `RestartSec`). Before round 9 (C28)
every such error ended the worker at start-up within seconds. Run as the
process (no `environ`), it logs to stderr with timestamps at `log_level` (`config.yaml` or `NACRA_LOG_LEVEL`): a startup line (host name and id,
control-plane URL, slots, work dir, adapter kinds, `command_allow`) and one line per trial attempt
(leased; committed, released or quarantined with the classification and reason; lost). The HTTP
stack (httpx, httpcore) logs only warnings unless `log_level` is `DEBUG`, and the URLs httpx logs
never carry their query string (a presigned upload URL's signature is a write capability);
`nacra mcp` applies the same rule at its `WARNING` level. Each worker
needs its own work dir (it holds a lock on it; a second worker on the same dir exits with code 2).
Every phase change is reported to the control plane in order (`trial.phase`). The builder gets
`attempt=trial.attempt` and the adapter's trajectory member. `AdapterFactory.create` also takes
`secret_env` (from `CredentialBroker.environment()`), `log_dir` and `on_progress`; credential values go
into the child environment only, never over RPC. A credential whose identity claims differ from
`Account.identity` is refused (`core.account.identity`); a refused credential releases the trial as
`infra/credential-refused` (not retryable), a missing one as `infra/credential-unavailable`, a busy
account slot as `infra/account-busy` (both host-local: requeued elsewhere without using an attempt,
see section 4). Kills cover only process groups the worker started, their recorded descendants and
containers labelled `nacra.trial=<id>` (the Harbor adapter labels the containers Harbor starts
through a runtime's CLI, see the `harbor` adapter below; an RPC adapter applies
`PrepareParams.labels`; a command trial's own containers carry the label only when its program or
`worker.command_sandbox` puts it there, from `NACRA_CONTAINER_LABEL` or `{trial_id}`).
Trial processes do not outlive their attempt, nor the worker (`nacra.adapters.process`, Linux, no
privileges needed), with one exception: when a trial's supervisor is SIGKILLed together with its
worker, what the program started runs on until a worker starts on that work dir (below). Every
adapter program and `command` child runs under a small per-trial
supervisor (`nacra/adapters/_supervisor.py`, started with `python -I -S` and a fixed minimal
environment built from constants, `nacra.adapters.process.SUPERVISOR_ENV`, never the worker's: a
trial is the supervisor's child, and an executed process's starting environment stays readable in
`/proc/<pid>/environ`; its first act is `PR_SET_DUMPABLE` 0, so a trial can read neither its
`/proc` files nor its memory. The program's environment, the worker's own when the adapter passes
none, reaches only the program, handed over through a file descriptor, so a trial's `LD_PRELOAD`
or `LD_LIBRARY_PATH` never loads into the supervisor) that
leads its own session and is a child subreaper, so a descendant that double-forks or calls `setsid` is
re-parented to it and stays in its tree. The supervisor SIGKILLs and reaps every descendant, then
exits, when the worker dies (a control pipe from the worker reaches end of file, or its
parent-death signal arrives), when the worker kills the trial, and when the program exits (what it
left running dies with it); otherwise it ignores the signals the worker sends to the group, which
reach the program directly, and exits with the program's own status. The `nacra worker` process is
a child subreaper too, and kills and reaps what outlives a trial leader when the attempt ends. Each
attempt records its processes (PID, `/proc` start time, process group) in
`<work_dir>/trials/<trial>/a<n>/procs.json` (snapshotted every second): when a supervisor alone is
SIGKILLed, its worker kills what is recorded as the attempt ends; when the supervisor and the
worker are SIGKILLed together, the program's children (it gets the parent-death signal itself) are
re-parented to init (or a subreaper above the worker) and keep running, beside a retry of the
trial elsewhere, until a worker starts on that work dir. A worker starting on a work dir kills recorded processes whose PID *and* start
time still match, then removes the attempt's labelled containers and its dir. Off
Linux there is no supervisor: only process groups are signalled, and a descendant that left the
group can outlive a worker that died. For stronger isolation run trials under `worker.command_sandbox`
(a dedicated OS user, a user-namespace sandbox, or a container runtime such as Docker or Podman).

**Adapters a worker runs**: `command` and `harbor` are built in; a third-party adapter is any program
that speaks `nacra-adapter/1` on stdio, registered per worker as `worker.adapters: {<kind>: [argv...]}`
in `config.yaml` (`Worker.from_config` passes it to `DefaultAdapterFactory(programs=...)`; the
built-in kinds cannot be overridden). The worker adds `adapters` (the kinds it can run) and
`command_allow` (as configured; `["*"]` for the library default) to the `HostFacts` it registers and
re-reports, so the scheduler leases it only trials it can run (`core.adapter`, `core.command`).
Once a trial of a kind ran, the worker also publishes what that kind's adapter said in `describe`,
`HostFacts.harness_versions` and `HostFacts.adapter_capabilities` (`{kind: [...]}`, reported again
with `report_facts` when they change, left out while unknown so older facts keep their digest;
at most 64 kinds and 64 entries of at most 128 characters per kind; an entry the host facts
refuse, one longer than 128 characters, with a second line or a control, bidirectional or format
character, is dropped (never cut) with a WARNING naming it, so it cannot stop the facts reports;
of a longer list the first 64 entries in the adapter's own order are kept, with a WARNING saying
how many were dropped; a pinned `harness.version` of an `exact-versions` adapter is checked by the
worker against this published list, so placement and the worker agree (round 11, C12)),
when the control plane lists the feature `host-facts.adapter-descriptions` (`GET /v1/features`):
placement checks `core.harness.version` with them, and placement policies read them as
`host.facts.harness_versions` and `host.facts.adapter_capabilities`. The worker keeps them in
`<work_dir>/described.json`, so a restarted worker registers with them (a kind it no longer has an
adapter for is dropped, and so is an entry the host facts refuse; the next `describe` of each kind
replaces them). When `register_host` refuses one kind's entries anyway (field
`facts.harness_versions.<kind>[i]` or `facts.adapter_capabilities.<kind>[i]`: a control plane with
a stricter fact check), the worker forgets that kind's answer, removes it from `described.json` and
registers again without it, once per kind, instead of exiting. Each kind's entry records
the adapter's identity (`DefaultAdapterFactory.identity`: the nacra build, the kind's argv, the
size and modification time of its program and of each absolute-path argument, and for `-m <module>`
on the worker's own interpreter its top-level package file); a restarted worker drops an entry whose
adapter changed, or whose factory gives no identity, so an upgraded adapter that runs new versions
is not kept off them. A change the identity cannot see (a module upgraded under another
interpreter) still needs `<work_dir>/described.json` deleted, or a trial of the kind to run. Since the facts lack them
until a trial of the kind ran, the worker checks every trial itself after `describe`: a trial
pinned to a `harness.version` that an adapter declaring `exact-versions` does not list is released
before `prepare` as `infra/harness-version-unavailable` (retryable, host-local: no attempt used, the
host avoided), the detail giving the system's words first and then quoting the pinned version
(spec text) and the versions the adapter lists (at most 8) last, as JSON strings labelled
untrusted, like placement's `core.harness.version` reason.

**Adapter SDK and schemas** (`nacra.sdk`): `nacra/sdk/nacra_adapter_sdk.py` (`SDK_PATH`) is a
one-file `nacra-adapter/1` server with no dependencies (standard library, Python 3.9+), for an
adapter that runs in its framework's own environment without importing Nacra: copy it next to
the adapter, subclass `Adapter` (plain dicts in and out), call `serve(adapter)`. It enforces the
call order, maps exceptions to error answers (`AdapterError(code, message, data)`), handles
`cancel` from a reader thread, sends `progress`, and ends the process like `serve_stdio` (flush,
`os._exit`) after `shutdown`. `nacra/schemas/adapter/<method>.params.json` and
`<method>.result.json` (`SCHEMA_DIR`) are JSON Schemas of each call's params and result, generated
from the models below (`nacra.sdk.adapter_schemas()`, `write_schemas()`; a test keeps the files
equal to the models). `examples/adapters/echo_adapter.py` is an example adapter on the SDK (one
loopback port, a trajectory in the reference format).

**Adapter protocol `nacra-adapter/1`** (`nacra.core.adapter_rpc`): JSON-RPC 2.0, one JSON object
per line on the adapter's stdin/stdout; stderr is captured (scrubbed, bounded by
`worker.capture_max_bytes`: `metrics["capture.adapter_stderr_omitted_bytes"]` on the collected
outcome says how much was left out by then), and so is the transcript of every message
(`adapter/rpc.jsonl`, each entry cut to 64 KiB, the whole bounded the same way:
`metrics["capture.adapter_rpc_omitted_bytes"]`). Calls, each at most once per
process, in order:

| Method | Params | Result (**bold**: required) |
|---|---|---|
| `describe` | none | `AdapterDescription{protocol, **name**, **version**, harness_versions, agents, credential_paths, lock_hash, capabilities, ports}` |
| `prepare` | `PrepareParams{trial_id, attempt, spec, task_dir, work_dir, output_dir, credentials: [MaterializedCredential], env, labels, slot, ports}` | `PrepareResult{ready, transforms, lock_hash, notes}` |
| `run` | `RunParams{timeout_s}` | `RunResult{exit_code, **duration_s** (>= 0), timed_out, cancelled}` |
| `collect` | `CollectParams{output_dir}` | `CollectResult{**outcome**: Outcome{**status**, reward, passed, exit_code, duration_s, error (<= 4096 chars), metrics (scalar values), ...extra keys}, trajectory, files, trajectory_format, trajectory_format_version}` |
| `classify` | `ClassifyParams{outcome, exit_code, stderr_tail}` | `Classification{**kind** (ok/infra/void), reason (required unless ok), retryable, account_cooldown_until}` |
| `shutdown` | none | `null` |

Every model is strict (unknown keys are errors) except `Outcome`, which keeps an adapter's extra
keys. `protocol` is `"nacra-adapter/1"` (the default when omitted); the worker reads it before
validating the rest, so an adapter of another protocol version is released as `infra/unsupported`
(not retried). `status` is one of `completed`, `error`, `timeout`, `cancelled`; `ok` classifications
carry no reason, retry or cooldown (a `classify` answer with one does not validate), and `infra`
and `void` ones need a reason (stripped of surrounding whitespace, format characters such as
U+200B and unassigned code points or noncharacters: `nacra.core.text.strip_invisible_edges`, which
keeps an emoji flag; one with no visible character, only whitespace or invisible characters such as
U+200B, joiners, bidi controls, unassigned code points (U+2065) or noncharacters (U+FDD0), Hangul
fillers or lone combining marks (`nacra.core.text.has_visible`), does not validate; one that
still holds a control, format (bidi override, zero-width) or line/paragraph separator character
anywhere, or is longer than 64 characters, is recorded as `adapter-infra` / `adapter-void`, its
refused text logged escaped: `nacra.core.adapter_rpc.classify_reason`). A result that does not
validate, or any message (one JSON line) over `limits.adapter_message_max_bytes`, fails that call
with `-32013` (for a result that does not validate, an error of one line naming each field and why:
`<field>: <message>`, such as `reason: classify reason is blank (empty or invisible characters
only)`, never the validator's raw text); the attempt then ends as
`infra/adapter-protocol` (not retried: the same adapter answers the same way), and the over-long
line is skipped without being held in memory. An in-process adapter (the built-in `command` and
`harbor`) whose `collect` builds an outcome that does not validate is reported the same way, as
`invalid collect result: <field>: <message>` (for example `reward: Input should be a finite
number`), classified `infra/invalid-outcome` (not retried). A line that is not JSON (or is nested deeper than
the JSON parser goes) is recorded in the transcript and skipped, and an error object whose `code`
is not an integer fails its call with `-32603`: one bad line never stops the worker reading the
answers after it. `classify` receives the outcome without its extra
keys. An outcome that serializes to more than `limits.outcome_max_bytes` keeps its standard
fields; its extra keys (and, if still too large, its metrics, except `reported.status`,
`reported.passed` and `reported.reward`, which stay on the outcome when they are scalars or strings
of at most 64 characters, so the stopped-run warning below holds whatever the outcome's size) move
to the bundle member `adapter/outcome-extra.json` (`{extra, metrics}`), and the outcome gets
`extra_truncated: true`, `extra_member` and `extra_bytes`; if it is still too large, its `error` is cut to its first 1000
characters (`error_truncated: true`) and the whole text goes to the same member (`error`). (The
control plane refuses larger outcomes with `invalid`, `field: "outcome"`.)
The RPC transcript records messages over 64 KiB as a truncated head.

Notifications: adapter -> worker `progress{phase, message}`; worker -> adapter `cancel{}` (then the
worker kills the process group after a grace period). Adapter error codes: `-32010` prepare failed
(-> `infra/prepare-failed`, retryable), `-32011` unsupported (-> `infra/unsupported`, or the
`data.reason` the adapter gives, not retried), `-32012` cancelled, `-32013` invalid result (set by
the worker, see above), plus the JSON-RPC standard codes (`-32602` -> `infra/adapter-invalid-params`,
not retried; others -> `infra/adapter-error`, retryable).
With `data.host_local: true` on a `describe` or `prepare` error (`-32010` or `-32011`) the adapter
declares that this host cannot run the trial (a pinned version it lacks, a shared stack that is
down or serves another model): `infra/host-local:<reason>` (its `data.reason`, else
`prepare-failed` or `unsupported`), retryable and a host-local release (section 4). The flag is
ignored on a `run`, `collect` or `classify` error: the agent may have run, so such an error is
classified as without it (never `host-local:`). An adapter program's `data.reason` has its
surrounding whitespace stripped; one holding a control, format (bidi override, zero-width) or
line/paragraph separator character, or longer than 64 characters, is replaced by the code's
default reason (`prepare-failed`, `unsupported`, ...). A `data.reason` that names one the control plane gives a meaning (a core host-local reason,
`worker-fenced`, or one starting with `host-local:`, `service-` or `batch-`) is recorded as
`adapter:<reason>` (`nacra.core.adapter_rpc.adapter_reason`), so an adapter cannot claim an
uncounted release by naming one; the built-in in-process `command` adapter is not rewritten.
`Outcome` numbers must be finite (`reward`, `duration_s`, metrics and extra keys: no NaN or
infinity); a `collect` result that does not validate is committed as `infra/invalid-outcome` (not
retried). The control plane adds commit warnings (never decisions) when `passed` contradicts a 0/1
`reward`, a non-completed outcome sets `passed`, or a completed outcome comes with an `exit_code`
that says the program was ended by a signal (negative), or a completed pass comes with a non-zero
`exit_code` (the program went wrong after it wrote its result; a failure with one is a test runner's
convention and does not warn), or a stopped (`timeout` or `cancelled`)
outcome whose adapter-reported status (`metrics["reported.status"]`) was `completed`, a
`metrics["cost_usd"]` above `COST_USD_MAX` (1e9 USD, recorded at that bound: section 4) or one that
is not a positive finite number other than 0 (counted as nothing: section 4), or an `ok`
completed outcome sets `passed` without a `reward` (its GENUINE_* verdict carries no reward, so
reward averages and sums over the catalog leave it out; `examples/policies/genuine_needs_ok_outcome.cel`
refuses such a verdict), an outcome integer outside the signed 64-bit range (section 6), or an
outcome-derived verdict a confirm policy would have ratified that stays a proposal because the
campaign's verdict policies (named) did not all allow it at stage `"confirm"`. They are returned in the commit's
`Mutation.warnings` (the worker logs them at WARNING), recorded in `trial.committed`
(`outcome_warnings`) and kept on the trial (`Trial.outcome_warnings`, shown by `nacra trials get`),
in the catalog's `trials.outcome_warnings` (a JSON list of the texts, NULL when none), as a count on
the MCP `trial_list` rows, and in `brief` (an `error` item per campaign with such commits among the
last 200, worded for every kind of warning, whose suggested `results_query` is filtered to that
campaign: `... WHERE campaign = '<name>' AND outcome_warnings IS NOT NULL`).
**Timeouts.** An adapter enforces `RunParams.timeout_s` itself: it stops what it runs when the time is
up and answers `run` with `timed_out: true` (the built-in `command` and `harbor` adapters do). The
worker sends no `cancel` at `timeout_s`; it waits `timeout_s + run_grace` for the `run` answer
(`RpcTimeouts.run_grace`, 300 s), then ends the adapter program (SIGTERM to its process group,
SIGKILL at most 10 s later) and the attempt as `infra/adapter-error` (retryable). The other calls wait
`describe` 60 s, `prepare` 3600 s (it may install a pinned harness environment; the arm's
`setup_timeout_s` replaces it, and a prepare that outlasts it ends as `infra/setup-timeout`,
retryable: the program is ended as for `run`), `collect` 600 s, `classify` 120 s and `shutdown`
30 s (`RpcTimeouts`). An adapter may read `PrepareParams.spec.setup_timeout_s` to bound its own
start-up.
**Timeout convention for adapters** (what the built-in ones do): a run stopped at `timeout_s` is
answered `timed_out: true` and collected with status `timeout`; `classify` then says `ok` when the
time ran out on the agent's work (the outcome-derived verdict is PENDING: a human, an agent's
verdict proposal or a verdict policy decides; a confirm policy has nothing to ratify), and
`infra` with reason `harness-timeout` (retryable) only when the adapter knows the harness itself,
not the agent, did not finish (Harbor's run left no trial result). The `command` adapter's program
is the agent, so its timeouts are always `ok`. A run that cannot be judged at all (`no-result`,
`harness-error`) is `infra`; an adapter's own not-retryable INFRA and its VOID are ratified without
a human only by a confirm policy such as `examples/policies/confirm_adapter_infra_void.cel`.
**Shutdown.** The worker writes `shutdown` and closes the program's stdin right after it, then
waits for the `null` reply (on stdout) and the exit: the end of input lets the program's reader
thread end at once, so an adapter built on an older library exits without waiting out a blocked
read of stdin (about 1 s per trial before, and an `_enter_buffered_busy` abort at interpreter
exit). End of input right after `shutdown` does not `cancel` the adapter. `serve_stdio` ends the
program after the `shutdown` reply and the adapter's `close()`: it flushes `logging`, stdout and
stderr (so the last log lines reach `adapter/stderr.log`), then calls `os._exit` with the exit
code (`atexit` handlers do not run: clean up in `close()`; `serve_stdio(..., exit_process=False)`
returns the code instead).
The `run` answer binds what is committed: a run answered with `cancelled: true` is released as
`infra/cancelled` (not retried) without a `collect`; after a run answered with `timed_out: true`,
a `collect` outcome whose status is not `timeout` is committed with status `timeout`, its
`status`, `passed` and `reward` kept only as `metrics["reported.status"]`, `["reported.passed"]`,
`["reported.reward"]` (the built-in adapters' rule for a run they stopped), and an `error` saying
so when it had none. Those three metrics are the worker's record of what `collect` said: metrics of
the same names the adapter set itself move to `adapter.reported.status`, `.passed` and `.reward`. `classify` receives that outcome, its outcome-derived verdict is PENDING, and
a reported `completed` adds the commit warning above; the worker logs the rewrite at WARNING. On a
run answered with neither `timed_out` nor `cancelled` (nobody stopped it) the worker moves the
adapter's own metrics of those three names to `adapter.reported.*` too, so `reported.*` is only ever
the record of a stopped run (the worker's, or the adapter's own for a run it answered `timed_out:
true` and collected as `timeout`). The worker also records the trial's peak memory as
`metrics["resources.mem_peak_bytes"]` (`nacra.worker.memwatch`, Linux): the peak summed
resident memory of the adapter's process tree (sampled every 2 s from `/proc` below the adapter's
`root_pids`) plus the summed cgroup v2 `memory.peak` of the containers labelled `nacra.trial=<id>`
(sampled every 10 s through the container runtime). The containers run under the runtime's daemon,
apart from the process tree, so the host holds both and they add up (an upper bound when they peak
at different times). An adapter's or program's own metric of that
name moves to `adapter.resources.mem_peak_bytes`, so only the worker's measurement carries it;
where neither source exists (macOS) the metric is absent.
Example line: `{"jsonrpc":"2.0","id":2,"method":"run","params":{"timeout_s":3600}}`.

**Trajectory format.** `CollectResult.trajectory_format` and `trajectory_format_version` (short
tags, `[A-Za-z0-9][A-Za-z0-9._+/-]{0,63}`, left out while unset) say what the `trajectory` file is,
so exporters and trainers dispatch on it instead of guessing; the core checks no schema. The worker
records them on the commit's `BundleRef` (when the control plane lists the feature
`trajectory-format`) and the catalog's `trials` view has them as `trajectory_format` and
`trajectory_format_version`. The tag goes with the file `trajectory` names when that is a regular
file in the output dir; with no `trajectory` it tags the trajectory the bundle builder finds by
default (`output/trajectory.json`). A tag whose `trajectory` is not a regular file in the output
dir (outside it, a symlink, a directory, missing), or that tags no trajectory at all, is dropped
with a WARNING in the worker log saying so (round 10, C31; the commit itself carries no warning of
it). A `trajectory_format` or `trajectory_format_version` that is not such a tag (a control
character, longer than 64 characters, not a string) is dropped the same way, with its companion
and a WARNING quoting it (`CollectResult.dropped_tags`), and the rest of the collect result, the
outcome included, is kept: it no longer fails the result as `infra/invalid-outcome` (round 11,
C18; the safe default pending an owner decision). An optional reference format ships as a JSON Schema,
`nacra/schemas/trajectory-openai-messages-1.json` (tag `openai-messages`, version `1`: OpenAI chat
messages plus per-step `action`, `observation` and `reward`). The `command` harness tags its
program's `trajectory.json` from `harness.options.trajectory_format` and
`trajectory_format_version`; when the program wrote no `trajectory.json` (a regular file in its
output dir), the tag is dropped with the same WARNING in the worker log (round 11, C17).

`MaterializedCredential` carries env var *names*, file *paths* and the credential home; values are
injected into the child environment by the worker, never sent over RPC.

**`command` adapter** (in-process, implements `Adapter`): runs `harness.command` with
`NACRA_TRIAL_ID`, `NACRA_ATTEMPT`, `NACRA_TASK`, `NACRA_TASK_VERSION`, `NACRA_TASK_DIR`,
`NACRA_WORK_DIR`, `NACRA_OUTPUT_DIR`, `NACRA_KIND`, `NACRA_MODEL`, `spec.env` and the leased
credential env vars (plus `NACRA_ARM`, `NACRA_INDEX`, `NACRA_CAMPAIGN`, `NACRA_CONTAINER_LABEL`
and `NACRA_CREDENTIAL_HOME` when file credentials are leased; with a leased account,
`NACRA_MODEL_BASE_URL`, its `base_url`, and `NACRA_MODEL_API_KEY_ENV`, the *name* of the
variable that holds its injected key, never the value: a program that calls the model itself
finds the endpoint). The program runs in the staged,
read-only task directory (`harness.options.cwd: work` selects the scratch dir) and must write to
`$NACRA_OUTPUT_DIR`. Reads `$NACRA_OUTPUT_DIR/result.json` (`CommandResultFile{status, reward,
passed, error, metrics, infra, void}`) only as a regular file at that path: opened relative to the
output dir with `O_NOFOLLOW|O_NONBLOCK`, checked with `fstat`, and at most
`limits.adapter_message_max_bytes` + 1 bytes read (the worker's user reads it, outside
`worker.command_sandbox`), so a `result.json` that is a symlink (to anything), FIFO, socket,
device or directory is an invalid file whose target is never read; a missing/invalid file ->
`status=error`, classified `infra/no-result` (retryable); a NaN or infinite number in it, or JSON
that is not a `CommandResultFile` (a metric that is a list, an unknown `status`, a top-level array)
-> `infra/invalid-outcome` (not retried: the program writes the same shape again, as an RPC
adapter's `collect` result that does not validate; the safe default while the owner has not ruled),
its outcome error naming each field, at most about 300 characters: `result.json invalid:
metrics.cost_usd: a metric value is a number, string, bool or null`. A file Python cannot read as JSON is invalid the same way, and the error says why:
`result.json invalid: an integer longer than Python reads (4300 digits)`, `nested too deeply (more
than 128 levels of arrays or objects)` (a representation bound: deeper data could not be checked
or written back), `not JSON (...)`, `not UTF-8 text`, `empty (no JSON value)`. Of these, a file
no rerun would fix (not UTF-8, such as UTF-16 or Latin-1; a UTF-8 byte order mark; nested too
deeply; an integer too long) is `infra/invalid-outcome` (not retried), while an empty file, JSON
that ends early (a writer cut short, a multi-byte character cut at the end) and other syntax
errors stay `infra/no-result` (retryable) (round 11, C15: the safe default while the owner has not
ruled on round 10 C11). `nacra trials get` prints the outcome error on its own line (`outcome
error: ...`, escaped, at most 500 characters; `--json` has it whole). The Harbor adapter reads
Harbor's `result.json` files the same way (`harbor result.json unreadable: <why>`). A run the adapter stopped (`timeout_s` reached, or cancelled) gets status `timeout`
(`cancelled`) whatever the file says; the program's `passed`/`reward`/`status` stay only as
`metrics["reported.passed"]`, `["reported.reward"]`, `["reported.status"]` (each only when the file
gave it), so its outcome-derived verdict is PENDING (the Harbor adapter does the same for a run it
stopped). Metrics of those names the program wrote itself move to `adapter.reported.status`,
`.passed` and `.reward` on every run (as the worker moves an RPC adapter's own ones, except on a
run the adapter stopped and collected as `timeout` itself), so `reported.*` is only the adapter's record of a run it stopped and the
"stopped but reported completed" commit warning never rests on a program's own metric. The per-trial
supervisor reports the program's exit status to the worker before it exits
(`ManagedProcess.reported_status`); a run whose supervisor ended without that report was killed
with it (`ManagedProcess.supervisor_lost`: the supervisor was SIGKILLed, so the status the worker
saw is the supervisor's): status `error`, the program's report kept only in `reported.*`, and
`infra/supervisor-lost` (retryable), so a `result.json` written early never becomes a pass. A
`status` in the file is the program's own declaration and wins over its exit code, which the
outcome records next to it: a failure may come with a non-zero exit (a test runner exits 1 when a
test fails); a completed pass with one gets a commit warning and is held for a human by the example
confirm and verdict policies (`confirm_completed.cel`, `genuine_needs_ok_outcome.cel`), the adapter
deciding nothing. A program writes `result.json` last and exits 0 after a pass. `infra`/`void` set by
the program map to the corresponding classification (`infra: "quota"` reports a provider quota
failure; its `error` text may give the reset time), under the rule of an RPC adapter's classify
reasons: stripped of surrounding whitespace and format or unassigned characters (`" quota\u200b"`
is `quota`), and a blank one (empty, or only whitespace and invisible characters such as U+200B or
U+2065) fails the result (`-32013`): the attempt ends as `infra/adapter-protocol` (not
retried), its outcome an `error` saying which key was blank; one that still holds a control, bidi
or separator character, or is over 64 characters, is recorded as `adapter-infra` / `adapter-void`. A `result.json` over
`limits.adapter_message_max_bytes` is not read (`infra/result-too-large`, not retried); extra keys
of a valid file become outcome extras. argv may use `{task_dir}`, `{output_dir}`, `{trial_id}` and
similar placeholders. The program's stdout and stderr go to `adapter/stdout.log` and
`adapter/stderr.log`, each bounded by `worker.capture_max_bytes` (head and tail kept;
`metrics["capture.stdout_omitted_bytes"]` / `["capture.stderr_omitted_bytes"]` when cut).
The adapter runs arbitrary code as the worker's OS user: it starts only programs in
`worker.command_allow` (else released as `infra/command-not-allowed`, not retried) and prefixes argv
with `worker.command_sandbox` (placeholders `{task_dir}`, `{work_dir}`, `{output_dir}`,
`{credential_home}`, `{trial_id}`).

**Quota classification** (both adapters): only provider-originated signals count by default: the
command program's `infra: "quota"`, or Harbor's exception type (`RateLimitError`, `...Quota...`,
`ResourceExhausted`, `TooManyRequests`, `UsageLimit...`). Free text (stderr, agent logs) is also the
task's and the agent's output, so it is matched only when the arm opts in with
`harness.options.quota_patterns` (`true` for the built-in patterns, or a list of the user's regular
expressions). A quota signal makes the attempt `infra/quota` (retryable, never counted) whatever
its reward or `passed`, so quota hits cannot bias pass rates upwards. An arm that wants rate-limited
passes counted sets `harness.options.quota_on_pass: count` (then rate-limited passes count while
rate-limited failures are still retried); in both adapters this covers every quota signal, the
command program's own `infra: "quota"` included. No account is ever rotated or swapped.

**`harbor` adapter** (subprocess): runs in a uv environment under `<home>/adapters/<lock hash>/` with
the exact Harbor version pinned by the arm (several versions coexist). Targets Harbor's job-dir and
`result.json` contract, not its internals. Version quirks are named, tested staging transforms,
recorded on the trial. Harbor's retry/grading signals map to `Classification`; quota failures (see
**Quota classification**) -> `infra` with `reason="quota"`, `retryable=true` and the parsed reset
time in `account_cooldown_until`. The environment is `<home>/adapters/<first 32 hex of the lock hash>/venv`
(`uv pip compile` -> `uv venv` -> `uv pip sync`); `harness.options.launcher: uvx` uses `uv tool run`
instead. The default Harbor argv can be overridden per arm (`harness.options.argv` / `extra_args`;
the defaults are not yet checked against a real Harbor). `passed` is read only from a 0/1 reward
unless `harness.options.pass_threshold` is set. Transforms: `strip-verifier-extras`, `pin-image-digest`.
Results: the per-trial `result.json` under `<output>/harbor/<job name>/<trial>/` (any job directory
in the attempt's private jobs dir when Harbor names it itself; else the `trial_results` a job-level
`result.json` embeds), read only as a regular file reached from the jobs dir without following a
symlink and at most `limits.adapter_message_max_bytes` of it (else unreadable: `status=error`,
`infra/harness-error`); the logs read for classification (`exception.txt`, the agent's logs,
Harbor's stderr) are read the same way, their last 16 KiB only. Of several trials the one that finished last (`finished_at`, `started_at`,
file time) wins; all are listed in `outcome.harbor.trials`. The reward is
`verifier_result.rewards[harness.options.reward_key]` (a key or dotted path; default `reward`, or the
only entry); numeric strings and booleans are accepted. Several rewards and no `reward_key` ->
`void/no-reward` with the keys in `metrics["harbor.reward_keys"]`. The rules apply to the raw map: a
present `reward` (or the only entry, or the `reward_key` entry) that is null, a map or a non-numeric
string means no reward (`void/no-reward`, named in `metrics["harbor.reward_invalid"]`); another
entry never stands in for it. Numeric entries are kept as `metrics["reward.<name>"]`. A completed
trial without a reward always says why in `outcome.error` (several rewards, an entry that is not a
number, a `reward_key` that is not there with the keys that are, empty `rewards`, `rewards` that are
not a map, a `verifier_result` that is not an object or is missing).
The classification table (quota exception types, or opted-in quota text -> `infra/quota`; no trial
result -> infra; `Verifier...`/`RewardFile...`/`...Reward...`/`Grading...` errors -> `void`; other
exceptions such as `ContextLengthExceededError` or an agent's `ParseError` -> counted `ok` with a
reward, else `infra/harness-error`) is documented in `nacra/adapters/harbor.py`.
Containers: the adapter puts a wrapper named like each runtime the worker's reaper uses (`docker`,
`podman`, when on Harbor's `PATH`) first on Harbor's `PATH`, under the attempt's work dir
(`.nacra-runtime/bin`). It adds the trial's labels (`PrepareParams.labels`: `nacra.trial`,
`nacra.attempt`) where the runtime's CLI starts containers: `--label` after `run`, `create`,
`container run|create` and `compose ... run`, and for `compose ... up|create|scale|watch|run` with `-f`
files one more compose file that labels every service `compose ... config --services` lists (so
the dependencies `compose run` starts are labelled too) (`nacra.adapters._runtime_shim`). The
runtime's own global options before the command are skipped and kept: Docker's (`--context`/`-c`,
`-H`/`--host`, `-D`/`--debug`, `-l`/`--log-level`, `--config`, `--tls`, `--tlsverify`, `--tlscacert`,
`--tlscert`, `--tlskey`) and Podman's (`--connection`/`-c`, `--url`, `--identity`, `--root`,
`--runroot`, `--runtime`, `--runtime-flag`, `--storage-driver`, `--storage-opt`,
`--cgroup-manager`, `--log-level`, `--events-backend`, `--tmpdir`, `--network-cmd-path`,
`--network-config-dir`, `--conmon`, `--hooks-dir`, `--module`, `--ssh`, `--imagestore`,
`--db-backend`, `--volumepath`, `--out`, and the flags `--remote`/`-r`, `--syslog`, `--noout`,
`--transient-store`), a value given as the next argument, after `=` or attached to a short option
(`-Hunix:///s`, `-cname`) (round 11, C16). Every other command, and any command line it does not
understand (a global option it does not know, no `-f` file, a service list it cannot read),
runs unchanged (it fails open): `compose up|create|scale|watch` without `-f`, and the dependencies of a
`compose run` without `-f`, start unlabelled containers, which the reaper does not remove. So the reaper removes Harbor's containers after a cancel and, after a
worker crash, when a worker starts on that work dir again (networks and volumes a killed Harbor
left are not removed). A Harbor that starts containers through a runtime's API instead of its CLI
is not labelled. `harness.options.label_containers: false` turns the wrappers off. `harness.options.defer_teardown: true`
runs Harbor with `--no-delete` (Harbor's own teardown took about 5 s of a 27 s Docker trial when
measured), and the worker removes the trial's labelled containers and the images compose built for
them (every tag `<compose project>-<service>`; a shared base image is never removed, and `rmi` without
`-f` keeps an image another container uses) after the trial is committed, in a background thread, so
the slot takes its next trial at once; a worker that stops waits for those removals, and one that dies
first leaves them to the reaper's sweep when a worker starts on that work dir again.

## 8. store

**Bundle format `nacra-bundle/1`** (`nacra.core.bundle`): one bundle per trial attempt.

```
bundles/<trial>/a<attempt>/bundle.tar.zst    seekable zstd (independent frames <= frame_size + seek table)
bundles/<trial>/a<attempt>/index.json        BundleIndex
bundles/<trial>/a<attempt>/result.json       Outcome (small, for fast ingest)
bundles/<trial>/a<attempt>/trajectory.json   optional
cas/blake3/<h0h1>/<h2h3>/<hex>               files >= cas_threshold (1 MiB), stored once
```

Tar members (sorted, uid/gid 0, mtime 0): `trial.json`, `facts.json`, `result.json`,
`classification.json`, `adapter/...`, `output/...`. `BundleIndex{format, trial, attempt, created_at,
frame_size, cas_threshold, entries[]}`; `BundleEntry{path, size, digest, mode, storage: inline|cas,
offset}` (offset into the *uncompressed* tar stream for inline entries; sorted, unique, normalized
relative paths). `BundleRef{trial, attempt, key, digest, size, index_digest, entries, cas}` is what
the worker commits. Only the key helpers in `nacra.core.bundle` may produce keys.

**Upload protocol**: worker sends `UploadObject{kind, digest, size}` list -> `UploadTarget{kind, digest,
key, exists, method, url, headers, expires_at}`; `exists=true` means skip (CAS dedupe); the server
verifies every digest before `trial.committed` (a CAS blob is re-hashed unless this nacrad verified
it before and the store reports it unchanged since: same size, etag, version and modification time).
That skip is a trade-off: corruption that keeps a blob's size and modification time (bit rot) goes
unnoticed at commit and in `store verify` without `--deep` or `--trial`. `store.rehash_existing_cas:
true` (default `false`) re-hashes every CAS blob a commit relies on, the `exists=true` ones included,
while the worker still holds its copy and can upload it again; it costs a full read of each shared
blob per commit.
A CAS blob that does not match its digest is moved to `quarantine/cas/...<hex>.<ULID>` in the store
(a new name for every move, so an earlier quarantined copy is never overwritten; never deleted: other
other trials may reference it), `store.corrupt` lists those trials, and the commit fails with
`conflict` (`reason: cas_mismatch`, `digest`); a missing one fails with `reason: cas_missing`.
Verifications of one blob run one at a time, and a blob is moved only if it is still the object that
was hashed (same fingerprint, or the same bytes when the store reports none): one uploaded again
while it was hashed fails the commit with `reason: cas_changed` and stays where it is. The worker then uploads that blob again from its spool and commits within the same
attempt. Workers never hold bucket credentials. Presigned CAS
`PUT`s are conditional (`If-None-Match: *` where the backend supports it): a `412` (or `409`) answer
means another uploader already stored that blob and counts as success, so two workers racing on the
same new blob both commit. Any other `4xx` from a presigned URL is not retried (`conflict` with
`reason: upload_refused`); `5xx` and transport errors are retried within the worker's retry window.
The proxied route (`PUT /v1/uploads/{token}`) hashes the body before storing it, so it may
overwrite an existing CAS key only with bytes that match the key. Before it reads any byte of the
body it checks the token (unknown: `not_found`; expired: `conflict`, `current: expired`) and that
the caller holds the trial's lease (`lease_lost` otherwise), and it reads at most the size announced
to `upload_targets`: a `Content-Length` other than that size, or a body that runs past it, is
`invalid` (422, `expected_size`, and a fix: send exactly the announced bytes, or announce the
file's current size and digest with `upload_targets` again) at once, and a shorter body fails the
digest and size check (`invalid`, with the same fix). Announced sizes have no cap of their own: the read is bounded by what the lease holder
announced. It spools the body once (in memory up to 8 MiB, then in nacrad's `TMPDIR`, which needs
room for the largest proxied object) and streams that spool to the store. The spool directory is
resolved once, when nacrad starts: `TMPDIR` as its environment sets it, used as is (Python's
`tempfile` would skip a `TMPDIR` it cannot write and fall back to `/tmp`, `/var/tmp` or the working
directory without a word), or Python's default temporary directory when `TMPDIR` is unset; nacrad
creates one test file there at start and logs a warning naming the directory when it cannot. A spool
that cannot be written is `unavailable` (`component: control-plane`, `reason: disk_full` for ENOSPC
or EDQUOT, `file_too_large` for EFBIG, `spool_failed` otherwise, with `errno` and a `fix` naming
that directory), which the worker retries like any `unavailable` upload.

**Backends**: `BlobStore` per configured tier (OpenDAL scheme + options; default one `fs` tier at
`<home>/store`). `presign_put` returns `None` when the backend cannot presign. Each tier bounds every
backend call and every I/O chunk by `timeout_s` (default 60, `null` for none; an `fs` tier's writes
are local system calls and are not bounded); a failing or stalled backend raises `unavailable`
(`component: blobs`) naming the tier. `GET /healthz` adds `store: {name, scheme, role, ok, error,
fix, since, write_failed}`, the outcome of the hot tier's last operation that reached the backend,
or of its last write (`put`, `delete`, a quarantine `move`) when that failed: a tier can answer reads
and stats while it refuses every write (a read-only `.nacra-tmp`, a bucket policy), so a read that
works does not clear a failed write, only a write that works does (`since`: the Unix time of the
failure shown; no I/O is done for it; presigning signs locally and never marks a failing tier
healthy; a presigned upload goes from the worker to the backend, so nacrad sees only the commit's
verification of it). While `store` is not ok, `brief` shows a `store` attention item (subject
`store/<tier>`, for every viewer) naming the tier, whether it refuses writes or does not answer, the
error and its fix: workers retry uploads and commits meanwhile, so trials wait in `uploading`, for
up to `worker.result_retry_s`. The `fs` backend writes each
object to a file of its own in `<root>/.nacra-tmp`, syncs it and renames it into place; a write
that fails removes that file at once, and a full disk or quota is `unavailable` with `reason:
disk_full` (`file_too_large` for a file-size limit, `permission` for EACCES, EPERM or EROFS: a root
or `.nacra-tmp` nacrad cannot write, `not_a_file` for EISDIR or ENOTDIR: a directory at the key or
a file where one of its directories should be), `errno` and a `fix` naming the root (any other
errno: no `reason`, the `fix` names the root and the errno), which the worker retries like any
`unavailable` upload. Only a write cut off by a crash leaves its partial file
there; files in it not modified for an hour are removed when the tier opens and by the daemon's
hourly maintenance (logged with their count and bytes).

**Scrubber**: every canary (injected credential value, >= 8 chars) in raw, JSON-escaped, base64
(both alphabets, every alignment), hex (any letter case), case-changed, UTF-16 and UTF-32 (little-
and big-endian, with or without a byte order mark) and percent-encoded forms (any of its bytes
written as `%XX`, either letter case: each buffer is searched again with its `%XX` escapes
decoded), plus token-pattern regexes; declared credential paths are excluded; findings carry path, rule and offset, never the
value. Member paths (files, invalid names, excluded paths) are searched too: a hit is
`canary:<canary>:<form>:path` or `regex:<name>:path`, and the finding (and the report's excluded
list) shows a placeholder `<path #n>` instead of the path. Any finding -> quarantine. Reversed,
split or otherwise re-encoded echoes of a credential are not found. Text the worker sends to the
control plane from an adapter or trial (a release detail, including a failed `describe` or
`prepare` message and the notes of a `prepare` that answered `ready: false`; an outcome error; the
adapter's stderr tail) is redacted with the same canary forms first: each is replaced by
`[REDACTED:<canary>]`, a percent-encoded one as a whole span (`?key=sk%2D...` becomes
`?key=[REDACTED:<canary>]`), then token-pattern matches by `[REDACTED:<pattern>]`. The worker
then writes every adapter's outcome error (and the `adapter failed: ...` and `released (...): ...`
errors it writes itself) as one line, each control, bidirectional, format, line or paragraph
separator character escaped (`\x1b`, `\u202e`, `\n`), at most 4096 characters
(`nacra.core.text.escape_bounded`), before `result.json` goes to the spool and the commit, as it
does for release details (round 11, C14).

The default token patterns (`DEFAULT_PATTERNS`) catch Anthropic, OpenAI and OpenRouter keys, Google
OAuth access and refresh tokens and API keys, GitHub and Slack tokens, AWS access key ids,
`refresh_token=<value>` fields and `Authorization: Bearer <value>` headers. They do not catch PEM
private keys, JWTs (both in `EXTENDED_PATTERNS`) or AWS secret access keys and other unprefixed
secrets (inject those as account credentials, so they are canaries). Token patterns search the
bytes as written, so they also miss a key written as UTF-16 text (a NUL or other byte between its
characters: a Windows tool's log, a UTF-16 JSON file) and a key whose body is percent-encoded
(`sk-ant-api03%2D...`, a key inside a URL-encoded form or query value); inject such keys as
account credentials too: canaries are also searched in their UTF-16, UTF-32 and percent-encoded
forms (`canary:<canary>:utf16|utf32|pct`). Decoding UTF-16 and percent encoding before the token
patterns is a possible later addition. Prefixed keys must start a word
(`task-...`, `risk-ant-...` are words); a JSON escape (`\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX`) or a
percent-encoded byte (`%3D`, `%20`) right before a key also starts one, so a key echoed on its own line
inside a JSON transcript or sent in a URL query is found, and the distinctive prefixes (`sk-ant-`,
`sk-or-v1-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`, `gh?_`, `github_pat_`, `AIza`, `1//0`, and
Slack's `xoxb-`, `xoxp-`, `xoxa-`, `xoxc-`, `xoxe-`, `xoxr-` and `xoxs-`) may also follow `_` or `-`
(`PROVIDER_KEY_sk-ant-...`, `SLACK_BOT_TOKEN_xoxb-...`, a branch name or slug `Hotfix-ghp_...`; a
plain `sk-` after `-` stays a word, `flask-sk-...`, and so does `xoxo-`, `hugs-xoxo-...`). A Google API key ends after its 35 body characters (it may
be followed by `-` or `_`). A key embedded in base64 data is data, not a key: a match with 32 or more
base64 characters right before it and right after it that look like random base64 data, the run
continuing across the line breaks (raw or JSON-escaped) of wrapped base64 (lines of 40+ characters,
as PEM and MIME wrap, each neighbouring line not starting with a key prefix), is not a finding,
because random base64 (screenshots and other images in a trajectory) holds `AIza`, `1//0`, `ghu_`
or a wrapped line that starts with `sk-` by chance. Random-looking means, for the 32 characters on
each side, separators included (and each neighbouring line): they mix upper- and lower-case letters
with digits; they hold no word between two of the same separator (3+ lower-case letters, optionally
capitalised: `/keys/`, `/Library/`, `+the+` in a form body, `-Hotfix-` in a branch name, `_backup_`);
they hold no CamelCase piece (a piece of 10+ characters between two separators, or between a
separator and either end of the 32 characters, made only of capitalised words, acronyms of up to
three capitals and digit runs, a digit run followed by up to three lower-case letters (`K8s`,
`Sha256sum`, `Utf8mb4`: those letters count as a word of their own), optionally after a lower-case
word of any length (`isEnabled...`, `iOS...`, `gRPC...`), with two or more words of 3+ letters and
words of 4+ letters on average: `-HotfixQ4Release2026-` or `-RotateAwsKeysForTeam42-` in a branch
name, `+InvalidAccessKeyId2026+` in a query, `_nightlyBackupSnapshot2026_` in a file name,
`-isEnabledFeatureFlag42Rollout-`, `-gRPCStreamingTimeoutFix42-` or `-UpgradeK8sClusterIngress42-`;
random base64 holds one in about 0.2% of 32-character runs); they do not both hold three or more of one separator (`/`, `+`, `-` or `_`: a path of short ids,
`/v0/aB3dE5fG7/hJ9kL1mN3/hR4tY6uI8/<key>/...`); and they and the key itself use one base64 alphabet
(`+` and `/`, or `-` and `_`: never `/` or `+` together with `-` or `_`, so a `ghp_` or `sk-proj-`
key between `/` or `+` separators is never data). So a key in a URL path, an S3 URI or a file path
is still found (`/v1/org-a1/keys/<key>/usage/2026-11-28/...`), as is a key between words joined by
`+`, `-` or `_` or between CamelCase pieces (a form-encoded body, a branch name, a file name), a key
in prose, in a URL or after a field name (a non-base64 neighbour); about 3 in 100 chance matches
inside random base64 are still reported (see `allow` below). What cannot be told apart from base64
data, and is not found: a key glued between random base64 characters; a key whose own characters
fit the standard alphabet (`AKIA...`, `1//0...`, an `AIza` key without `-` or `_`) between
random-looking ids joined by `/` that are too long to give three `/` within 32 characters on each
side (ids of about 15 or more characters: `/<random id>/<key>/<random id>/`); and a key between
pieces of about 15 or more characters, joined by one separator, that mix upper and lower case with
digits but are neither a word nor a CamelCase piece as defined above (mostly short words,
`-AddTheNewApiKeyToCi2-`, or words with long acronyms, `-RotateAWSKMSKeys2026-`): inject your keys
as account credentials (canaries) to find every echo. Member paths never count as base64 data: a key used as a directory
name is always found. A key on a line of its own (nothing else on the line), between commit ids or
digests or in a list of keys is found too, unless that line is a full line inside a block of
wrapped base64: 64 or 76 characters wide (the PEM and MIME widths), the line before it exactly as
wide and the line after it no wider. (Your own `extra` patterns match everywhere, base64 data
included.)
Key bodies must look like keys: an `sk-ant-` key needs its `<kind><2 digits>-` structure (`api03-`,
`oat01-`, `admin01-`) or, like the body of an `sk-` or `sk-proj-` key, a run of 16 or more letters
and digits that mixes letters with digits (or upper with lower case) and is not a CamelCase
identifier (capitalised words of 4+ letters on average, and digits), or two or more runs of 8+ that
mix upper- and lower-case letters (not CamelCase words) with 20+ letters and digits together, so
hyphenated names (`sk-api-gateway-deployment-7f9c8d6b5-...`), slugs
(`sk-ant-colony-optimization-...`) and identifiers (`sk-ProcessingPipelineStageForTheIngestWorker`)
are not keys. A random base64url body can still have every run
split by `-` and `_`: about 2% of random keys with a 32-character body are missed, 0.3% with a
40-character body and almost none from 48 characters on; inject such keys as account credentials
(canaries, found exactly) rather than relying on the pattern. Lower-case hex counts: some providers
issue `sk-<32 hex>` keys, and a digest written as `sk-<hex>` cannot be told apart from one. With
`extended`, a PEM header counts only when a base64
body line of 24+ characters follows it (a raw line break between, a JSON-escaped one, one escaped
twice for JSON inside JSON, or an HTML `<br>`; around each break up to 128 characters of indentation,
string-literal quotes and concatenation (`"...\n" +`, implicit concatenation, PHP's `.`), line
continuations and comment or quote markers (`#`, `//`, `/*`, `*`, `>`, `;`, `--`), as in a YAML block
scalar, a Markdown code block, a heredoc, a test fixture written as string literals or a commented-out
key; RFC 1421 header lines allowed) or a base64 run of 40+ characters follows it after a space (a
key joined onto one line), not when prose mentions it or follows it, and not when the body comes from
a variable (`"...\n" + body + "\n"`, `+ privateKeyBodyLoadedFromVault` on a line of its own). That
first body line must hold a digit, `+` or `/` and must not be a CamelCase identifier (lower-case
first letter included), and when anything besides the line break stands after the header or before
the line (indentation, quotes, `+`, comment markers) it must be 40+ characters (real keys wrap at
64), so a header in a docstring, a comment or a Markdown bullet followed by an identifier or a short
example (`* MIIEowIBAAKCAQEAexample...`) is not a key.
Slack tokens need their `xox?-<digits>-` structure, and field
and bearer values must look random (letters and digits, or mixed-case letters). Documented
placeholders are skipped: a run of eight or more `x`/`X`, `ALL_CAPS_WITH_UNDERSCORES` or
dotted/snake-case identifier values (`YOUR_ACCESS_TOKEN_HERE`, `config.refresh_token_path`) and AWS
key ids ending in `EXAMPLE`. Values containing `FAKE` are still found, so tests can plant obviously
fake credentials. `config.yaml` tunes the worker's scrubber:

```yaml
worker:
  scrub:
    patterns: default            # or extended: also PEM private keys and JWTs
    extra:                       # your own token patterns, reported as regex:<name>
      - {name: internal-token, regex: 'itk_[0-9a-f]{32}'}
    allow: ['^sk-test-']         # a token-pattern match that one of these matches is not a finding
```

`allow` never applies to canaries: an injected credential is always a finding. Each expression is
searched in the whole match and in its value: the token after `Authorization: Bearer ` or
`refresh_token=`, or the body after a key's prefix, for every prefixed pattern (after `sk-ant-`,
`sk-` and its `proj-`/`svcacct-`/`admin-` scope, `sk-or-v1-`, `ya29.`, `1//0`, `AIza`, `AKIA`/`ASIA`,
`gh?_` or `github_pat_`, and `xox?-`, whose body starts with its digits). So an anchored
`'^sk-test-'` covers `Authorization: Bearer sk-test-...` and `refresh_token=sk-test-...` as well as
a bare `sk-test-...`, and `'^FAKE'` covers `ghp_FAKE...`, `AKIAFAKE...` and `sk-proj-FAKE...`; an
unanchored expression behaves the same either way. PEM keys, JWTs and your own `extra` patterns
are searched as a whole match, unless an `extra` regex names its value group `(?P<v>...)`. Benign text the
patterns still flag, for which `allow` is meant: an identifier that starts a word with `sk-`, runs on
for 32+ characters and holds a random-looking run of 16+ letters and digits (a generated id, or a
digest written as `sk-<hex>`: for example `allow: ['^sk-[0-9a-f]{32}$']` when your tasks print such
cache keys and you use no provider whose keys have that shape), an `sk-ant-` slug of 20+ characters
with a `<kind>NN-` part or a random-looking 16+ run, base64-looking text right after a PEM
private-key header (a documentation example key, under `extended`), `eyJ...` triples under
`extended`, and, rarely, a key prefix in base64 data (within its first or last 32 characters, at
the start of a wrapped block's first line, or next to 32 characters without a digit): if your tasks
write large base64 data and you use no such provider, an allow such as `'^AIza'` or `'^gh[pousr]_'`
silences that pattern.

Digests (bundle, index entries, CAS keys) are BLAKE3 (`blake3:<hex>`). Every zstd frame carries a
content checksum, so a range read detects a corrupted frame. A frame holds at most the index's
`frame_size` (the worker's `store.frame_size`, default 1 MiB, from 64 KiB to 16 MiB: a config
outside that is `invalid` when it loads, and the builder refuses it), and a commit or `store verify` refuses a seek table with a larger frame (`conflict`, `reason:
frame_corrupt`). A commit also refuses a bundle whose index states a `frame_size` below 64 KiB
(`conflict`, `reason: bundle_invalid`, with `current`, `expected` and a `fix` naming
`store.frame_size`): each frame costs a seek-table entry, a zstd frame header, a backend range per
read and a frame-cache entry, so 1-byte frames amplified reads about a thousandfold. Both bounds
are resource bounds of the format (`nacra.store.seekable.MIN_FRAME_SIZE` and `MAX_FRAME_SIZE`), not
policies; a bundle committed with smaller frames before the lower bound keeps verifying and reading. A seek table may not give a frame more compressed bytes than zstd's compress bound
of its decompressed size either (`ZSTD_COMPRESSBOUND`, plus 1 KiB for headers: zstd never writes
more, even for incompressible input): a seek table that does (a hand-built bundle whose frame is
padded with junk) is refused from the seek table alone, by the commit, by every `store verify` and
by every read (`frame_corrupt`, with `frame`, `current`, `expected` and the bundle's `key`), before
any frame is fetched, so a read never fetches more than that bound per frame. A seek table with an
empty frame (0 decompressed bytes, which the builder never writes) is refused the same way, and a
commit or `store verify` also refuses a bundle in which a frame other than the last holds less
than the index's `frame_size` (the layout the builder writes; `frame_corrupt` with `frame`), so a
read of `n` bytes of a committed bundle spans at most `n / frame_size + 2` frames. Reads decompress a
frame with its output bounded by the seek table: a frame that would expand past its recorded size
(a zstd bomb) is refused as `frame_corrupt` after that much output. A trajectory at or above `cas_threshold`
is stored only as its CAS blob. `BundleBuilder.build(..., attempt=None, trajectory=None)` takes the
attempt (default: from `trial.json`) and the trajectory member; `BundleReader.index/read` take an
optional `attempt` (default: the committed one). Symlinks and special files are never packed.
`RolloutChunk.next_offset` is the offset after the bytes returned (with `utf-8`, characters are not
bytes); a chunk never ends inside a UTF-8 character, and always advances unless `eof`: a `limit`
smaller than the character at `offset` returns those bytes as `base64` instead of an empty chunk,
and an `offset` inside a character of text returns just the rest of that character (1-3 bytes) as
`base64`, so the next chunk starts on a character boundary and is `utf-8` again (also when the
`limit` ends inside the character that follows). `RolloutChunk.digest` is the member's digest, so a
client that read every chunk can check the bytes (`nacra rollout read --all`/`--out` does, and exits
1 without writing on a mismatch). `rollout_list(trial, prefix, offset=0, limit=None, attempt=None)`
pages through the index (`limits.rollout_list_max` entries at most per call). A page is a plain list
without a total: continue with `offset` + the page's length until a page comes back empty (a page
shorter than `limit` is the last one only when `limit` is at most `limits.rollout_list_max`).
`rollout_list` and `rollout_read` (and MCP `rollout_search`) read the bundle of `attempt` (HTTP
`?attempt=`, MCP `attempt`, CLI `--attempt`), by default `Trial.latest_bundle`: the committed bundle,
else the bundle of the newest ended attempt that has one (a failed or requeued trial keeps its
bundles only in `history`); `RolloutChunk.attempt` names the attempt read. When that attempt has no
bundle because its worker released it with the logs withheld (a scrub finding) or not kept, as its
worker recorded in `AttemptRecord.logs` (never decided from the release detail's text, which an
adapter or trial can write), the `not_found` (`kind: bundle`) says so, with `reason: logs_withheld`
or `logs_not_kept`, `attempt`, and the worker's note from the attempt's release detail, when there
is one, quoted as untrusted trial text; its `fix` points
at `nacra trials get <trial>` (and, for withheld logs, the host whose worker quarantine directory
keeps them). With no `attempt` given and no bundle to default to, the newest ended attempt's note is
used.

**Read verification**: the reader loads a committed trial's `index.json` only if it matches the
trial's `bundle.index_digest` (else `conflict`, `reason: index_mismatch`), so an edited index never
maps a path to other bytes. A read that returns a whole member is checked against the member digest
(`member_mismatch`, or `cas_mismatch` for a CAS blob); partial range reads are not (inline frames
still carry zstd checksums: a frame that fails its checksum, is short or does not match the seek
table is `conflict` with `reason: frame_corrupt`, recorded as `store.corrupt` of the trial, `what:
bundle frame`). CAS blobs are at least `cas_threshold` (1 MiB) and a read returns at most
`limits.rollout_read_max_bytes` (64 KiB), so under the default limits the server never checks a CAS
blob on read; a client that reads every chunk does (`nacra rollout read --all`/`--out`), and its
error names the trial, the path, the digest and `nacra store verify --trial <trial> --deep`. A read
that proves an object corrupt records `store.corrupt` (once per open issue), and its error's `fix`
names the verify that re-checks it: `nacra store verify --trial <trial> --deep` for a corrupt frame
or member (`frame_corrupt`, `member_mismatch`: only a deep pass decompresses the bundle), `nacra
store verify --trial <trial>` for an index or CAS blob mismatch. So does a read that finds an object of a committed
trial's bundle (its index, bundle, result or a CAS blob) gone from the store: it is `not_found`
with `reason: missing`, a message that says the object was verified at commit, and a
`store.corrupt` (`what: bundle`, `error: missing: ...`); a path the index does not list stays a plain
`not_found`. A CAS blob that is gone is the blob's issue, as in `store verify`: one `store.corrupt`
per blob whichever trial or check finds it (subject: the blob, `what: CAS blob`, `reason:
cas_missing`, the trials whose committed or earlier-attempt bundles reference it; a read of another
of those trials counts in it), closed by the commit or the release that uploads the blob again. When a verification moved the blob to
quarantine, the read's message says since when (as `cas_missing` does), `quarantined` names the
copy, and the `fix` says that a commit of a trial that produces the same file uploads it again,
with no advice about backups. Decompressed frames are cached (64 MiB LRU), so many small reads of one frame fetch and
decompress it once. The cache charges every entry its bytes plus 256 bytes of bookkeeping, so its
64 MiB bound holds whatever the frame size. A read that misses the cache decompresses the frames
it needs whole when the cache can keep them (a frame other than a bundle's last is `frame_size`
bytes, so a short read across a frame boundary holds up to two frames: 32 MiB at the 16 MiB maximum),
and a frame the cache cannot keep is streamed with only the requested bytes kept (it is still
decompressed to its end, so its size and checksum are checked). Before decompressing, a read
reserves those bytes in a per-process budget (the frame cache's size, at least two 16 MiB frames),
so concurrent reads of large frames queue instead of stacking their memory: decompressed frames in
flight stay within that budget, besides the cache itself. A read waiting for that budget holds its
thread, so nacrad runs the `/v1` bundle reads (`rollout_read`, `rollout_list`, `store_verify`:
`nacra.control.app.READ_ROUTES`) in a pool of their own, 32 threads by default
(`create_app(read_threads=...)`); more reads wait without a thread, and heartbeats, lease polls and
commits keep the request pool (256 threads). The MCP server does the same: its `rollout_read` and
`rollout_search` tools run on a thread limiter of their own (32 by default,
`build_server(read_threads=...)`), so they never hold the threads the other MCP tools run on. A partial read of a CAS blob that continues an earlier read of it (starts
where one of the last reads of that blob ended, or up to 3 bytes before: a `utf-8` chunk leaves
the character its byte cap cut for the next one, so a client's next offset can be that much before
the end of the bytes the server read) fetches the aligned 4 MiB window (or windows)
around it into the same LRU (read-ahead, within its 64 MiB), so a client that reads a large member
in `limits.rollout_read_max_bytes` chunks pays one backend request per 4 MiB, not one per 64 KiB
chunk (on an S3 tier a request costs tens of milliseconds: a 128 MiB member took about 2.5 minutes
chunk by chunk). Any other partial read (the first of a blob, a peek at its tail, a read elsewhere
in it) fetches only the bytes it asks for and caches nothing, unless the windows it needs are
already cached, so peeking into many large blobs neither transfers whole windows nor evicts the
frames other reads use. Read-ahead degrades to exact reads when windows would not survive until
they are read: at most half the windows the cache holds are read ahead at once (7 at the default
64 MiB; a pass keeps its slot while it reads, gives it up at the end of the blob or after 10 s
without a read), other passes read exact ranges meanwhile, and a pass whose read-ahead window was
evicted before it read it reads exact ranges for the next 8 MiB. So many concurrent streams cost
about the bytes they ask for (four 64 KiB streams over a cache of two windows fetched 31-50 times
that before). A verification that re-hashes a CAS blob (a commit that relies on it, `store
verify --trial` or `--deep`) drops the windows cached of it, whether it passes or fails, so once it
passes reads return the bytes the store holds, not windows cached of a corrupt copy before the
repair. A read of a whole member fetches just that member. `nacra rollout read
--all`/`--out` asks for as many bytes per request as the server allows (8 MiB, capped at
`limits.rollout_read_max_bytes`), so raising that limit also means fewer HTTP requests; a plain
`rollout read` asks for 64 KiB, and `--limit` sets the size.

**`nacra store verify [--campaign C | --trial T] [--deep]`** (owners; `POST /v1/store/verify`, paged
by trial id with `after`/`next_after`): re-verifies every stored bundle as at commit, the committed
bundle of a trial and the bundle of each earlier attempt in its `history` (a release bundle, the
bundle of an attempt that was requeued), so a full pass also visits failed, queued and running trials
that have one and a trial passes only when all of its bundles do. Every failing bundle of a trial
is listed in one pass (up to 20 per trial; `checked` counts trials, so `failed` may hold several
entries of one trial); the check of one bundle stops at its first failing object. A failure of an
earlier attempt's bundle names the attempt and the object that failed: `the bundle of attempt <n>
(<key>): ...`, where `<key>` is that object's key (`.../a<n>/index.json`, `.../result.json`,
`.../trajectory.json`, a CAS blob's) when the error names one, else the bundle's (`--deep`
also decompresses it and re-hashes every member, and re-hashes CAS blobs even when the store reports
them unchanged since their last check; `--trial` re-hashes that trial's CAS blobs too, without
`--deep`), records each failure as `store.corrupt` (subject:
the trial, or the CAS blob) and closes open issues that now pass with `store.repaired`. A plain pass
re-hashes a bundle against the digest its worker committed, so it cannot see a corrupt frame or a
member that does not match the index in a bundle its worker built that way: an open trial issue
about a frame or a member (found by a read, `what: bundle frame` or `bundle member`, or by a deep
pass, `reason: frame_corrupt` or `member_mismatch`) is closed only by a deep pass. A trial keeps
one open issue: when several of its bundles fail, the issue records a failure only a deep pass
re-checks if there is one, and such a failure found later replaces an open issue a plain pass
re-checks (a `store.corrupt` event after the first), so a plain pass that sees the other
failures fixed does not close it. `--trial` of such
a trial runs the deep check by itself (the report says `deep: true`), and a pass over many trials
without `--deep` keeps the issue open and lists the trial among the failures with `reason:
needs_deep` (its error names `nacra store verify --trial <trial> --deep`); the trial's CAS blobs
are still checked and their issues closed when they pass. A shared CAS
blob is one issue whichever trials find it: once it is quarantined (or found missing), the other
trials that reference it fail with `cas_missing`, whose message says since when the blob is in
quarantine (the time in its quarantine copy's name, which `brief`'s store item names too), and are counted in that blob's issue instead of opening their own. An object of a
committed trial that is gone from the store (the bundle, index or result was verified at commit, so
it was lost since: a store restored empty, a bucket recreated) fails with `missing`, "was committed
but is missing from the store", rather than `mismatch` and "was not uploaded"; so does an object of
an earlier attempt's bundle in `history`. A changed object is worded as a stored one: the committed
bundle's "no longer matches the digest committed for this trial", an earlier attempt's "no longer
matches the digest recorded for attempt <n> of this trial", never the commit-time "uploaded ...
does not match its digest". A verification stats
each object once (size and change stamp in one metadata request) and reads the seek table from the
bundle bytes it just hashed. A commit that uploads
the blob again closes it, and so does a release whose bundle uploads it again (the release verifies
its bundle as a commit does); a trial issue about one blob (`data.blob`) closes when that blob passes. The
open issues are read and `store.corrupt` / `store.repaired` appended in one transaction, so concurrent
finders or repairers record one event. It exits 1
when anything failed. A deep pass also lists, in `unreferenced` (at most 1000; the CLI prints how
many and the first five), the entries under `bundles/<trial>/` that no commit or attempt record
references: an attempt directory `bundles/<trial>/a<n>/` whose objects were uploaded but whose
commit or release never arrived, and any other name there (`a01/`, `a0/`, a stray directory, listed
with a trailing `/`, or a loose object, listed by its key). A deep pass visits every trial it would
verify plus every terminal trial and every trial past its first attempt, also those with no bundle
at all (a failed or cancelled trial whose only upload never committed; such a trial is not counted
in `checked`), and `--trial <t> --deep` always looks under that trial. While a trial is not terminal
the canonical directories of its current and later attempts are left out: they may still commit.
They are not failures and nothing removes them yet: a store GC is deferred. Corrupt CAS blobs are moved
to `quarantine/` as at commit. Its help says that a
plain verify does not re-hash CAS blobs whose size and modification time are unchanged, and the
`store` attention item of `brief` names the check that does: `nacra store verify --trial <a trial
that references it>` (or `--deep`), and for a frame or member issue `nacra store verify --trial
<trial> --deep` (the item's quoted error is cut so that the command is never cut). For a CAS blob
that is in quarantine (moved there by a verification), a verify can only fail `cas_missing` until
the blob is back, so the item says instead since when it is in quarantine, where the corrupt copy
is (`quarantine/<key>.<ULID>`), and the repair: a trial of the same task that produces the file
uploads it again when it commits, or the object is restored in place from a backup, after which
`nacra store verify --trial <trial>` closes the issue.

**Tiers**: `config.yaml` lists tiers in order. New objects go to the first `role: hot` tier (the
write tier); reads try it first and then the other `hot` and `warm` tiers in order, so bundles
written before you change the hot tier stay readable as long as the old tier stays listed (to move
the hot tier: add the new tier first, keep the old one after it as `role: warm`; copy objects across
with your backend's tools if you want to retire it). Cold tiers are never read object by object. A
read (`get`, `get_range`, `exists`, `size`, `fingerprint`) goes on to the next tier when a tier says
`not_found` or is `unavailable`, so a hot-tier outage keeps bundles on healthy warm tiers readable.
It is `not_found` (`exists` false) only when every tier said so; when no tier that answered has the
object and some tier did not answer, it is that tier's `unavailable`. A tier whose failed call stalled
(at least half its `timeout_s`, or 1 s) is skipped by reads until it answers again: reads ask the
other tiers first, so reads of objects on a healthy tier never wait on it, however long the outage.
A skipped tier is still asked when no other tier has the object (the write tier holds every new
object; a single tier has no stand-in), by one read at a time: reads that find that try in flight
get `unavailable` at once (its message names the key they asked for and when the tier stalled; the
stall's own error is its `cause`), any answer (the object, or `not_found`) ends the skip, so a tier
that recovered is read in order again at once, and another stall keeps it skipped. An outage costs
one timeout per try of the skipped tier, never one per read. A ranged read that runs past the end of
an object is clamped and read again; after a timeout it is not, so every read is bounded by one
`timeout_s`. Writes always go to the write tier. A quarantine move happens on the tier that holds
the object, found the way a read finds it (skips included), and a bundle verification looks for the
optional `trajectory.json` only on the tier that holds the bundle (an attempt's objects are uploaded
together), so a warm-tier bundle verifies and its corrupt CAS blob is quarantined while the hot tier
is skipped.
Each tier is opened and probed when nacrad starts (failures are logged; only the write tier must open),
and `nacra store tiers` (`GET /v1/store/tiers`, owners) lists `{name, scheme, role, hot, ok, error}`
after a fresh probe (options are never returned): a stat of a probe key, which says nothing of
writes, so a tier that answers it but whose last write failed is not ok either (`error: answers
reads, but its last write failed: ... (fix: ...)`) until a write works again.

The scrubber also scans inside gzip, bz2, xz, zstd and zip members; a file too large to expand or
unreadable is a finding (`scan:expand-limit`, `scan:unreadable`), so the trial is quarantined rather
than guessed clean. Rules: `canary:<canary>:raw|json|base64|hex|case|utf16|utf32|pct`, where `<canary>` names the
injected value (`account:<account>:<source>` such as `account:my-key:env`, with `:<n>` when one
credential yields several values; `worker:api-token` for the worker's own token), `regex:<name>`, `scan:expand-limit` and `scan:unreadable`. PEM keys and JWTs
are opt-in (`worker.scrub.patterns: extended`). Cold tiers (gdrive, dropbox, onedrive, sftp) are accepted only with
`role: cold`; writing to them is not built in v0.1. A tier option `<opt>_env: VAR` reads the value
from that environment variable; credential-looking literal options are refused.

**Catalog**: Parquet under `<home>/catalog`, DuckDB views `trials`, `attempts`, `grades`, `verdicts`,
`files` (`grades` holds the adapter's raw grade per attempt as `outcome_reward`, never mistaken for
the reward of an audited verdict, which for GENUINE_* is that same raw reward kept under the
audited verdict, flagged by `trials.contradicts_outcome` and `verdicts.contradicts_outcome` when the
verdict overturns the grade; `at` is a DuckDB keyword, so write `verdicts."at"`):

- `trials`: trial_id, campaign, arm, task, task_version, dep_key, kind, idx, attempt, state, verdict,
  reward, outcome_status, passed, class_kind, class_reason, host, account, model, harness_kind,
  harness_version, agent, launched_by_user, launched_by_session, created_at, committed_at,
  duration_s, bundle_digest, bundle_size, trajectory_format and trajectory_format_version (the
  adapter's tag of the bundle's trajectory, NULL without one), policy_version and policy_seq (the
  arm's `policy_version` when the trial's last attempt was leased and its ordinal on the arm, NULL
  without one; versions behind the one a trainer names:
  `(SELECT max(policy_seq) FROM trials WHERE arm = 'a' AND policy_version = 'step-300') - policy_seq`), outcome_warnings (JSON list text, NULL when none; parts
  written before a column existed read NULL for it), contradicts_outcome (the current verdict is a
  GENUINE_* that overturns the outcome's `passed`, so `reward` is the adapter's raw reward under a
  verdict that says the opposite; audited training data is
  `SELECT ... FROM trials WHERE verdict LIKE 'GENUINE%' AND NOT contradicts_outcome`, and
  `IS NOT TRUE` also keeps rows ingested before the column existed). `committed_at` is the time of the trial's first
  `trial.committed` (`Trial.committed_at`), NULL while the trial is not committed; a later
  ratification or `STALE` mark does not move it, in live rows or after a rebuild. `state` (like
  every column) is the trial's state at its last ingest: when its campaign is applied (`queued`),
  when an attempt ends (requeued, `committed`, `failed`, `quarantined`), when it is cancelled or
  retried and when its verdict changes. Lease, start and upload are not ingested (they would
  multiply catalog writes), so a leased, running or uploading trial reads `queued` until its
  attempt ends; to wait for trials, use `trial_list` (`nacra trials list`) or `events_wait`, not
  the catalog
- `attempts`: trial_id, attempt, host, reason, class_kind, class_reason, bundle_digest, ended_at
- `verdicts`: trial_id, verdict, previous, reason, reward, proposed_by_user, proposed_by_session,
  ratified_by_user, confirm_policy, decision, at, contradicts_outcome, kind: one row per verdict
  record, proposals included. `kind` is `proposal` (`ratified_by_user` NULL: an outcome-derived or
  agent proposal, not an audited verdict, though it carries the proposed reward) or `ratified` (by a
  human, or by the system for a confirm policy, `confirm_policy` set). A ratified record stays in the
  history when a later one overturns it (`VOID`, `STALE`): a trial's current audited verdict and
  reward are `trials.verdict` and `trials.reward`, so select training data from `trials` (or join
  it), not from `verdicts where verdict like 'GENUINE%'`. `contradicts_outcome` is true when a
  GENUINE_* verdict overturns the outcome's `passed`; `reward`, here and in `trials.reward`, is still
  the adapter's raw reward, so filter on the flag before averaging (`trials.contradicts_outcome` is
  the flag of each trial's current verdict; NULL in parts written before the column existed)
- `files`: trial_id, attempt, path, size, digest, storage: one row per member of every bundle a
  trial has, the committed one and those of ended attempts (a failed trial's, and each attempt a
  requeue ended with a bundle); `rollout_read` serves the latest one by default (`attempt` picks
  another)

The views show each row's current revision. The Parquet parts under `catalog/<table>/` are not an
export format: every ingest of a trial appends a new revision of its rows (a hidden `_rev` column
orders them), and parts are merged only once a table has more than 64, so reading the parts directly
returns duplicate and stale rows (a trial ingested again when it turned `STALE` is there with its old
`GENUINE_PASS` verdict and reward too). Export with `nacra query` (or `Catalog.query`) over the
views. A reader of the raw parts must deduplicate them as the views do: keep the newest revision per
key (`qualify row_number() over (partition by <key> order by _rev desc) = 1`; the key is trial_id
for `trials`, (trial_id, attempt) for `attempts` and `grades`, (trial_id, attempt, path) for `files`
and the hidden `_record` digest for `verdicts`, whose rows are records written once, or twice when a
start-up backfill repeats one), and take `trials.committed_at` as the earliest non-NULL
`committed_at` over the trial's revisions.

**Following verified rollouts** (`nacra rollout follow`, `nacra.control.rollouts.follow_rollouts`):
for a trainer that consumes rollouts as they are verified instead of exporting in batches. It
long-polls `events_wait` for the events that carry verdict records (the same records a catalog
rebuild reads) and prints one JSON object per line: `{"seq", "change": "rollout", "trial",
"campaign", "verdict", "reward", "contradicts_outcome", "arm", "task", "task_version", "kind",
"index", "model", "attempt", "policy_version"?, "policy_seq"?, "bundle": {key, digest, size}?,
"trajectory_format"?, "trajectory_format_version"?}` when a trial's verdict is ratified `GENUINE_*`
(a proposal never counts), and `{"seq", "change": "retract", "trial", "campaign", "verdict"}` when
a trial that counted no longer does (a ratified verdict without a reward, such as `VOID` or
`STALE`; a `GENUINE_PASS` audited to `GENUINE_FAIL`, or back, is a retract then a rollout). `seq`
is the event that caused the change. `--after-seq N` resumes after the last change handled: the
earlier events are replayed without output, so a trial emitted before `N` is still retracted. A
consumer that stores the `seq` with what it did never handles a change twice. `--campaign` keeps
other campaigns' trials out; `--until-idle` returns once caught up. Any role that may call
`events_wait` and `trial_get` may follow.

`Catalog.query` accepts a single read-only `SELECT`/`WITH` statement (`DESCRIBE <view>` lists a
view's columns and types: `nacra query "describe trials"`); row cap 2000, time cap 10 s, and the
query database's DuckDB `memory_limit`, which concurrent queries share, is `limits.query_memory_limit`
(default `1GB`; a size with a unit, `512MiB`, or a percentage of the host's memory). A SQL error is
`invalid` with a `fix` that names the views and the `DESCRIBE` form. Opening the catalog writes
`max_parts` + 1 (65) probe parts of `trials` and of `files` (their real schemas: a table at its
most fragmented, just before the background compactor merges it; `trials` parts of 64 rows and
`files` parts of 2000 rows, a row per bundle member, or as many as the table's typical part holds
when that is more: the median of its parts but the largest, at most 20000 rows) into a
directory of its own under the catalog directory, runs a count, the export above and a join over
them and one compaction's merge of each table's parts under that limit, removes the probe and
refuses a limit DuckDB cannot run them under (`invalid`, field `limits.query_memory_limit`, with a
fix: raise it, and the message names the part sizes probed; with DuckDB 2.0 that is anything under
about 100MB for a fresh catalog), so nacrad does not start with a
catalog that answers no query or cannot be compacted (the limit must cover a compaction of
`max_parts` parts per table: a probe of one part per table accepted 12MB, under which a live catalog
of 11-18 parts per table could neither join nor compact, and 64-row parts accepted 22MB, under
which a `files` table of 1500-row parts could not). The probe checks a lower bound: an accepted limit
covers `max_parts` parts of the probed size, and a catalog that later holds larger parts (bundles of
more files) or a larger merged part may need more; a compaction that then fails is reported
(`catalog` item in `brief` and `/healthz`, with the limit), and the next start probes with the larger
parts; a value DuckDB does not read
as a memory limit at all is `invalid` as such, not as too small. (When the probe parts cannot be
written, a full disk, it runs over empty views instead and nacrad still starts.) The check runs
once per process for each limit that passed. One probe runs at a time: it holds an exclusive `flock`
on `.probe.lock` in the catalog directory, and with it held first removes every `.probe-*` directory
there, which a process killed mid-probe left (out of memory, `kill -9`, a power loss); a lock that
cannot be taken (a read-only directory, no `flock`) is logged and the probe runs without it. A query that needs more memory than the limit (a
larger catalog) is `unavailable` (`component: catalog`, `reason: memory_limit`, `memory_limit`,
`concurrent_queries`), not `invalid`, with a fix that says to narrow the query or retry and names
`limits.query_memory_limit`. So is the start-up check's read of every trial id (`reason:
memory_limit`, fix: raise the limit and start nacrad again; a rebuild does not help): nacrad then
logs that error, queues no missing trial, and `brief` shows a `catalog` item with the error and its
fix until a later check or a `nacra catalog rebuild` succeeds (any other failure of that check
shows the same item with the rebuild as its fix).
A query stopped at the time cap is `unavailable` (`component: catalog`, `reason: timeout`), not
`invalid`: the same query may finish when it runs alone, since concurrent queries share the
catalog's DuckDB threads and memory, so the error says how many other queries ran at the same time
as it at most (`concurrent_queries`: the most at once during its run, those that ended before it
was stopped included) and its `fix` says to narrow the query or retry.
A part whose Parquet footer cannot be read is moved to `catalog/_bad/<table>/` and logged; the
other parts stay queryable and `brief` shows a `catalog` attention item. `trials` holds every trial
the control plane knows, queued ones included (they are ingested when the campaign is applied).
`trials.passed` and `grades.passed` are the adapter's raw reading of the attempt, recorded even when
the trial's verdict is `VOID` or `INFRA`; count passes and failures with `verdict`. At start nacrad
queues every trial the catalog lacks, with the verdict records the event log holds for it, and the
verdict records of every trial that has records in the log but no `verdicts` row (only the `verdicts`
parts were lost): every committed trial, and every failed or quarantined trial whose end carried a
verdict (its INFRA proposal, or a ratified verdict), so the catalog matches a rebuild. **`nacra
catalog rebuild`** (owners; `POST /v1/catalog/rebuild`) writes the whole catalog again from the trial
projection (with the index of every bundle a trial has, as the live `files` view lists them, each
read from the store rather than from nacrad's index cache, so a bundle lost since it was last read
is skipped as it is after a restart) and the verdict records in the event log, into a staging directory that is swapped in at once, drops
`_bad/`, and records `catalog.rebuilt`. Queries keep working during a rebuild; catalog
rows that mutations queue meanwhile stay queued and are written by the sweeper afterwards. Bundle
indexes are read 8 at a time; a missing or invalid index (`not_found`, `conflict`) puts its trial in
without that attempt's `files` rows (counted per index in `skipped_indexes`), while a store that
does not answer (`unavailable`: an outage or a tier timeout) stops the rebuild before the swap: the old catalog stays and the error
names the tier, so a rebuild during an outage never drops the `files` of healthy bundles.
Queries run on cursors of one in-memory DuckDB database that is sandboxed once (file access limited
to the catalog directory, settings locked) and reused; a table's view is re-created only when its
part files changed (a write or a compaction), and concurrent queries share its memory limit
(`limits.query_memory_limit`, 1GB) and threads. `ParquetCatalog.close()` (called by `ControlPlane.close()`) drops it and stops the
compactor. Writes append one part per table and take no reader lock. Once a table has more than
`max_parts` (64) parts, a background thread merges its parts into one while queries keep running;
queries that start after the merge read the merged part instead of its inputs, and the inputs are
deleted once the queries that started before have finished. So a compaction never makes a query
wait, however long another query runs, and a stream of overlapping queries cannot starve it. A
compaction that fails (a merge that needs more memory than `limits.query_memory_limit`, as a catalog
grows) leaves the parts in place, is logged and is tried again at the next crowded write; until the
table compacts (or no longer needs to: a `nacra catalog rebuild`), `brief` shows a `catalog` item
(the tables and their parts, the error, since when, and a fix naming `limits.query_memory_limit` for
an out-of-memory merge) and `GET /healthz` a `catalog` entry (`{ok: false, tables, error, since,
last, failures, max_parts, memory_limit, fix}`, Unix times; `{ok: true}` otherwise; no I/O is done
for it, and it does not make `/healthz` answer 503), since meanwhile parts pile up past `max_parts`
and every query reads them all.

## 9. mcp + cli

**MCP server**: official MCP Python SDK 2.x (`from mcp.server.mcpserver import MCPServer`; FastMCP
was renamed in 2.0). Served at `/mcp` (streamable HTTP, bearer token) inside nacrad and over stdio
by `nacra mcp` (a shim that talks to the HTTP API with `NACRA_URL` and the agent's sub-token from
`NACRA_TOKEN` or `--token-file`, never from `client.token_file`, which usually holds the human's
own token; without either it exits 1). At its first tool call the shim asks `whoami` whether the token
is an agent sub-token and refuses any other token (`policy_denied`, rule `core.mcp.sub_token`, with a
`fix`) unless it was started with `--allow-human-token`, which only warns on stderr. Tools are exactly
`nacra.core.api.MCP_TOOLS`, and `tools/list` shows each caller those its role may call: the roles
of each tool's operation in the route table (`nacra.mcp.server.tools_for_role`; `rollout_search` is
`rollout_read`'s), with the role from the provider's `whoami` (on `/mcp` the token is authenticated
once per HTTP request, and that request's role check and tool call reuse it), so a controller sub-token is not
offered the workspace tools, nor a builder the campaign tools; when the role cannot be read (the
stdio shim while nacrad is down) every tool is listed. A call of a tool the caller's role may not
call is refused first, before its arguments are looked at (unknown names, schema errors, a campaign
spec's parse), as `/v1` gates a route before reading its body: `forbidden`, `role 'worker' may not call
rollout_search` (the tool's name, not its operation's), with the role gate's `required` and `fix`.
When the role cannot be read the call goes on and the control plane gates it. A call is still checked
by the control plane, whatever the list showed; annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`) are set
from that table; outputs are structured; errors (argument schema errors included: `invalid` with
`errors: [{loc, msg}]`, never the argument values) are tool errors whose structured content is the
error wire form. An argument a tool does not take is refused before anything runs, never ignored
(`invalid`, `errors: [{loc: <name>, msg: "unexpected argument", did_you_mean}]`, `allowed`, and a
`fix` listing the tool's arguments), so a misspelled `campaign` cannot widen a read or file a note
outside the campaign; every input schema says `additionalProperties: false`.

| Tool | Arguments | Result |
|---|---|---|
| `brief` | `scope="all"`, `budget_tokens=2000` | `Brief` (attention items that quote trial or principal text carry `untrusted: true`) |
| `events_wait` | `since_seq`, `kinds=[]`, `timeout_s=30` (<= 55), `limit=50` (<= 500), `compact=false` (true: each event keeps only its small data fields, about 1 KiB, gives `principal` as its label and leaves out `prev_hash` and `hash`; a `trial.committed` also leaves out `bundle` and `bundle_digest`, `nacra.mcp.shaping.COMPACT_DROPPED`), `linger_s=0.5` (<= 2; 0 answers at once) | `EventPageView` (events with `untrusted: true` where their data holds text a trial, a worker or a principal wrote; `truncated: true` and a `hint` when the result cap ended the page early) |
| `task_list` | `labels=None` | `{tasks: [Task], truncated}` |
| `task_get` | `task`, `version=None`, `kind=None`, `stale_only=false` (both narrow `evidence`) | `TaskView` (a decision another principal proposed carries `untrusted: true`) |
| `policy_list` | | `{policies: [PolicyView], truncated}` (`untrusted: true` on every policy the calling session did not write last, a human owner's and the system's included, and on one with no recorded writer: for an MCP-only agent, which cannot put policies, that is every policy; `updated_by` names the writer) |
| `trial_list` | `campaign`, `state`, `verdict` (all optional), `limit=100` (<= 2000; a page holds at most `limits.trial_page_max`, follow `next_after`), `after=None` | `{trials: [TrialRow], truncated, next_after}` |
| `explain_placement` | `trial=None` or `task`, `arm=None`, `campaign=None` | `PlacementExplanation` (`untrusted: true` on each host whose reasons quote a placement policy's fix, with its writer, or its error, and on the result when any host has it) |
| `results_query` | `sql` (one `SELECT`, `WITH` or `DESCRIBE <view>`), `max_rows=None` | `QueryResult` (always `untrusted: true`; `hint` says how to page when `truncated`) |
| `rollout_read` | `trial`, `path`, `offset=0`, `limit=65536`, `attempt=null` (default: `Trial.latest_bundle`) | `RolloutChunk` (`untrusted: true`, `attempt`) |
| `rollout_search` | `trial`, `path`, `pattern` (literal), `ignore_case=false` (ASCII letters only), `offset=0`, `max_matches=50`, `line_base=1`, `attempt=null` | `RolloutMatches` (`untrusted: true`, `attempt`) |
| `controller_acquire` | `campaign`, `op_id` | `Mutation[Lease]` |
| `controller_release` | `campaign`, `lease_id`, `op_id` | `Mutation[None]` |
| `workspace_open` | `task`, `op_id` | `Mutation[Workspace]` |
| `workspace_commit` | `workspace`, `message`, `if_base`, `op_id` | `Mutation[WorkspaceCommit]` |
| `workspace_rebase` | `workspace`, `op_id` | `Mutation[WorkspaceRebase]` |
| `workspace_close` | `workspace`, `op_id` | `Mutation[None]` |
| `campaign_apply` | `spec` (object or YAML text; optional with `plan_id`), `dry_run=true`, `plan_id=None`, `op_id` | `Mutation[PlanView]` |
| `trial_cancel` | `ids`, `reason`, `op_id` | `Mutation[list[str]]` |
| `trial_retry` | `ids`, `reason`, `quarantined=false`, `op_id` | `Mutation[list[str]]` (the ids requeued; skipped ones in `warnings`) |
| `verdict_propose` | `trial`, `verdict`, `reason`, `evidence=[]`, `decision=None`, `supersedes=None`, `op_id` | `Mutation[VerdictRecord]` |
| `decision_propose` | `text`, `scope="global"`, `links=[]`, `supersedes=None`, `op_id` | `Mutation[Decision]` |
| `journal_append` | `text`, `kind="note"` or `"checkpoint"`, `campaign=None`, `op_id` | `Mutation[JournalNote]` |

`QueryResult` is always `untrusted: true` (over `/v1` too; owner decision pending, safe default): every
catalog view can hold text trials and principals wrote (outcome errors and metrics, attempt and
verdict reasons, bundle paths). `PolicyView` and `TaskView`'s decisions (`DecisionView`) are a
`Policy` and a `Decision` with `untrusted: true` (left out when false) unless the caller itself
wrote them: the same user and the same agent session (`nacra.mcp.views.written_by`), so another
session of the caller's user counts as another principal. Task labels (`task_list`'s `Task.labels`,
`task_get`'s task and version labels) are not marked: whoever commits a task writes them in its
`task.toml` `[metadata]`, and rule 9 and AGENTS.md item 9 name them as such text. Rule 9 of the
server instructions names all these sources, AGENTS.md item 9 too.

`EventPageView`, `TrialRow`, `PlanView`, `TaskView` and `RolloutMatches` are the compact views of
`nacra.mcp.views`: an `EventPage` whose events (`EventView`) carry `untrusted: true` unless their
kind is in `nacra.mcp.shaping.TRUSTED_EVENT_KINDS` (kinds whose data the control plane writes from
ids, numbers, enums, times, names and principal labels only, such as `trial.leased`,
`controller.acquired` or `host.offline`; any other kind, one added later too, is marked: a committed
outcome's error, metrics and extra keys, phase messages, reasons, notes, decisions, work items,
verdict reasons and evidence, commit messages, specs and labels are text a trial, a worker or a
principal wrote, which the server instructions (rule 9) tell agents never to follow); a
trial's id, campaign, arm, task, kind, index, state, verdict, reward, attempt and host, and
`outcome_warnings` (their number, left out when 0); a `Plan` whose
`create` and `cancel` list at most 100 entries, with complete `create_total`, `cancel_total` and
`create_by_arm` (and `lists_truncated`); a `TaskDetail` fitted to the result cap, `stale` first, then
`decisions`, then as much `evidence` as fits, with `stale_total`, `stale_truncated`,
`decisions_truncated`, `truncated` and a `hint` naming where the rest is; every match of the pattern
in one bundle member, several on one line included and non-overlapping (`line`, the match's own byte
`offset`, the text around it: up to 120 bytes on each side, marked `…` on each side where the line
goes on; a line longer than 1 MiB is searched in pieces that overlap by the pattern's length plus
240 bytes, so a match across two pieces is found once, and with its whole context) and the `attempt` whose
bundle was searched (every read of one search stays on it), with `complete` (true only when the
search reached the end of the member), and `next_offset` and `next_line` to continue
(`offset=next_offset, line_base=next_line`: `line` is the file's line number when `line_base` is the
number of the line at `offset`; after `max_matches` the next call starts at the first match not
reported, or at the start of its line when no reported match precedes it there). A search at an
`offset` inside a line reports only matches that start at `offset` or later, but reads up to 120
bytes before it for their left context, marked `…` where the line goes on before.

Never exposed over MCP: `decision_ratify`, `verdict_ratify`, `plan_approve`, `pause`/`resume`,
`account_put`, `task_import`, `policy_put`, token and user management; work items (`work_create`,
`work_claim`, `work_complete`) are HTTP-only in v0.1. The MCP tool list is a convenience surface, not
the security boundary: an agent's sub-token reaches every `/v1` route its role allows. The boundary
is the role table (`ROUTES[].roles`) plus the human-only checks the control plane applies on every
route: `verdict_ratify`, `decision_ratify`, `plan_approve`, `pause`, `resume`, `account_put`,
`user_create`, `token_create`, `task_import`, `policy_sync` (`HUMAN_ONLY`), `policy_put` on the hooks
in `control.human_only_policy_hooks`, `token_revoke` of any token but the caller's own (and
`force`), and `token_list` beyond the caller's own token. An agent session meets the human-only
check before the role gate (`nacra.control.auth.check_gate`), so on a `HUMAN_ONLY` route it gets
`core.principal.human_only` whatever its role, with the CLI command its user runs
(`HUMAN_ONLY_CLI`), never advice to mint a sub-token with another role. No tool returns a secret. `campaign_apply`
with a `command` harness does run that program (and the task's code) on workers that allow it
(`worker.command_allow`); approval policies can require a human for it (`plan.harnesses`). The
caller's own token is redacted from every output, `brief` is trimmed to `budget_tokens`, and the row
and 64 KiB caps are applied again to what the server returns.

Bounds: every result's compact JSON stays under `limits.mcp_result_max_bytes` (256 KiB; the response
carries it twice, as text and as structured content, as the MCP specification recommends). The text
content writes the unsafe characters listed under the CLI below (control characters, C1 controls,
bidirectional controls, lone surrogates, stray tag characters) as `\uXXXX` escapes, as `--json`
does, so a client that shows the text shows what other principals wrote or a trial printed as
escapes, never raw; the JSON values, and the structured content, are the same, and the cap counts
the escaped text.
An event
larger than `limits.mcp_event_max_bytes` (16 KiB) keeps its small data fields and names the others
under `data._omitted: {keys, bytes}` (a committed trial's `outcome` is cut to `status`, `passed` and
`reward`, and its verdict `record` to `verdict` and `reward`, rather than left out, and named there
too; room for these summaries is held back before any other field is kept); an `events_wait` page
ends before the cap (`next_seq` is then the last event returned, and the page carries `truncated:
true` and a `hint` to call again from `next_seq`, so a page with fewer than `limit` events is not
taken for caught up); `results_query` cuts rows by bytes (`truncated`, and a `hint`: ORDER BY a
key with LIMIT/OFFSET, or a narrower WHERE); list tools return
`truncated` (`trial_list` pages on with `after=next_after`: `trial_list(after=<trial id>)` continues
in creation order, over HTTP and in `nacra trials list --after` too); `rollout_read` returns fewer
bytes than `limit` when that is what fits the cap (as base64, or as text that JSON escapes), with
`eof=false` and `next_offset` where it stopped; a result that still does not fit is an `invalid` error
with a `fix`. A request body over `limits.request_max_bytes` (4 MiB by default, the same setting
that bounds `/v1`; `MCP_REQUEST_MAX_BYTES`, the SDK's own default, only for an endpoint built
without limits) gets an `invalid` error naming the limit (`max_bytes`) and the setting, as a tool
error for `tools/call` (a JSON-RPC error with the wire form as `data` for other methods, a 413 when
the body's JSON-RPC id cannot be read), instead of the SDK's opaque refusal. A body that stops
coming (no bytes for `limits.request_body_timeout_s`, or not complete after
`limits.request_body_total_s`) is answered the same way with the `timeout` wire form (`limit`,
`received`; 408 when no JSON-RPC id can be read) and `Connection: close`, as on `/v1` (section 4).
The SDK parses an MCP message on the event loop, so a large in-limit body holds nacrad's other
requests while it is parsed (section 3: lower `limits.request_max_bytes` on a small or shared
control host). `tools/list`
advertises slim output schemas (field names, JSON types and short descriptions two levels deep, no
`$defs`; a nested model used by several fields lists its fields once and the others say where),
which accept everything the result models accept; input schemas leave out the docstrings of the
enums they use (the values are listed). Page sizes default small for agents (`events_wait` 50
events, `trial_list` 100 rows). Schema descriptions are plain text (the
docstring markup of the models is stripped), and `op_id` has one short description that points to the
server instructions. The `results_query` description names every catalog view with its key columns.

`nacra.mcp.create_http_app(plane) -> McpHttpApp` builds the endpoint from anything with
`authenticate(token, *, session, harness)` and `api(principal)` (`PrincipalBinder`); every request is
authenticated before it reaches the transport (401 with `WWW-Authenticate` carrying the reason in
`error_description`, 421 for a foreign Host). Other refusals there (a malformed session or harness
header, `invalid` with `field` and a `fix`: omit the header or send `ses_` and a 26-character ULID,
a short harness name; a session that belongs to another token, a human token where `control.mcp_require_sub_token`
is set) answer the request's JSON-RPC id, as an oversized request is answered: a tool error for
`tools/call`, else a JSON-RPC error (`-32600`) with the wire form (`rule`, `fix`) as `data`, which
MCP clients show; a request without a readable id (the GET event stream) gets the HTTP status (422
for a bad header, 403 for a refusal), as on `/v1`. The
agent session of a call is `X-Nacra-Session` if sent (`nacra mcp --session`, `NACRA_SESSION`), else
the token's own session `ses_<ULID of its token id>`, for a human token too (over `/mcp`, or a shim
started with `--allow-human-token`): a call over MCP is always an agent session. A human token over
`/mcp` is accepted by default, but every mutation it makes carries a warning in `Mutation.warnings`
naming the token and how to mint the agent a sub-token, and `brief` has an `error` item (`subject:
token`) for any agent session that acts with a human token (also on `/v1` with `X-Nacra-Session`).
The human whose token it is gets one too, in their own brief: such calls are recorded per token and
session (runtime table `human_token_use`, written at most once a minute per pair), read-only calls
included, except calls whose principal is a viewer (a viewer token can only read, inside MCP or out;
`nacra.control.sessions.RECORD_VIEWER_HUMAN_TOKEN_USE`, default `false`, pending owner decision), and
a human viewer's brief names up to three of the sessions that called with one of their human tokens in
the last 7 days while that token is valid (a human owner's brief: anyone's), with harness, token and
last call (fewer sessions, then no token ids, when the 500-character summary would otherwise cut its
fix); the item says it ends 7 days after the last such call or when the token is revoked;
`control.mcp_require_sub_token: true` refuses such a token on `/mcp` (`policy_denied`, rule
`core.mcp.sub_token`). A reconnect (a new `Mcp-Session-Id`, a restarted harness) with the same token is the
same session and keeps its leases, workspaces and op_id replays; run two agents with two sub-tokens.
HTTP MCP sessions (`Mcp-Session-Id`) live in nacrad's memory, so a nacrad restart ends every one:
the next request with an old id gets HTTP 404 with a JSON-RPC error `Session not found: this MCP
session is unknown to nacrad (it restarted, or the session ended); reconnect: ...` whose `data` is
the wire form (`not_found`, kind `mcp_session`, `fix`: `nacra.mcp.http.STALE_SESSION_FIX`). The
specification has the client open a new session then, but not every client does it by itself: the
MCP Python SDK's client, for one, keeps failing with that error (`-32600`) until it is rebuilt.
Reconnecting is enough: the agent session, its leases, workspaces and op_id replays survive the
restart. For a harness whose client does not reconnect by itself, use the stdio shim (`nacra mcp`):
it calls the HTTP API, so a restart does not end its MCP session. A session answers only the token
that opened it: a request with another token's `Mcp-Session-Id` (a `tools/call`, a `DELETE`) gets
the same 404 as an unknown id, and does not count as a use of the session. Sessions ended together
(the ones a new session's admission ends) all stop being served before any of them is torn down, so
an ended id never reaches the SDK without the token check. nacrad sets the SDK's
session loggers (`mcp.server.streamable_http_manager`, `mcp.server.streamable_http`) to WARNING
unless the host configured them, since they log session ids at INFO.
Sessions are bounded by resource limits (round-8 safe defaults, `limits` in `config.yaml`): one
token keeps at most `limits.mcp_sessions_per_token` (16) open sessions; a new one past that ends the
token's least recently used session (no other token's), whose id then gets the 404 above with the
message `Session not found: nacrad ended this MCP session because its token opened more than
limits.mcp_sessions_per_token (16) sessions, ...`. At most `limits.mcp_sessions_max` (1000) sessions
are open in all. At that bound, a caller whose user holds at least as many sessions as any other
user (across all of that user's tokens) ends that user's own least recently used session (`... its
user held the most (N), and this one was that user's least recently used, ended so that the same
user could open another`); otherwise nacrad ends the least recently used session of the user
holding the most, so one user with many tokens cannot lock the others out. Either id then gets the
404 naming `limits.mcp_sessions_max`; a token at its own bound rotates its own session first, which
leaves the total unchanged. Admission is decided at once (no two initializes take the last place),
and sessions being opened count for their user. Only when no room can be made (the sessions that
fill the bound are all still being opened) is the new session refused, with the `unavailable` wire
form (component `mcp_sessions`, `max_sessions`, `held`: how many the caller's user holds, `fix`), as
a JSON-RPC error when its id is readable, else HTTP 503; the SDK's own `max_sessions` is set above
the bound as a backstop and never answers. A session with a request in flight (a `tools/call` such
as a long `events_wait`; the GET event stream does not count) is in use: the least recently used
session without one is ended first, and a session that must end with a request in flight is
forgotten at once (its id answers the 404) but closed only after that request got its own answer.
A session with no request for `limits.mcp_session_idle_s` (1800 s, the SDK's
`session_idle_timeout`) ends; one with no request after its initialize is ended once it is
`limits.mcp_session_unused_s` (120 s) old, checked when another session opens (its id then gets the
404 naming that setting). Sessions are counted by token id (by a digest of the token when the
provider gives none) for the per-token bound and by user for the total; a stateless endpoint keeps
none.

**CLI** (`nacra`, Typer app `nacra.cli.main:app`): `init` (home, first user, first token shown
once), `serve`, `worker`, `mcp`, `brief`, `events [--follow [--linger S]]` (`--follow` collects 0.5 s
of events per request by default),
`task import [--if-base C] [--force] | list | get | labels`, `ws open|commit|rebase|list|close`
(`--if-base` takes the short ids the CLI prints, resolved against the head and the workspace's base
and, failing those, the task's commits in the event log (`task.version_created`,
`workspace.committed`), so a rerun after the command's own commit or import moved the head resolves
the same id and the server answers it: `already committed`, or the import's replay; a short id of a
version id is the same `conflict` as the full one, with the command and the head commit as its fix;
a `ws commit` whose workspace is already on the head while `--if-base` names an earlier commit gets,
instead of `task moved`, a `conflict` with `reason: workspace_on_head` that says that this
workspace's own earlier commit landed (or a rebase moved it there) and its files changed since,
fix: commit them with `--if-base <head>`; a `ws commit` sent without an answer says how to check
whether it landed, `nacra ws list`, since its op_id keys on the head seen; commits print the full
new head),
`campaign apply FILE [--apply] | release NAME | list | get` (`release --json` prints `{campaign,
released, lease, op_id, replayed, warnings}`: the released lease and the release's op_id, or
`released: false`, `lease: null` and `op_id: null` when there was none), `approve PLAN`, `trials list|get|cancel|retry`
(`trials list` shows one page, `--limit` rows from `--after`; when more trials match it says so on
stderr with the `--after` that continues, and its `--json` is `{trials, truncated, next_after}` as
`trial_list` over MCP, with whole trials), `explain TRIAL | --task T --arm A [--campaign C]`,
`query SQL`, `rollout ls|read`,
`verdict propose [--supersedes V]|ratify --verdict V` (without `--verdict` it shows the open
proposal and asks, or fails when not on a terminal; with no open proposal, a trial already ratified
as `--verdict` is reported, `already ratified V for <trial> by <who>`, exit 0, `--json`
`{trial, already_ratified, verdict, verdict_by, reward}`, so a rerun after a lost answer succeeds
although the ratified proposal, and with it the derived op_id, is gone; a trial ratified as another
verdict is a `conflict` naming it, whose fix names the whole path: where `VERDICT_TRANSITIONS` needs
a ratified decision for the change, `decision propose`, `decision ratify D-n`, `verdict propose ...
--decision D-n` and `verdict ratify ... --decision D-n`, else a proposal and its ratify, or the
verdicts it can change to when the change is not allowed; one never ratified says to propose first,
unless `core.verdict.evidence` would refuse that proposal: a trial cancelled before it produced an
outcome takes no verdict (it says so, with propose's fix: re-apply the campaign; for a trial that
`stop_when` cancelled, one a `campaign.decided` event lists, whose task a re-apply would not plan
again, the fix says the task is decided by `stop_when` and its other trials carry the verdicts; the
CLI reads the event log newest first for that event, at most 40 pages of 500), and a GENUINE
`--verdict` for a trial without a committed outcome says that it needs one (propose once it
commits, for a trial still in progress; else retry it or re-apply the campaign); an agent session's
ratify is sent as it is, so the server answers `core.principal.human_only`), `decision propose|ratify|list`,
`policy put FILE...|list|show NAME|sync [--adopt NAME]`, `account add|list`, `user add|list` (`user_create` of an existing id is a `conflict` with its roles as
`current` and the id as `user`: roles are set when a user is added and not changed afterwards, so
the fix says to mint tokens of a role it holds or add a new user id), `token create|list|revoke`,
`host list|drain|resume|forget` (`host forget` of a host that `host list` no longer lists but a
`host.forgotten` event names, by id or name, the newest one (read newest first, at most 40 pages of
500), is reported, `host <name> (<id>) was
already forgotten (seq N, by <who>)`, exit 0, `--json` `{host, name, already_forgotten, seq,
forgotten_at, forgotten_by}`, so a rerun after a lost answer succeeds although its derived op_id,
which keys on the host's version, no longer reaches the server's replay; only for a caller who could
have forgotten it, the host's registering user (`registered_by` in the event) or a human owner:
anyone else gets `policy_denied` (rule `core.host.owner`, exit 1) saying `host <name> (<id>) was
forgotten by <who> (seq N); you could not forget it`. `host drain|resume|forget` resolve the host
through `host_list` first; a token that may not list hosts, a worker token, is refused with the
host route's own gate: `forbidden`, `role 'worker' may not <action> a host`, required
`[controller, owner]`, fix `host <action> needs a controller or owner token of the host's user, or
a human owner`),
`journal note|checkpoint|list` (`journal list [--campaign C] [--kind
note|checkpoint] [--limit N] [--since SEQ]` reads the `journal.note` and `journal.checkpoint`
events, which `events` prints without their text, and shows the newest N entries, oldest first:
seq, time, kind, scope (`global` or the campaign) and author, then the text as an indented block;
`--json` prints the entries with their `seq`), `events verify`, `pause`, `resume`,
`store verify|tiers`, `catalog rebuild`, `version`, `examples DIR` (writes the example task,
campaigns, policies and AGENTS.md, which the wheel ships as package data under `nacra/_examples`,
to DIR; never overwrites a file, and a DIR that is a file, or under a file, or that it cannot
create or write to, is an `invalid` error with a fix; it checks before it writes anything).
Commands that talk to a local nacrad that is starting
(`nacra serve &` just ran) wait for it: up to 5 s, or 20 s while this home's `run/nacrad.pid`
names a live process.
Every mutating command derives its op_id with `make_op_id` from its arguments (plus, where the
arguments do not identify the request, a content digest, the plan-TTL window, the task head seen
(`ws commit`, `ws rebase`) or the current event seq);
`--op-id` overrides it. Also: `up` (init if needed, then serve), `hookup [URL]` (agent hookup snippets
for Claude Code, Codex, Gemini CLI and Antigravity CLI, whose snippet is a stdio `command` entry
starting `nacra --url <url> mcp --harness antigravity --token-file <file>` because `agy` takes no
`httpUrl`, with notes (`Hookup.notes`) printed as comments: each agent mints its own sub-token into a 0600 file under
`<home>/agents/` of the home in use, printed with `~` when it lies under `$HOME`, and connects with it,
never the owner's token; for a home other than `~/.nacra`, every `nacra` line of the snippets
passes `--home <home>`) and `worker [join] [--token-file F]`. `--json` may be given anywhere before a
`--` (`nacra trials list --json`); it prints the result models, `version` and `hookup` included, and
turns errors into the wire form `{"error": {...}}` on stdout with the same exit codes, usage errors
too (exit code 2: `{"error": {"code": "usage", "message", "command", "usage"}}`; a command group named
without a subcommand still prints its help). Human-format output shows every unsafe character (a
control character, Unicode category Cc; a bidirectional control, U+061C, U+200E, U+200F,
U+202A-U+202E, U+2066-U+2069; a line or paragraph separator, Zl and Zp; a lone surrogate, Cs; a tag
character, U+E0000-U+E007F, outside an emoji flag tag sequence; line feed and tab kept where text
spans lines: `nacra.core.text`; and an unassigned code point or noncharacter, Cn, such as U+2065
or U+FDD0, which a terminal draws as nothing) as a visible escape (`\x1b`, `\u202e`; `nacra.cli.render.echo`, `echo_table`,
`echo_error`), so text a principal or a trial wrote (labels, reasons, notes, warnings, policy text,
error messages and details, query rows) cannot move the cursor, set the title, write the clipboard
or reorder what a human reads; table cells and one-line labelled fields that hold such text (the
reasons, history detail and outcome warnings of `trials get`, a proposal's reason, a decision's text
in `task get`, every principal label a line prints (`launched by`, `proposal ... by`, `open proposal`,
a lease holder, a newer checkpoint's author: `nacra.cli.render.label`), each detail of an error, every warning a command prints: a mutation's, a plan's,
which can quote a task file's path) escape line feeds and tabs too, and multi-line text (the last
checkpoint in `brief`, the entries of `journal list`, an error message's lines after its first) is
an indented block, every line after `  | `
(`nacra.cli.render.echo_block`), so none of it starts a line of its own. `--json` writes those
characters as `\uXXXX` escapes (the same JSON values). A human-format error prints its `fix`
last, after the other details, and a list or object detail longer than 240 characters of JSON is
summarised there (`nacra.cli.render.detail_text`): a workspace merge preview as clean or its
conflicts (the first files with markers), the counts of paths changed in the workspace and on the
head (`N+` for a list the task store cut) and its hint; another list as its first 5 items and the
count; another object as its keys with their scalar values and the size of their lists; a text
detail other than the `fix` longer than 500 characters (another principal's `proposal_reason` can
be 2000) as its start and its length. Each ends with `--json` for all, and `--json` prints every
detail whole. `rollout read` on a terminal shows them
escaped, with a note on stderr; redirected, piped or with `--out` it writes the exact bytes.
`policy show` writes CEL escapes instead (section 6). With `--json`, `init`, `init --recover-owner` and `up`
print one object: `home`, `initialized` (or `recovered`), `user`, `token_id`, `token_file`, `token`
(the value, only when it was not written to a `--token-file`) and `hookup` (what `nacra --json
hookup` prints, which `serve` prints too; without `--json`, `init` and `init --recover-owner` print
the hookup lines after the token); `up` then runs nacrad. Role options
offer only the roles a user or token can hold (never `system`). Every command that derives its
op_id (all but `ws commit`, `ws rebase`, `campaign apply --plan` and `campaign release`, whose
results do not stop holding that way) retries when the server reports the recorded result as stale
(dry runs and the controller acquire of `campaign apply`, `task import`, `token create`, `policy
put`, `account add`, `trials cancel|retry`, `verdict propose`, `journal note|checkpoint`, ...): it
follows the chain of stale results, the next op_id adding `after` and the stale result's id
(`stale_result_id`), so every rerun derives the same keys and a rerun after a lost answer replays
the new result; a stale result without an id, an id seen before in the chain, or 8 hops key on the
current event seq instead. It retries once with an op_id that adds the caller (its agent
session, else its token id, from `whoami`) when the server reports `reason: other_session` (the
same command run first with an agent sub-token and then with the human's own token derives the same
key, say `journal note`), so a rerun by the same caller replays its own result; an explicit
`--op-id` is never replaced. `journal checkpoint` also follows the chain past a replayed checkpoint
after which anyone but the caller's own session (the user's agent, the user's own token, another
user) wrote a newer checkpoint in the same scope (it reads the `journal.checkpoint` events after the
replayed entry): the checkpoint is written again as the latest, and a note on stderr names the newer
one and quotes its text escaped on one line; with `--op-id` the replay stands, and the note says that
`brief` shows the newer one. A resend with nothing newer from others replays, and `journal note`
keeps its key (an owner default of round 6). `token create` also keys its
op_id on `--token-file` (a new file is a new token), refuses an existing file before minting, and
exits 1 when a replay brings no token value back.
`init`/`up` bootstrap in-process with `ControlPlane(cfg).bootstrap(user)` (no token exists yet) and
show the first token once (or write it to a new 0600 `--token-file`, then print the `config.yaml`
line that points the CLI at it, `client: {token_file: <path, relative to the home when it is
there>}`, unless `client.token_file` names it already); a command run without a token is
`unauthorized` with a CLI fix, never the HTTP wording: the line to paste when `<home>/owner.token`
exists, that `client.token_file` names a missing file, or where a token can come from, and on a
home that already has users (its `nacra.db` exists, so `init` would refuse) `nacra init
--recover-owner <owner> --token-file <new file>` instead of `init` (the message then leaves out
"`nacra init` issues the first token"); `init --recover-owner USER`
mints a new owner token for an existing owner user the same way (`ControlPlane.recover_owner`; it
refuses `--user` and `--display-name`). Before anything is created in the home or a token is minted,
they check that `--token-file` does not exist and can be created (its nearest existing directory is
writable), the first user id, and the home format. If the file still cannot be written once the
token exists (a full disk), the token is revoked in-process (`token.revoked` by its own holder) and
the error names `nacra init --recover-owner <user> --token-file <a new file>`; so does the
`conflict` of `init` on a home that already has users.
`token revoke --force` also revokes the last active owner token. `campaign apply --apply` runs
dry run -> `controller_acquire` -> `campaign_apply(plan_id)` -> `controller_release`. A plan that
creates and cancels no trial is still applied when its `spec_hash` differs from the applied
campaign's (`campaign_get`; or no campaign of that name exists yet): a raised budget, new params,
bindings, members or priority is stored as the campaign's next version and the CLI says `applied
plan <id>: spec updated (no trials created or cancelled)`; only when the applied spec is the same
does it print `nothing to apply: the applied spec is the same` and change nothing. The dry run
keys its op_id on the plan window and passes `reuse`, so a dry run made earlier in the same plan
window is replayed and one made in an earlier window is returned while its plan still holds:
`--apply` after one says `using plan <id> from the dry run made at <time> (<age> ago)` on stderr,
and a repeated dry run notes that it replayed the stored result, or that the plan still holds, with
the plan's age. When the reviewed plan no longer holds (expired, its tasks or approval basis
moved), the server's warning names it and the new plan, and `--apply` applies the new one; once it
was applied, the next dry run or `--apply` plans anew with no warning. A plan that is owner-class, in the dry run or when the apply
judges it again for the applier (`policy_denied` with rule `core.plan.approval`), exits 4 and names
`nacra approve <plan>` and `nacra campaign apply FILE --apply --plan <plan>`. Exit codes: 1 a
Nacra error, 2 usage (an empty `NACRA_TOKEN`, one with whitespace or a control character inside,
and an empty token file too, for `nacra worker` as well, whose `field` is `--token-file` when
the file came from that option, as for `nacra mcp`), 3 a missing component (`unavailable`, which
includes a control plane that did not answer, or whose answer this client cannot read: `reason:
version_skew`), 4 the plan needs owner approval, 5 the server address is already in use.

## 10. e2e acceptance (tests/e2e)

With the `command` adapter and a toy task (a program that writes `result.json`), in one process tree:
init a home, start nacrad on a free port, register a user and tokens, import the task, apply a
campaign with `k=2` and a confirm policy, run one worker until the trials commit, then check:
bundles in the fs store, catalog rows, verdicts with rewards only on GENUINE_* trials, `brief`
progress, zero duplicate trials after re-applying the spec with the same op_id and after a
simulated controller restart, a reconnect of the agent keeping its lease, a second agent refused with
`campaign_controlled`, a placement policy
that refuses a host shows in `explain_placement`, and a planted fake canary (`sk-test-FAKE...`) in the
output quarantines the trial.

Implemented in `tests/e2e/test_campaign_flow.py` (in-process nacrad with every real module, an agent
over MCP streamable HTTP, `run_worker` over HTTP), `tests/e2e/test_cli_processes.py` (`nacra init`,
`nacra serve` and `nacra worker` as real processes driven by the CLI) and
`tests/e2e/test_readme_quickstart.py` (the README quick start block run as written, with a fresh
HOME and no container runtime: every trial of `examples/campaign.yaml` ends committed with
`GENUINE_PASS`, or cancelled by `stop_when`).

## 11. Dependencies (frozen in `pyproject.toml`)

| Package | Locked | Used by | Notes |
|---|---|---|---|
| pydantic | 2.14 | all | models, API schemas |
| typer | 0.29 | cli | |
| fastapi, uvicorn | 0.165, 0.54 | control | HTTP API, ASGI server |
| httpx | 0.29 | control client, worker | |
| pyyaml | 6.0 | core config, campaign specs | |
| mcp | 2.3 | mcp | `MCPServer` (was FastMCP in 1.x) |
| blake3 | 1.0 | core ids, store | digests, CAS keys, event chain |
| pyzstd | 0.20 | store | `pyzstd.SeekableZstdFile` |
| cel-python | 0.5 | policy | `import celpy` |
| duckdb, pyarrow | 2.0, 26.0 | store | catalog |
| opendal | 0.47 | store | `opendal.Operator(scheme, **options)` |
| pytest, pytest-asyncio, ruff | 9.2, 1.5, 0.17 | dev | `asyncio_mode = auto` |

Development: `uv sync`, `uv run pytest -q`, `uv run ruff check .`, `uv run ruff format .`.
