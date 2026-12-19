# Examples

Placeholders only: Nacra ships no thresholds, qualification or placement rules, or model names.
`nacra examples <dir>` writes these files (they ship inside the package) to `<dir>`, and the
adapter SDK as `adapters/nacra_adapter_sdk.py`.

- `tasks/hello/`: a toy task for the `command` harness; its README describes the task layout and the
  `result.json` contract.
- `campaign.yaml`: two command arms on the toy suite. Runs on any laptop (no container runtime, no
  account); binds the example placement, qualify and confirm policies.
- `campaign-harbor.yaml`: the same comparison with a Harbor arm (needs a container runtime such as
  Docker or Podman on the workers, Harbor-layout tasks and one of your accounts).
- `campaign-rl.yaml`: RL rollout generation. A `stop_when` expression spends samples on tasks near a
  50% pass rate and stops those the policy always or never solves (difficulty-aware sampling), and
  `policy_version` records the checkpoint each rollout came from.
- `consume_rollouts.py`: a trainer-side consumer of `nacra rollout follow` (JSON lines on stdin): it
  keeps the verified rollouts that count, drops retracted ones and keeps a resume cursor.
- `policies/*.cel`: example policies for every hook. Load them with
  `nacra policy put policies/*.cel`; a campaign uses only the ones it binds.
  `confirm_adapter_infra_void.cel` ratifies a VOID and any not-retryable INFRA classification (the
  adapter's, or the worker's such as `invalid-outcome` or `commit-refused`), which otherwise wait for
  a human; `genuine_needs_ok_outcome.cel` refuses a GENUINE verdict without a reward (such rows drop
  out of reward averages; commits warn about them). Verdict policies run when a verdict is proposed
  and ratified, and also before a confirm policy ratifies an outcome-derived verdict
  (`transition.stage == "confirm"`): one they refuse stays a proposal for a human, so binding
  `genuine_needs_ok_outcome.cel` next to `confirm_completed.cel` never auto-ratifies a GENUINE
  verdict without a reward.
- `adapters/echo_adapter.py`: a third-party adapter on the zero-dependency SDK
  (`nacra/sdk/nacra_adapter_sdk.py`, copied next to it), with a loopback port from the worker and
  a trajectory in the reference format.
- `AGENTS.md` (in the copy): how agents operate Nacra over MCP.
