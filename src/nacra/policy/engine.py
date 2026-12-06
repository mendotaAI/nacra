"""The CEL policy engine: :class:`CelPolicyEngine` implements ``nacra.core.interfaces.PolicyEngine``.

Hook semantics (``docs/INTERFACES.md`` section 6):

* ``placement``: bool. Eligible when every policy is true; an error counts as false. No policies:
  every host with capacity is eligible.
* ``qualify``: bool. Qualified when every policy is true. No policies: ``qualify()`` is ``None`` and
  the campaign reports counts only.
* ``verdict``: bool. Every policy must be true, otherwise ``PolicyDenied(rule=<policy>, fix=<fix>)``.
  No policies: only the built-in invariants apply.
* ``confirm``: bool. Any true policy ratifies the outcome-derived verdict. No policies: proposals stay
  unratified.
* ``approval``: ``"auto"``, ``"controller"`` or ``"owner"``. The strictest wins; an error or any other
  value counts as ``owner``. No policies: ``controller``.

The engine ships no policies, thresholds or names of its own. Every evaluation returns a
:class:`~nacra.core.models.PolicyResult` carrying the policy's hash, so callers can record exactly
which logic decided.

Resource bounds (:class:`~nacra.policy.cel.CelLimits`, ``limits.policy_*``) are not rules about what
a policy decides: compiling refuses an expression with too many syntax nodes or too deeply nested
comprehension macros, and an evaluation past its step budget or deadline fails like any CEL error
(placement ineligible, qualify false, verdict denied, confirm not ratified, approval ``owner``,
``decided`` not decided). The policies one :meth:`CelPolicyEngine.check` evaluates share one deadline.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import lark
from celpy import celtypes

from nacra.core.errors import InvalidRequest, PolicyDenied
from nacra.core.models import (
    ApprovalClass,
    ArmStats,
    CampaignSpec,
    Policy,
    PolicyBindings,
    PolicyHook,
    PolicyResult,
    Principal,
    StopWhen,
)
from nacra.core.text import with_article
from nacra.core.types import int64_problem
from nacra.policy import cel
from nacra.policy.decide import (
    DEFAULT_MAX_EVALUATIONS,
    DEFAULT_MAX_SCENARIOS,
    PolicyShape,
    analyze,
    shape_of,
)
from nacra.policy.files import (
    load_policy_dir,
    load_policy_file,
    locate_in_file,
    make_policy,
    parse_policy_text,
    policy_hash,
)
from nacra.policy.results import ApprovalDecision, DecidedResult, PlacementCheck, StopDecision

__all__ = ["BOOL_HOOKS", "CelPolicyEngine"]

BOOL_HOOKS = frozenset({PolicyHook.PLACEMENT, PolicyHook.QUALIFY, PolicyHook.VERDICT, PolicyHook.CONFIRM})
"""Hooks whose policies return a bool."""

_APPROVAL_RANK = {ApprovalClass.AUTO: 0, ApprovalClass.CONTROLLER: 1, ApprovalClass.OWNER: 2}
_APPROVAL_VALUES = frozenset(c.value for c in ApprovalClass)


def _in_file(exc: InvalidRequest, path: Path) -> InvalidRequest:
    """``exc`` with a CEL parse error's line counted in policy file ``path`` (:func:`locate_in_file`)."""
    try:
        return locate_in_file(exc, path.name, path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return exc


def _default_fix(policy: Policy) -> str:
    return (
        f"Change the request so that {policy.hook.value} policy {policy.name!r} is true, "
        "or ask whoever owns that policy to change it."
    )


def _denial_fix(policy: Policy) -> str:
    """The ``fix`` of a denial by ``policy``: its own fix text, which whoever wrote the policy chose,
    followed by where it comes from (so a reader can weigh it: an agent acts on it only as far as
    it asks to change the request or to ask a human), or the default fix."""
    if not policy.fix:
        return _default_fix(policy)
    writer = policy.updated_by.label if policy.updated_by is not None else "a policy file"
    return f"{policy.fix} (fix from policy {policy.name!r}, written by {writer})"


_VERIFIED_HASH_LOCK = threading.Lock()
_VERIFIED_HASHES: dict[tuple[str, str], None] = {}
_VERIFIED_HASHES_MAX = 2048


class CelPolicyEngine:
    """Evaluates user policies with cel-python. Thread-safe; parsed policies are cached by hash.

    ``max_decided_scenarios`` and ``max_decided_evaluations`` bound the work of :meth:`decide`; when
    they are exceeded the answer is conservative (not decided), never wrong. ``limits`` bound each
    expression and evaluation (see the module docstring).
    """

    def __init__(
        self,
        *,
        max_decided_scenarios: int = DEFAULT_MAX_SCENARIOS,
        max_decided_evaluations: int = DEFAULT_MAX_EVALUATIONS,
        limits: cel.CelLimits = cel.DEFAULT_LIMITS,
    ) -> None:
        self.max_decided_scenarios = max_decided_scenarios
        self.max_decided_evaluations = max_decided_evaluations
        self.limits = limits
        self._lock = threading.Lock()
        self._shapes: dict[str, PolicyShape] = {}

    # ------------------------------------------------------------------------------ loading

    def load_dir(self, directory: Path) -> list[Policy]:
        """Parse and compile every ``*.cel`` in ``directory`` (sorted by name; missing dir = none).

        Raises one ``InvalidRequest`` that lists every bad file (header or CEL errors).
        """
        policies = load_policy_dir(directory)
        errors = []
        for policy in policies:
            try:
                self.compile(policy)
            except InvalidRequest as exc:
                errors.append(
                    f"{policy.name}.cel: {_in_file(exc, Path(directory) / f'{policy.name}.cel').message}"
                )
        if errors:
            raise InvalidRequest(
                f"{len(errors)} invalid policy file(s) in {directory}:\n" + "\n".join(errors), errors=errors
            )
        return policies

    def load_file(self, path: Path) -> Policy:
        """Parse and compile one policy file (a CEL parse error gives the line in the file)."""
        policy = load_policy_file(path)
        try:
            self.compile(policy)
        except InvalidRequest as exc:
            raise _in_file(exc, Path(path)) from None
        return policy

    def parse(self, name: str, text: str, *, hook: PolicyHook | str | None = None, **kwargs: Any) -> Policy:
        """Parse policy-file text (header comments + CEL) and compile it."""
        policy = parse_policy_text(name, text, hook=hook, **kwargs)
        self.compile(policy)
        return policy

    def make_policy(
        self,
        name: str,
        hook: PolicyHook | str,
        source: str,
        *,
        description: str = "",
        fix: str = "",
        decisions: Iterable[str] = (),
        updated_by: Principal | None = None,
        updated_at: datetime | None = None,
        version: int = 1,
    ) -> Policy:
        """Build and compile a policy from its parts (the ``policy_put`` path)."""
        policy = make_policy(
            name,
            hook,
            source,
            description=description,
            fix=fix,
            decisions=decisions,
            updated_by=updated_by,
            updated_at=updated_at,
            version=version,
        )
        self.compile(policy)
        return policy

    # ------------------------------------------------------------------------------ compile

    def compile(self, policy: Policy) -> None:
        """Check that ``policy.hash`` matches its source, that the source parses and that it stays
        within ``limits`` (syntax nodes, macro nesting).

        Raises ``InvalidRequest`` with the CEL parse error (``details``: policy, line, column) or the
        limit it exceeds (``details``: policy, limit, max, fix).
        """
        ast = self._ast(policy)
        try:
            cel.check_limits(ast, self.limits)
        except InvalidRequest as exc:
            raise InvalidRequest(
                f"policy {policy.name!r}: {exc.message}", policy=policy.name, **exc.details
            ) from None

    @staticmethod
    def _verify_hash(policy: Policy) -> None:
        key = (policy.source, policy.hash)
        with _VERIFIED_HASH_LOCK:
            if key in _VERIFIED_HASHES:
                return
        if policy_hash(policy.source) != policy.hash:
            raise InvalidRequest(
                f"policy {policy.name!r}: hash does not match its source", policy=policy.name
            )
        with _VERIFIED_HASH_LOCK:
            if len(_VERIFIED_HASHES) >= _VERIFIED_HASHES_MAX:
                _VERIFIED_HASHES.pop(next(iter(_VERIFIED_HASHES)))
            _VERIFIED_HASHES[key] = None

    def _ast(self, policy: Policy) -> lark.Tree:
        self._verify_hash(policy)
        try:
            return cel.parse(policy.source)
        except InvalidRequest as exc:
            raise InvalidRequest(
                f"policy {policy.name!r}: {exc.message}", policy=policy.name, **exc.details
            ) from None

    def _shape(self, policy: Policy) -> PolicyShape:
        with self._lock:
            shape = self._shapes.get(policy.hash)
        if shape is None:
            shape = shape_of(self._ast(policy))
            with self._lock:
                self._shapes[policy.hash] = shape
        return shape

    # --------------------------------------------------------------------------- evaluation

    @staticmethod
    def _variables(context: Mapping[str, Any]) -> dict[str, Any]:
        """The context as CEL values. A value CEL cannot hold raises ``InvalidRequest`` with
        ``variable`` (the top-level name) and, for an int outside the signed 64-bit range, ``field``
        (its dotted path, ``host.facts.cpu_count``): a caller that evaluates one context per host or
        campaign (placement) refuses only that pair on it (round 9, C01)."""
        out: dict[str, Any] = {}
        for name, value in context.items():
            if value is None:
                continue  # absent, not null
            try:
                out[name] = cel.to_cel(value)
            except (TypeError, ValueError) as exc:
                found = int64_problem(value, name)
                if found is not None:
                    field, problem = found
                    raise InvalidRequest(
                        f"policy variable {name!r} overflows: {field} {problem}", variable=name, field=field
                    ) from None
                raise InvalidRequest(f"policy variable {name!r}: {exc}", variable=name) from None
        return out

    @staticmethod
    def _arm_maps(arms: Mapping[str, ArmStats] | None) -> dict[str, Any] | None:
        if arms is None:
            return None
        return {name: cel.to_cel(stats.cel_value()) for name, stats in arms.items()}

    def _run(
        self,
        policy: Policy,
        hook: PolicyHook,
        variables: Mapping[str, Any],
        arm_maps: Mapping[str, Any] | None,
        deadline: float | None = None,
    ) -> PolicyResult:
        def result(value: bool | str | float | int | None = None, error: str | None = None) -> PolicyResult:
            return PolicyResult(policy=policy.name, hook=hook, hash=policy.hash, value=value, error=error)

        self._verify_hash(policy)  # a corrupted Policy object is a caller bug: raise
        try:
            ast = cel.parse(policy.source)
        except InvalidRequest as exc:  # a policy that does not parse fails, like any CEL error
            return result(error=exc.message)
        try:
            budget = cel.CelBudget(self.limits, deadline=deadline)
            raw = cel.run(ast, variables, {"arm": cel.arm_function(arm_maps)}, budget=budget)
        except Exception as exc:  # a user policy must never take the control plane down (or a budget)
            return result(error=cel.describe_error(exc))
        if hook is PolicyHook.APPROVAL:
            if isinstance(raw, celtypes.StringType) and str(raw) in _APPROVAL_VALUES:
                return result(value=str(raw))
            got = cel.cel_type_name(raw)
            if isinstance(raw, celtypes.StringType):
                got += f" {str(raw)!r}"
            return result(error=f"an approval policy must return 'auto', 'controller' or 'owner', got {got}")
        if hook in BOOL_HOOKS:
            if isinstance(raw, celtypes.BoolType):
                return result(value=bool(raw))
            return result(
                error=f"{with_article(hook.value)} policy must return a bool, got {cel.cel_type_name(raw)}"
            )
        try:
            return result(value=cel.from_cel(raw))
        except TypeError as exc:
            return result(error=str(exc))

    def evaluate(
        self, policy: Policy, context: Mapping[str, Any], arms: Mapping[str, ArmStats] | None = None
    ) -> PolicyResult:
        """Evaluate one policy. CEL errors and wrongly typed results come back in ``error``
        (``value`` is then ``None``); a context that cannot be converted raises ``InvalidRequest``."""
        return self._run(policy, policy.hook, self._variables(context), self._arm_maps(arms))

    def evaluate_expression(
        self,
        source: str,
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
        *,
        name: str = "expr",
        hook: PolicyHook = PolicyHook.QUALIFY,
    ) -> PolicyResult:
        """Evaluate an ad-hoc CEL expression (``stop_when.expr``, ``tasks.expr``) like a policy of
        ``hook`` named ``name``; its hash is that of ``source``. A parse error raises ``InvalidRequest``."""
        policy = make_policy(name, hook, source)
        self.compile(policy)
        return self.evaluate(policy, context, arms)

    def check(
        self,
        hook: PolicyHook,
        policies: Sequence[Policy],
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
    ) -> list[PolicyResult]:
        """Evaluate every policy bound to ``hook``, in order. A policy written for another hook raises
        ``InvalidRequest`` (a binding mistake; :meth:`resolve` catches it at apply time).

        The policies share one deadline (``limits.timeout_s`` from now; each has its own step
        budget), so one call never takes much longer than one evaluation may, however many
        policies are bound: a policy that runs once the time is spent fails (fail closed)."""
        hook = PolicyHook(hook)
        for policy in policies:
            if policy.hook is not hook:
                raise InvalidRequest(
                    f"policy {policy.name!r} is {with_article(policy.hook.value)} policy, "
                    f"not {with_article(hook.value)} policy",
                    policy=policy.name,
                )
        if not policies:
            return []
        variables = self._variables(context)
        arm_maps = self._arm_maps(arms)
        deadline = cel.CelBudget(self.limits).deadline
        return [self._run(p, hook, variables, arm_maps, deadline) for p in policies]

    def require(
        self,
        hook: PolicyHook,
        policies: Sequence[Policy],
        context: Mapping[str, Any],
        arms: Mapping[str, ArmStats] | None = None,
    ) -> list[PolicyResult]:
        """Like :meth:`check`, but raises ``PolicyDenied(rule=<policy>, fix=<policy fix>)`` at the first
        policy that is false or fails. Only for bool hooks."""
        hook = PolicyHook(hook)
        if hook not in BOOL_HOOKS:
            raise InvalidRequest(f"{hook.value} policies return a class, not a bool; use approval()")
        results: list[PolicyResult] = []
        for policy, result in zip(policies, self.check(hook, policies, context, arms), strict=True):
            results.append(result)
            if result.value is not True:
                detail = f": {result.error}" if result.error else ""
                raise PolicyDenied(
                    policy.name,
                    _denial_fix(policy),
                    f"denied by {hook.value} policy {policy.name!r}{detail}",
                    decision=policy.decisions[0] if policy.decisions else None,
                    policy_hash=policy.hash,
                    hook=hook.value,
                    error=result.error,
                    decisions=list(policy.decisions),
                    policy_hashes=[r.hash for r in results],
                )
        return results

    # ------------------------------------------------------------------------------- hooks

    def placement(self, policies: Sequence[Policy], context: Mapping[str, Any]) -> PlacementCheck:
        """Placement policies for one (trial, host) pair: eligible when every policy is true.

        ``violated`` lists the policies that were false or failed; ``reasons`` gives, for each, the
        policy's ``fix`` (or its error). Core checks (slots, host state, runtimes) are the scheduler's.
        """
        results = self.check(PolicyHook.PLACEMENT, policies, context)
        violated: list[str] = []
        reasons: list[str] = []
        for policy, result in zip(policies, results, strict=True):
            if result.value is True:
                continue
            violated.append(policy.name)
            if result.error:
                reasons.append(f"{policy.name}: error: {result.error}")
            else:
                reasons.append(f"{policy.name}: {policy.fix or policy.description or 'is false'}")
        return PlacementCheck(eligible=not violated, violated=violated, reasons=reasons, results=results)

    def approval(self, policies: Sequence[Policy], context: Mapping[str, Any]) -> ApprovalDecision:
        """Strictest class over the approval policies (an error counts as ``owner``)."""
        if not policies:
            return ApprovalDecision(approval=ApprovalClass.CONTROLLER)
        results = self.check(PolicyHook.APPROVAL, policies, context)
        classes = [ApprovalClass(r.value) if r.error is None else ApprovalClass.OWNER for r in results]
        strictest = max(classes, key=_APPROVAL_RANK.__getitem__)
        names = [p.name for p, c in zip(policies, classes, strict=True) if c is strictest]
        return ApprovalDecision(approval=strictest, policies=names, results=results)

    def approval_class(self, policies: Sequence[Policy], context: Mapping[str, Any]) -> ApprovalClass:
        """Strictest class returned by the approval policies; ``controller`` when there are none."""
        return self.approval(policies, context).approval

    def qualify(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> bool | None:
        """All qualify policies true -> True; any false (or failing) -> False; no policies -> None."""
        if not policies:
            return None
        return all(r.value is True for r in self.check(PolicyHook.QUALIFY, policies, context, arms))

    def decide(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> DecidedResult:
        """Full ``stop_when: decided`` analysis (see :class:`~nacra.policy.results.DecidedResult`).

        Without qualify policies nothing is ever decided.
        """
        for policy in policies:
            if policy.hook is not PolicyHook.QUALIFY:
                raise InvalidRequest(
                    f"policy {policy.name!r} is {with_article(policy.hook.value)} policy, "
                    "not a qualify policy",
                    policy=policy.name,
                )
        if not policies:
            return DecidedResult(decided=False)
        shapes: list[PolicyShape] = []
        for policy in policies:
            self._verify_hash(policy)
            try:
                shapes.append(self._shape(policy))
            except InvalidRequest:
                # does not parse: it fails in every state, so nothing can be decided
                return DecidedResult(decided=False, policy_hashes=[p.hash for p in policies])
        return analyze(
            shapes,
            arms,
            self._variables(context),
            policy_hashes=[p.hash for p in policies],
            max_scenarios=self.max_decided_scenarios,
            max_evaluations=self.max_decided_evaluations,
            limits=self.limits,
        )

    def decided(
        self, policies: Sequence[Policy], arms: Mapping[str, ArmStats], context: Mapping[str, Any]
    ) -> bool:
        """True when :meth:`qualify` gives the same result for every way the remaining trials of each
        arm could turn out (``stop_when: decided``)."""
        return self.decide(policies, arms, context).decided

    def stop(
        self,
        stop_when: StopWhen,
        policies: Sequence[Policy],
        arms: Mapping[str, ArmStats],
        context: Mapping[str, Any],
    ) -> StopDecision:
        """Evaluate a campaign's ``stop_when`` for one task (``policies``: its qualify policies)."""
        if stop_when.mode == "complete":
            return StopDecision(
                mode="complete", stop=False, reason="stop_when: complete runs every planned trial"
            )
        if stop_when.mode == "decided":
            if not policies:
                return StopDecision(
                    mode="decided", stop=False, reason="no qualify policies are bound, so nothing is decided"
                )
            result = self.decide(policies, arms, context)
            if result.decided:
                reason = f"qualify is decided: {'qualified' if result.qualified else 'not qualified'}"
            elif result.settled:
                reason = "qualify is not decided yet; the settled arms cannot change it"
            else:
                reason = "qualify can still change"
            return StopDecision(
                mode="decided",
                stop=result.decided,
                stop_arms=result.settled,
                qualified=result.qualified,
                reason=reason if result.exhaustive else reason + " (search budget exceeded; conservative)",
                decided=result,
                policy_hashes=result.policy_hashes,
            )
        assert stop_when.expr is not None  # guaranteed by StopWhen
        try:
            result_expr = self.evaluate_expression(stop_when.expr, context, arms, name="stop_when")
        except InvalidRequest as exc:  # runs after verdict changes: report, never raise
            return StopDecision(
                mode="expr",
                stop=False,
                reason="stop_when expression does not compile (a parse error or a CEL limit)",
                error=exc.message,
            )
        stop = result_expr.value is True
        return StopDecision(
            mode="expr",
            stop=stop,
            stop_arms=sorted(arms) if stop else [],
            reason="stop_when expression is true" if stop else "stop_when expression is not true",
            error=result_expr.error,
            policy_hashes=[result_expr.hash],
        )

    def task_selected(self, expr: str | None, context: Mapping[str, Any]) -> PolicyResult | None:
        """Evaluate a campaign's ``tasks.expr`` for one task (``context`` holds ``task``, ``campaign``,
        ``params``). ``None`` when there is no expression; select the task only if ``value is True``
        (an error, e.g. a label the task lacks, does not select it)."""
        if expr is None:
            return None
        return self.evaluate_expression(expr, context, name="tasks.expr")

    # --------------------------------------------------------------------------- bindings

    def resolve(
        self, bindings: PolicyBindings, available: Mapping[str, Policy] | Iterable[Policy]
    ) -> dict[PolicyHook, list[Policy]]:
        """Look up a campaign's bound policy names. Raises ``InvalidRequest`` listing every unknown
        name and every policy bound to a hook it was not written for (``details["problems"]``)."""
        table = dict(available) if isinstance(available, Mapping) else {p.name: p for p in available}
        problems: list[str] = []
        out: dict[PolicyHook, list[Policy]] = {}
        for hook in PolicyHook:
            out[hook] = []
            for name in bindings.for_hook(hook):
                policy = table.get(name)
                if policy is None:
                    problems.append(f"policies.{hook.value}: no policy named {name!r}")
                elif policy.hook is not hook:
                    problems.append(
                        f"policies.{hook.value}: {name!r} is {with_article(policy.hook.value)} policy "
                        "(see its '// hook:' header)"
                    )
                else:
                    out[hook].append(policy)
        if problems:
            raise InvalidRequest(
                "campaign policy bindings are invalid: " + "; ".join(problems), problems=problems
            )
        return out

    def validate_campaign(
        self, spec: CampaignSpec, available: Mapping[str, Policy] | Iterable[Policy]
    ) -> list[str]:
        """Check a campaign's policy bindings and CEL expressions before it is applied.

        Raises ``InvalidRequest`` for unknown or mis-hooked policies and for CEL that does not parse
        or exceeds ``limits`` (``tasks.expr``, ``stop_when.expr``, bound policies). Returns warnings
        for things that are legal but probably mistakes (Plan.warnings).
        """
        bound = self.resolve(spec.policies, available)
        problems: list[str] = []
        for policies in bound.values():
            for policy in policies:
                try:
                    self.compile(policy)
                except InvalidRequest as exc:
                    problems.append(exc.message)
        for label, expr in (("tasks.expr", spec.tasks.expr), ("stop_when.expr", spec.stop_when.expr)):
            if expr is not None:
                try:
                    cel.check_limits(cel.parse(expr), self.limits)
                except InvalidRequest as exc:
                    problems.append(f"{label}: {exc.message}")
        if problems:
            raise InvalidRequest("campaign CEL is invalid: " + "; ".join(problems), problems=problems)

        warnings: list[str] = []
        qualify = bound[PolicyHook.QUALIFY]
        if spec.stop_when.mode == "decided" and not qualify:
            warnings.append("stop_when: decided has no qualify policies to decide; every trial will run")
        arm_names = {a.name for a in spec.arms}
        for policy in qualify:
            for leaf in self._shape(policy).leaves:
                for name in sorted(leaf.arms - arm_names):
                    warnings.append(
                        f"qualify policy {policy.name!r} reads arm {name!r}, which the campaign lacks"
                    )
        return list(dict.fromkeys(warnings))
