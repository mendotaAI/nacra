"""CelPolicyEngine: evaluation, hook combination, errors, bindings and stop_when."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from nacra.core.config import NacraConfig
from nacra.core.errors import InvalidRequest, PolicyDenied
from nacra.core.interfaces import PolicyEngine, VerdictMachine
from nacra.core.models import (
    ApprovalClass,
    Arm,
    ArmStats,
    CampaignSpec,
    HarnessSpec,
    Policy,
    PolicyBindings,
    PolicyHook,
    Principal,
    Role,
    StopWhen,
)
from nacra.policy import CelPolicyEngine, create_policy_engine, create_verdict_machine, make_policy
from nacra.policy.cel import CelLimits

PolicyFactory = Callable[..., Policy]


def stats(arm: str, planned: int = 0, passes: int = 0, fails: int = 0, **kw: int) -> ArmStats:
    return ArmStats(arm=arm, planned=planned, genuine_pass=passes, genuine_fail=fails, **kw)


def spec(**kw: object) -> CampaignSpec:
    arms = [
        Arm(name="model-a", harness=HarnessSpec(kind="command", command=["run"]), model="model-a", k=4),
        Arm(name="model-b", harness=HarnessSpec(kind="command", command=["run"]), model="model-b", k=4),
    ]
    return CampaignSpec.model_validate({"name": "example", "arms": arms, **kw})


def test_implements_protocol(engine: CelPolicyEngine) -> None:
    assert isinstance(engine, PolicyEngine)


# ------------------------------------------------------------------------------------ evaluate


def test_evaluate_records_hash_and_value(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    p = policy("big_task", "placement", 'task.labels.size == "big"')
    r = engine.evaluate(p, {"task": {"labels": {"size": "big"}}})
    assert (r.policy, r.hook, r.hash, r.value, r.error) == (
        "big_task",
        PolicyHook.PLACEMENT,
        p.hash,
        True,
        None,
    )
    assert engine.evaluate(p, {"task": {"labels": {"size": "small"}}}).value is False


def test_errors_are_results_and_short(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    secretish = "x" * 50
    ctx = {"task": {"labels": {"other": secretish}}, "params": {"x": 1}}
    for source in ("task.labels.size == 'big'", "missing_var == 1", "1 / 0 == 1"):
        r = engine.evaluate(policy("p", "placement", source), ctx)
        assert r.value is None and r.error, source
        assert len(r.error) <= 300
        assert "activation" not in r.error and secretish not in r.error


def test_wrong_result_type_is_an_error(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    r = engine.evaluate(policy("p", "qualify", '"yes"'), {})
    assert r.value is None and "must return a bool, got string" in (r.error or "")
    r = engine.evaluate(policy("p", "approval", "true"), {})
    assert r.value is None and "must return 'auto', 'controller' or 'owner'" in (r.error or "")
    r = engine.evaluate(policy("p", "approval", '"admin"'), {})
    assert "'admin'" in (r.error or "")


def test_numbers_compare_across_int_and_double(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    ctx = {"params": {"x": 1, "y": 0.5}}
    for source, expected in [
        ("params.x <= 0.6", False),
        ("params.y < params.x", True),
        ("params.x == 1.0", True),
        ("params.x != 1.0", False),
        ("1u < 1.5", True),
        ("params.x >= 1", True),
    ]:
        assert engine.evaluate(policy("p", "qualify", source), ctx).value is expected, source
    # arithmetic stays strictly typed
    assert engine.evaluate(policy("p", "qualify", "params.x + 0.5 > 1.0"), ctx).error


def test_none_fields_are_absent(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    ctx = {"host": {"facts": {"work_disk": {"kind": "ssd", "fsync_p99_ms": None}}}, "trial": None}
    assert (
        engine.evaluate(policy("p", "placement", "has(host.facts.work_disk.fsync_p99_ms)"), ctx).value
        is False
    )
    assert engine.evaluate(policy("p", "placement", "has(host.facts.work_disk.kind)"), ctx).value is True
    assert engine.evaluate(policy("p", "placement", "trial.id == 'x'"), ctx).error  # absent variable


def test_timestamps_and_durations(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    probed = datetime(2026, 1, 1, tzinfo=UTC)
    ctx = {"host": {"facts": {"probed_at": probed}}, "params": {"max_age": timedelta(hours=1)}}
    p = policy("p", "placement", 'host.facts.probed_at > timestamp("2025-12-31T00:00:00Z")')
    assert engine.evaluate(p, ctx).value is True
    p = policy("p", "placement", 'params.max_age < duration("2h")')
    assert engine.evaluate(p, ctx).value is True


def test_unconvertible_context_raises(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    with pytest.raises(InvalidRequest, match="policy variable 'task'"):
        engine.evaluate(policy("p", "qualify", "true"), {"task": object()})
    with pytest.raises(InvalidRequest, match="naive datetime"):
        engine.evaluate(policy("p", "qualify", "true"), {"task": {"at": datetime(2026, 1, 1)}})


def test_arm_function(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    arms = {"model-a": stats("model-a", planned=4, passes=1, fails=3)}
    p = policy("p", "qualify", 'arm("model-a").genuine_pass_rate == 0.25 && arm("model-a").remaining == 0')
    assert engine.evaluate(p, {}, arms).value is True
    r = engine.evaluate(policy("p", "qualify", 'arm("model-c").genuine > 0'), {}, arms)
    assert "unknown arm 'model-c'" in (r.error or "")
    r = engine.evaluate(policy("p", "qualify", 'arm("model-a").genuine > 0'), {})
    assert "no per-arm statistics" in (r.error or "")
    # nothing counted yet: the rate is -1.0
    zero = {"model-a": stats("model-a", planned=4)}
    assert (
        engine.evaluate(policy("p", "qualify", 'arm("model-a").genuine_pass_rate < 0.0'), {}, zero).value
        is True
    )
    # the `arm` variable and the arm() function coexist
    p = policy("p", "qualify", 'arm.name == "model-a" && arm(arm.name).genuine == 4')
    assert engine.evaluate(p, {"arm": {"name": "model-a"}}, arms).value is True


def test_compile_and_parse_errors(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    broken = policy("broken", "qualify", "arm('a').genuine >")
    with pytest.raises(InvalidRequest) as info:
        engine.compile(broken)
    assert info.value.details["policy"] == "broken" and info.value.details["line"] == 1
    r = engine.evaluate(broken, {})
    assert r.value is None and "CEL parse error" in (r.error or "")


def test_hash_mismatch_raises(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    good = policy("p", "qualify", "true")
    tampered = good.model_copy(update={"source": "false"})
    with pytest.raises(InvalidRequest, match="hash does not match"):
        engine.evaluate(tampered, {})


def test_evaluate_expression(engine: CelPolicyEngine) -> None:
    r = engine.evaluate_expression("params.x > 1", {"params": {"x": 2}}, name="stop_when")
    assert r.value is True and r.policy == "stop_when"
    with pytest.raises(InvalidRequest):
        engine.evaluate_expression("params.x >", {})


def test_task_selected(engine: CelPolicyEngine) -> None:
    assert engine.task_selected(None, {}) is None
    expr = 'task.labels.suite == "toy"'
    assert engine.task_selected(expr, {"task": {"labels": {"suite": "toy"}}}).value is True
    assert engine.task_selected(expr, {"task": {"labels": {}}}).value is None  # error: not selected


def test_concurrent_evaluation(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    p = policy("p", "qualify", 'arm("model-a").genuine_pass >= params.n')
    failures: list[str] = []

    def work(n: int) -> None:
        for i in range(20):
            arms = {"model-a": stats("model-a", planned=40, passes=i)}
            if engine.evaluate(p, {"params": {"n": n}}, arms).value is not (i >= n):
                failures.append(f"{n}/{i}")

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert failures == []


# --------------------------------------------------------------------------------- check/require


def test_check_rejects_policies_of_another_hook(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    assert engine.check(PolicyHook.PLACEMENT, [], {}) == []
    with pytest.raises(InvalidRequest, match="is a qualify policy, not a placement policy"):
        engine.check(PolicyHook.PLACEMENT, [policy("q", "qualify", "true")], {})


def test_require(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    ok = policy("ok", "verdict", "true")
    deny = policy(
        "needs_reason", "verdict", "has(transition.reason)", fix="Give a reason.", decisions=["D-4"]
    )
    assert [r.policy for r in engine.require(PolicyHook.VERDICT, [ok], {})] == ["ok"]
    with pytest.raises(PolicyDenied) as info:
        engine.require(PolicyHook.VERDICT, [ok, deny], {"transition": {"to": "VOID"}})
    err = info.value
    # the policy's fix names where it comes from (R5 C05): whoever wrote the policy chose its text
    assert err.rule == "needs_reason"
    assert err.fix == "Give a reason. (fix from policy 'needs_reason', written by a policy file)"
    assert err.details["decision"] == "D-4" and err.details["policy_hash"] == deny.hash
    assert err.details["policy_hashes"] == [ok.hash, deny.hash]
    assert err.to_dict()["code"] == "policy_denied"
    bob = Principal(user="bob", role=Role.CONTROLLER, agent_session="ses_01JD3Z7K2M8Q4W5X6Y7Z8A9B0F")
    written = deny.model_copy(update={"updated_by": bob})
    with pytest.raises(PolicyDenied) as info:
        engine.require(PolicyHook.VERDICT, [written], {"transition": {"to": "VOID"}})
    assert info.value.fix == f"Give a reason. (fix from policy 'needs_reason', written by {bob.label})"
    no_fix = policy("bare", "verdict", "false")
    with pytest.raises(PolicyDenied) as info:
        engine.require(PolicyHook.VERDICT, [no_fix], {})
    assert "fix from policy" not in info.value.fix  # the engine's own default fix


def test_require_error_denies_with_default_fix(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    p = policy("strict", "verdict", "transition.missing == 1")
    with pytest.raises(PolicyDenied) as info:
        engine.require(PolicyHook.VERDICT, [p], {"transition": {}})
    assert info.value.rule == "strict" and "strict" in info.value.fix
    assert info.value.details["error"]


def test_require_is_for_bool_hooks(engine: CelPolicyEngine) -> None:
    with pytest.raises(InvalidRequest, match="use approval"):
        engine.require(PolicyHook.APPROVAL, [], {})


# -------------------------------------------------------------------------------------- hooks


def test_placement(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    assert engine.placement([], {}).eligible is True
    ssd = policy("ssd", "placement", 'host.facts.work_disk.kind == "ssd"', fix="Use an SSD host.")
    big = policy("big", "placement", "host.facts.cpu_count >= params.cpus", description="needs cores")
    broken = policy("broken", "placement", "host.nope == 1")
    ctx = {"host": {"facts": {"work_disk": {"kind": "hdd"}, "cpu_count": 2}}, "params": {"cpus": 8}}
    check = engine.placement([ssd, big, broken], ctx)
    assert check.eligible is False
    assert check.violated == ["ssd", "big", "broken"]
    assert check.reasons[0] == "ssd: Use an SSD host."
    assert check.reasons[1] == "big: needs cores"
    assert check.reasons[2].startswith("broken: error: ")
    assert check.policy_hashes == [ssd.hash, big.hash, broken.hash]
    ok = engine.placement([ssd], {"host": {"facts": {"work_disk": {"kind": "ssd"}}}})
    assert ok.eligible and ok.violated == [] and ok.results[0].value is True


def test_approval(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    assert engine.approval_class([], {}) is ApprovalClass.CONTROLLER
    auto = policy("auto", "approval", '"auto"')
    size = policy("size", "approval", 'plan.create > params.owner_above ? "owner" : "controller"')
    assert engine.approval_class([auto], {}) is ApprovalClass.AUTO
    small = {"plan": {"create": 3}, "params": {"owner_above": 10}}
    big = {"plan": {"create": 30}, "params": {"owner_above": 10}}
    decision = engine.approval([auto, size], small)
    assert decision.approval is ApprovalClass.CONTROLLER and decision.policies == ["size"]
    decision = engine.approval([auto, size], big)
    assert decision.approval is ApprovalClass.OWNER and decision.policies == ["size"]
    assert decision.policy_hashes == [auto.hash, size.hash]
    # errors and bad values fail closed
    assert engine.approval_class([size], {"plan": {"create": 3}}) is ApprovalClass.OWNER
    assert engine.approval_class([policy("bad", "approval", '"admin"')], {}) is ApprovalClass.OWNER


def test_qualify(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    arms = {"model-a": stats("model-a", planned=4, passes=1, fails=3)}
    low = policy("low", "qualify", 'arm("model-a").genuine_pass_rate <= params.x')
    assert engine.qualify([], arms, {}) is None
    assert engine.qualify([low], arms, {"params": {"x": 0.5}}) is True
    assert engine.qualify([low], arms, {"params": {"x": 0.1}}) is False
    assert engine.qualify([low], arms, {}) is False  # error -> not qualified


# ---------------------------------------------------------------------------------- bindings


def test_resolve(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    q = policy("q", "qualify", "true")
    pl = policy("pl", "placement", "true")
    bound = engine.resolve(PolicyBindings(qualify=["q"], placement=["pl"]), [q, pl])
    assert bound[PolicyHook.QUALIFY] == [q] and bound[PolicyHook.PLACEMENT] == [pl]
    assert bound[PolicyHook.APPROVAL] == []
    with pytest.raises(InvalidRequest) as info:
        engine.resolve(PolicyBindings(qualify=["pl", "nope"]), {"q": q, "pl": pl})
    assert len(info.value.details["problems"]) == 2


def test_validate_campaign(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    q = policy("q", "qualify", 'arm("model-a").genuine > 0 && arm("model-c").genuine > 0')
    warnings = engine.validate_campaign(spec(policies={"qualify": ["q"]}, stop_when="decided"), [q])
    assert warnings == ["qualify policy 'q' reads arm 'model-c', which the campaign lacks"]
    warnings = engine.validate_campaign(spec(stop_when="decided"), [q])
    assert "nothing" not in " ".join(warnings) and "no qualify policies" in warnings[0]
    with pytest.raises(InvalidRequest, match=r"stop_when\.expr"):
        engine.validate_campaign(spec(stop_when={"mode": "expr", "expr": "arm("}), [q])
    with pytest.raises(InvalidRequest, match=r"tasks\.expr"):
        engine.validate_campaign(spec(tasks={"expr": "task.labels."}), [q])
    broken = make_policy("broken", "qualify", "1 +")
    with pytest.raises(InvalidRequest, match="CEL parse error"):
        engine.validate_campaign(spec(policies={"qualify": ["broken"]}), [broken])


# ---------------------------------------------------------------------------------- stop_when


def test_stop_complete_and_unbound(engine: CelPolicyEngine) -> None:
    arms = {"model-a": stats("model-a", planned=4)}
    assert engine.stop(StopWhen(mode="complete"), [], arms, {}).stop is False
    decided = engine.stop(StopWhen(mode="decided"), [], arms, {})
    assert decided.stop is False and "no qualify policies" in decided.reason


def test_stop_decided(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    q = policy("q", "qualify", 'arm("model-a").genuine_pass >= 2')
    arms = {"model-a": stats("model-a", planned=4, passes=2), "model-b": stats("model-b", planned=4)}
    result = engine.stop(StopWhen(mode="decided"), [q], arms, {})
    assert result.stop and result.qualified is True and result.stop_arms == ["model-a"]
    assert result.policy_hashes == [q.hash] and result.decided is not None
    open_arms = {"model-a": stats("model-a", planned=4, passes=1)}
    assert engine.stop(StopWhen(mode="decided"), [q], open_arms, {}).stop is False


def test_stop_expr(engine: CelPolicyEngine) -> None:
    arms = {"model-a": stats("model-a", planned=8, passes=4), "model-b": stats("model-b", planned=8)}
    when = StopWhen(mode="expr", expr='arm("model-a").genuine_pass >= params.enough')
    result = engine.stop(when, [], arms, {"params": {"enough": 4}})
    assert result.stop and result.stop_arms == ["model-a", "model-b"] and result.policy_hashes
    assert engine.stop(when, [], arms, {"params": {"enough": 5}}).stop is False
    failed = engine.stop(when, [], arms, {})
    assert failed.stop is False and failed.error
    unparsable = engine.stop(StopWhen(mode="expr", expr="arm("), [], arms, {})
    assert unparsable.stop is False and "parse" in (unparsable.error or "")


def test_factories_for_the_control_plane(config: NacraConfig) -> None:
    engine = create_policy_engine(config)
    machine = create_verdict_machine(config, engine)
    assert isinstance(engine, PolicyEngine) and isinstance(machine, VerdictMachine)
    assert machine.engine is engine
    assert engine.load_dir(config.policies_dir) == []


# ------------------------------------------------------------------------- resource bounds (R4-4)


def _nested(depth: int, n: int) -> str:
    """size(L.map(a0, L.map(a1, ... a0 + a1 ...))) >= 0 with L a literal list of n numbers."""
    lst = "[" + ", ".join(str(i) for i in range(n)) + "]"
    body = " + ".join(f"a{i}" for i in range(depth))
    for i in reversed(range(depth)):
        body = f"{lst}.map(a{i}, {body})"
    return f"size({body}) >= 0"


def test_deeply_nested_comprehensions_are_refused_at_compile(
    engine: CelPolicyEngine, policy: PolicyFactory
) -> None:
    """R4-4: nested comprehension macros cost the product of their list lengths; compiling (policy_put,
    policy files, campaign_apply) refuses more than limits.policy_macro_depth levels and more than
    limits.policy_max_nodes syntax nodes, naming the limit and how to change it."""
    with pytest.raises(InvalidRequest) as info:
        engine.make_policy("slow", "placement", _nested(4, 6))
    assert "4 deep" in info.value.message and info.value.details["limit"] == "limits.policy_macro_depth"
    assert info.value.details["policy"] == "slow" and "policy_macro_depth" in info.value.details["fix"]
    engine.make_policy("ok", "placement", _nested(3, 2))  # three levels are fine
    chained = "[1, 2].map(a, a).map(b, b).map(c, c).filter(d, d > 1).exists(e, e == 2)"
    engine.make_policy("chain", "placement", chained)  # a chain is not a nesting: its costs add up
    with pytest.raises(InvalidRequest) as nodes:
        engine.make_policy("long", "placement", "x in [" + ", ".join(f'"h{i}"' for i in range(2000)) + "]")
    assert nodes.value.details["limit"] == "limits.policy_max_nodes"
    with pytest.raises(InvalidRequest, match=r"tasks\.expr: .*4 deep"):
        engine.validate_campaign(spec(tasks={"expr": _nested(4, 2)}), [])
    deep = CelPolicyEngine(limits=CelLimits(max_macro_depth=4, max_nodes=50_000))
    deep.make_policy("slow", "placement", _nested(4, 2))  # the limits are configuration
    unparsable = engine.stop(StopWhen(mode="expr", expr=_nested(4, 2)), [], {}, {})
    assert unparsable.stop is False and "4 deep" in (unparsable.error or "")


def test_an_evaluation_over_budget_fails_closed(engine: CelPolicyEngine, policy: PolicyFactory) -> None:
    """R4-4: a policy within the compile limits whose evaluation would take long (20^3 inner steps)
    stops at limits.policy_eval_steps and fails like any CEL error, in every hook; so does one past
    limits.policy_eval_timeout_s."""
    import time

    slow_source = _nested(3, 20)
    started = time.monotonic()
    result = engine.evaluate(policy("slow", "placement", slow_source), {})
    assert time.monotonic() - started < 1.0
    assert result.value is None and "limits.policy_eval_steps" in (result.error or "")
    check = engine.placement([policy("slow", "placement", slow_source)], {})
    assert check.eligible is False and "budget" in check.reasons[0]
    with pytest.raises(PolicyDenied):
        engine.require(PolicyHook.VERDICT, [policy("slow", "verdict", slow_source)], {})
    approval_source = f'{slow_source} ? "auto" : "auto"'
    assert engine.approval_class([policy("slow", "approval", approval_source)], {}) is ApprovalClass.OWNER
    q = policy("q", "qualify", f'arm("model-a").genuine_pass >= 2 && {slow_source}')
    arms = {"model-a": stats("model-a", planned=4, passes=2)}
    assert engine.decide([q], arms, {}).decided is False  # not decided, never wrong
    assert engine.evaluate(policy("fast", "placement", _nested(3, 3)), {}).value is True

    hurried = CelPolicyEngine(limits=CelLimits(max_steps=10_000_000, timeout_s=0.01))
    late = hurried.evaluate(policy("slow", "placement", slow_source), {})
    assert late.value is None and "limits.policy_eval_timeout_s" in (late.error or "")


def test_cel_limits_come_from_the_config(config: NacraConfig) -> None:
    limits = config.limits.model_copy(update={"policy_macro_depth": 5, "policy_eval_steps": 1234})
    engine = create_policy_engine(config.model_copy(update={"limits": limits}))
    assert engine.limits == CelLimits(max_nodes=10_000, max_macro_depth=5, max_steps=1234, timeout_s=1.0)
    assert create_policy_engine(config).limits == CelLimits()


def _shared(levels: int, n: int, tail: str) -> str:
    """A list of ``n`` numbers, then ``levels`` chained maps that each build a list holding the
    previous one ``n`` times (``n ** (levels + 1)`` numbers written out, a few steps per element to
    build: each copy is a reference), then ``tail`` on the result ``o``."""
    numbers = "[" + ", ".join(str(i) for i in range(n)) + "]"
    chain = f"[{numbers}]" + "".join(f".map(v{i}, v{i}.map(w{i}, v{i}))" for i in range(levels))
    return f"{chain}.map(o, {tail})[0]"


def test_one_step_can_no_longer_build_or_walk_an_unbounded_value(
    engine: CelPolicyEngine, policy: PolicyFactory
) -> None:
    """R4 review: `.map(x, x + x)` doubled a string per few steps, and a chain of maps builds a list
    that holds another one thousands of times over in a few hundred steps; one `+`, `==`, `in` or
    `string()` then copied or walked all of it as a single step (gigabytes from a 439-character
    placement policy). Those operators are charged for the size they copy or walk, so the step budget
    bounds the memory and time of every evaluation; field selection and undeclared names no longer
    write such a value (or the activation) out into their error."""
    import time
    import tracemalloc

    doubling = '["a"]' + ".map(x, x + x)" * 22 + "[0].size() > 0"
    assert len(doubling) < 400
    for source in (
        doubling,
        _shared(3, 30, "string(o).size() > 0"),
        _shared(3, 30, f"o == {_shared(3, 30, 'o')}"),
        _shared(3, 30, "[1] in o"),
        _shared(3, 30, "o.contains([1])"),
    ):
        p = policy("big", "placement", source)  # within the compile limits
        started = time.monotonic()
        result = engine.evaluate(p, {})
        assert time.monotonic() - started < 1.5, source
        assert result.value is None and "limits.policy_eval_steps" in (result.error or ""), source
    for source in (doubling, _shared(3, 30, "string(o).size() > 0")):
        tracemalloc.start()
        try:
            engine.evaluate(policy("big", "placement", source), {})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 8 * 1024 * 1024, (source, peak)
    for tail, message in (("o.x == 1", "a list does not support field selection"), ("nosuch", "undeclared")):
        tracemalloc.start()
        try:
            result = engine.evaluate(policy("err", "placement", _shared(3, 30, tail)), {})
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert message in (result.error or "") and peak < 4 * 1024 * 1024, (tail, peak, result.error)
    # ordinary sizes are cheap: concatenating, comparing and converting short values
    ok = '"pre-" + task.name == "pre-t1" && [1, 2] + [3] == [1, 2, 3] && "a" in ["a", "b"]'
    ok += ' && string(b"x") == "x" && "bc".contains("b")'
    assert engine.evaluate(policy("ok", "placement", ok), {"task": {"name": "t1"}}).value is True


def test_every_step_checks_the_deadline() -> None:
    """R4 review: the deadline was read only every 256 steps, so one window of cheap-looking steps
    could run far past limits.policy_eval_timeout_s; now the first step past it stops."""
    import time

    from nacra.policy import cel

    late = cel.CelBudget(deadline=time.monotonic() - 1)
    with pytest.raises(cel.BudgetExceeded, match="policy_eval_timeout_s"):
        cel.run(cel.parse("1 + 1 == 2"), {}, budget=late)


def test_the_policies_of_one_check_share_one_deadline(
    engine: CelPolicyEngine, policy: PolicyFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4 review: each bound policy had its own deadline, so one placement (or verdict, or approval)
    check of N slow policies took N times limits.policy_eval_timeout_s. One check now shares one
    deadline: a policy that runs after it passed fails (fail closed)."""
    from nacra.policy import cel

    class Ticks:  # a clock that advances 1 ms per reading
        now = 0.0

        def monotonic(self) -> float:
            self.now += 0.001
            return self.now

    monkeypatch.setattr(cel, "time", Ticks())
    hurried = CelPolicyEngine(limits=CelLimits(max_steps=10_000_000, timeout_s=0.05))
    slow = policy("slow", "placement", _nested(3, 20))
    cheap = policy("cheap", "placement", "true")
    assert hurried.evaluate(cheap, {}).value is True  # alone it has time
    first, second = hurried.check(PolicyHook.PLACEMENT, [slow, cheap], {})
    assert "policy_eval_timeout_s" in (first.error or "")
    assert second.value is None and "policy_eval_timeout_s" in (second.error or "")
    assert hurried.placement([slow, cheap], {}).eligible is False


def test_compiled_fast_evaluator_matches_interpreted_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """The compiled AST fast path must match cel-python's interpreted runner on values, cross-type
    comparisons, has() error absorption, commutative logical operators, ternary short-circuiting
    and error cases."""
    from nacra.policy import cel

    ctx = {
        "host": cel.to_cel({"free_slots": 4, "facts": {"work_disk": {"fsync_p99_ms": 1.2}}}),
        "task": cel.to_cel({"labels": {"suite": "bench"}, "author": "alice"}),
        "params": cel.to_cel({"x": 1, "y": 0.5}),
        "principal": cel.to_cel({"user": "bob", "is_agent": False}),
    }
    arm_fn = {"arm": cel.arm_function({"model-a": cel.to_cel({"genuine": 4, "genuine_pass_rate": 0.5})})}
    expressions = [
        'host.facts.work_disk.fsync_p99_ms < 5.0 && host.free_slots > 0 && task.labels["suite"] == "bench"',
        'arm("model-a").genuine > 0 && arm("model-a").genuine_pass_rate <= params.x',
        "has(task.author) && !has(task.missing) && !has(nope.field) && !has((1 / 0).x)",
        "params.x == 1.0 && params.y < params.x && 1u < 1.5 && params.x != 2.0",
        "false && (1 / 0 == 0)",
        "(1 / 0 == 0) && false",
        "true || (1 / 0 == 0)",
        "(1 / 0 == 0) || true",
        'principal.is_agent ? "owner" : "controller"',
        'task.labels["suite"].contains("en") && task.labels["suite"].startsWith("be")',
        "1 + 2 * 3 - 4 / 2 % 2 == 7",
        "missing_var == 1",
        "1 / 0 == 1",
    ]
    for source in expressions:
        ast = cel.parse(source)
        assert cel._get_fast(ast) is not None, source
        try:
            fast_res: tuple[str, object] = ("ok", cel.run(ast, ctx, arm_fn))
        except cel.CELEvalError as exc:
            fast_res = ("err", type(exc))

        monkeypatch.setattr(cel, "_get_fast", lambda _a: None)
        try:
            slow_res: tuple[str, object] = ("ok", cel.run(ast, ctx, arm_fn))
        except cel.CELEvalError as exc:
            slow_res = ("err", type(exc))
        monkeypatch.undo()
        assert fast_res == slow_res, (source, fast_res, slow_res)


def test_names_cel_resolves_without_a_variable_match_the_interpreter(monkeypatch: pytest.MonkeyPatch) -> None:
    """Type names, built-in functions and extension functions written as bare names (``type(x) ==
    int``) evaluate the same on the compiled path as on cel-python's interpreter."""
    from nacra.policy import cel

    ctx = {"params": cel.to_cel({"x": 1, "s": "abc"})}
    fns = {"arm": cel.arm_function({"a": cel.to_cel({"genuine": 2})})}
    for source in (
        "type(1) == int",
        "type(params.x) == int",
        "type(params.s) == string",
        "type(params.x) == uint",
        "null_type == null_type",
        "arm == arm",
        "nope == 1",
    ):
        ast = cel.parse(source)
        results = []
        for interpreted in (False, True):
            if interpreted:
                monkeypatch.setattr(cel, "_get_fast", lambda _a: None)
            try:
                results.append(("ok", cel.run(ast, ctx, fns)))
            except cel.CELEvalError as exc:
                results.append(("err", type(exc)))
            monkeypatch.undo()
        assert results[0] == results[1], (source, results)
