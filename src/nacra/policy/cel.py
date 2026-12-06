"""CEL runtime for Nacra policies, built on cel-python (``import celpy``).

Everything that touches cel-python directly lives here, so the rest of the policy module works with
plain Python values:

* :func:`parse` turns CEL source into an AST (cached by source text, thread-safe).
* :func:`to_cel` converts Python values, enums, datetimes and pydantic models into CEL values. Map
  entries whose value is ``None`` are dropped: a fact that is not known is *absent* (test it with
  ``has(host.facts.work_disk.fsync_p99_ms)``), never ``null``.
* :func:`check_limits` refuses an AST over the node budget or with comprehension macros nested
  deeper than the limit (:class:`CelLimits`, from ``limits.policy_*``).
* :func:`run` evaluates an AST (or any sub-tree of one) against variables and extension functions,
  under a step budget and a deadline (:class:`CelLimits`); past either it raises
  :class:`BudgetExceeded`, which every hook treats as a failed evaluation (fail closed). Operators
  whose work grows with their operands (``+``, ``==`` of lists, ``in``, ``string()``) take steps
  for the size they copy or walk, so the budget bounds memory as well as time.
* :func:`arm_function` builds the ``arm(name)`` extension function over per-arm statistics.
* :func:`describe_error` turns cel-python errors into short messages that never contain the
  evaluation context.

Numbers compare across ``int``, ``uint`` and ``double`` (``1 == 1.0``, ``2 < 2.5``), as the current
CEL specification defines. cel-python 0.5 would otherwise report "no matching overload", so a policy
such as ``arm("model-a").genuine_pass_rate <= params.x`` would fail just because a campaign wrote
``x: 1`` instead of ``x: 1.0``. Arithmetic stays strictly typed (use ``double(n)``).
"""

from __future__ import annotations

import logging
import operator
import re
import threading
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Any

import celpy
import lark
from celpy import celtypes
from celpy.evaluation import (
    Activation,
    CELEvalError,
    Evaluator,
    NameContainer,
    base_functions,
    bool_eq,
    bool_ge,
    bool_gt,
    bool_le,
    bool_lt,
    bool_ne,
)
from pydantic import BaseModel

from nacra.core.config import LimitConfig
from nacra.core.errors import InvalidRequest

__all__ = [
    "COMPARISONS",
    "DEFAULT_LIMITS",
    "MACROS",
    "BudgetExceeded",
    "CELEvalError",
    "CelBudget",
    "CelFunction",
    "CelLimits",
    "arm_function",
    "check_limits",
    "describe_error",
    "from_cel",
    "parse",
    "run",
    "to_cel",
]

CelFunction = Callable[..., Any]
"""A CEL extension function: takes and returns CEL values (or a ``CELEvalError``)."""

_ENV = celpy.Environment()
# cel-python logs each operation with its operands written out at DEBUG; a policy's values can be far
# larger written out than the steps they took to build, so nacrad's DEBUG level never reaches it.
logging.getLogger("celpy").setLevel(logging.INFO)
_PARSE_LOCK = threading.Lock()
_AST_CACHE: dict[str, lark.Tree] = {}
_FAST_CACHE: dict[int, tuple[weakref.ref[lark.Tree], Any]] = {}
_AST_CACHE_MAX = 4096
_ERROR_MAX = 300

_NUMBERS = (celtypes.IntType, celtypes.UintType, celtypes.DoubleType)
_NUM_TYPES = frozenset(_NUMBERS)
_CEL_PASSTHROUGH_TYPES = frozenset(
    {
        celtypes.IntType,
        celtypes.UintType,
        celtypes.DoubleType,
        celtypes.BoolType,
        celtypes.StringType,
        celtypes.MapType,
        celtypes.ListType,
        celtypes.BytesType,
        celtypes.TimestampType,
        celtypes.DurationType,
    }
)
_VALID_MAP_KEY_TYPES = frozenset(
    {celtypes.IntType, celtypes.UintType, celtypes.BoolType, celtypes.StringType, str}
)
_CEL_TRUE = celtypes.BoolType(True)
_CEL_FALSE = celtypes.BoolType(False)
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_MISSING = object()
_DEADLINE_CHECK_STRIDE = 64


# ============================================================================== numeric comparison


def _py_number(value: Any) -> int | float:
    return float(value) if isinstance(value, celtypes.DoubleType) else int(value)


def _comparison(base: CelFunction, op: Callable[[Any, Any], bool]) -> CelFunction:
    """Wrap a cel-python comparison so ``int``/``uint``/``double`` operands compare by value.

    Python compares ``int`` with ``float`` exactly, so no precision is lost for large integers.
    Everything else (errors, same-type operands, other types) goes to cel-python unchanged.
    """

    def compare(a: Any, b: Any) -> Any:
        if isinstance(a, _NUMBERS) and isinstance(b, _NUMBERS) and type(a) is not type(b):
            return celtypes.BoolType(op(_py_number(a), _py_number(b)))
        return base(a, b)

    compare.__name__ = base.__name__
    compare.__doc__ = f"{base.__name__} with cross-type numeric comparison."
    return compare


COMPARISONS: dict[str, CelFunction] = {
    "_<_": _comparison(bool_lt, operator.lt),
    "_<=_": _comparison(bool_le, operator.le),
    "_>_": _comparison(bool_gt, operator.gt),
    "_>=_": _comparison(bool_ge, operator.ge),
    "_==_": _comparison(bool_eq, operator.eq),
    "_!=_": _comparison(bool_ne, operator.ne),
}
"""Comparison operators installed into every evaluation (see the module docstring)."""


# ========================================================================================= limits

_LIMIT_DEFAULTS = LimitConfig()


@dataclass(frozen=True, slots=True)
class CelLimits:
    """Resource bounds of CEL policies and expressions (``limits.policy_*`` in ``config.yaml``). They
    bound the work one evaluation can cost the control plane; they are not policy rules.

    * ``max_nodes``: syntax-tree nodes an expression may have (checked when it is compiled: at
      ``policy_put``, when policy files load and when a campaign is applied).
    * ``max_macro_depth``: how deep comprehension macros (``map``, ``filter``, ``all``, ``exists``,
      ``exists_one``) may nest inside each other's bodies (also at compile); their cost is the
      product of the list lengths.
    * ``max_steps``: evaluator steps (syntax-tree visits, macro bodies included) one evaluation may
      take; past it the evaluation fails.
    * ``timeout_s``: wall-clock time one evaluation may take (a ``stop_when: decided`` analysis
      shares one deadline); past it the evaluation fails.
    """

    max_nodes: int = _LIMIT_DEFAULTS.policy_max_nodes
    max_macro_depth: int = _LIMIT_DEFAULTS.policy_macro_depth
    max_steps: int = _LIMIT_DEFAULTS.policy_eval_steps
    timeout_s: float = _LIMIT_DEFAULTS.policy_eval_timeout_s


DEFAULT_LIMITS = CelLimits()
"""The defaults of ``LimitConfig.policy_*`` (one place to change them), used where no configured
limits are passed."""

MACROS = frozenset({"map", "filter", "all", "exists", "exists_one", "reduce"})
"""Comprehension macros: their body runs once per element of the list or map they are called on."""


class BudgetExceeded(Exception):
    """A CEL evaluation went past its step budget or deadline (:class:`CelLimits`)."""


class CelBudget:
    """Steps and time left for one evaluation. ``deadline`` (a ``time.monotonic()`` value) defaults
    to ``limits.timeout_s`` from now; several evaluations can share one (a ``decided`` analysis, the
    policies of one :meth:`~nacra.policy.engine.CelPolicyEngine.check`)."""

    __slots__ = ("_since_check", "deadline", "limits", "steps_left")

    def __init__(self, limits: CelLimits = DEFAULT_LIMITS, *, deadline: float | None = None) -> None:
        self.limits = limits
        self.steps_left = limits.max_steps
        self.deadline = time.monotonic() + limits.timeout_s if deadline is None else deadline
        self._since_check = _DEADLINE_CHECK_STRIDE  # check the deadline on the first charge

    def check_deadline(self) -> None:
        self._since_check = 0
        if time.monotonic() > self.deadline:
            raise BudgetExceeded(
                f"evaluation took longer than {self.limits.timeout_s:g} s (limits.policy_eval_timeout_s)"
            )

    def step(self) -> None:
        self.charge(1)

    def charge(self, steps: int) -> None:
        """Take ``steps`` (a syntax-tree visit is one; see :data:`SIZE_ITEMS_PER_STEP`)."""
        self.steps_left -= steps
        if self.steps_left < 0:
            raise BudgetExceeded(
                f"evaluation exceeded its budget of {self.limits.max_steps} steps "
                "(limits.policy_eval_steps): nest fewer map/filter/all/exists over long lists, and "
                "build, compare or convert shorter lists and strings"
            )
        self._since_check += steps
        if self._since_check >= _DEADLINE_CHECK_STRIDE:
            self.check_deadline()


SIZE_ITEMS_PER_STEP = 8
"""List items and map entries one step pays for in an operation that builds or walks a value."""
SIZE_CHARS_PER_STEP = 64
"""Characters (of strings) or bytes one step pays for in such an operation."""


def _charge_size(budget: CelBudget, values: Sequence[Any], *, deep: bool) -> None:
    """Charge ``budget`` for the size of ``values``: one step per :data:`SIZE_ITEMS_PER_STEP` list
    items and map entries and per :data:`SIZE_CHARS_PER_STEP` characters or bytes, of the values
    themselves (``deep=False``: what a concatenation copies) or of everything inside them (``True``:
    what a comparison, a membership test or ``string()`` walks). The walk stops as soon as the steps
    left are spent, so a value that holds one list many times over (cheap to build: each copy is a
    reference) costs at most the budget to measure, never its full expanded size."""
    room = budget.steps_left
    items = chars = 0
    stack = list(values)
    while stack:
        value = stack.pop()
        if isinstance(value, str | bytes):
            chars += len(value)
        elif isinstance(value, Mapping | list | tuple):
            items += len(value)
        else:
            continue
        if items // SIZE_ITEMS_PER_STEP + chars // SIZE_CHARS_PER_STEP > room:
            break  # spent: charging raises
        if deep and isinstance(value, Mapping):
            stack.extend(value.keys())
            stack.extend(value.values())
        elif deep and isinstance(value, list | tuple):
            stack.extend(value)
    budget.charge(items // SIZE_ITEMS_PER_STEP + chars // SIZE_CHARS_PER_STEP)


_CONTAINERS = (Mapping, list, tuple)


def _sized_functions(budget: CelBudget, base: Mapping[str, CelFunction]) -> dict[str, CelFunction]:
    """The operators and functions whose work grows with the size of their operands, charging
    ``budget`` for it before they run (see :func:`_charge_size`): ``+`` copies both operands,
    ``==``/``!=`` of two lists or maps and ``in``/``contains`` on a list walk them, ``in`` and
    ``contains`` on a string scan it, and ``string()`` of a list, map or bytes writes it out.
    Without this one step could double a string (``.map(x, x + x)``) or compare a list that holds
    another one thousands of times over."""

    def add(a: Any, b: Any) -> Any:
        if isinstance(a, str | bytes | list) and isinstance(b, str | bytes | list):
            _charge_size(budget, (a, b), deep=False)
        return base["_+_"](a, b)

    def compare(name: str) -> CelFunction:
        def sized(a: Any, b: Any) -> Any:
            if isinstance(a, _CONTAINERS) and isinstance(b, _CONTAINERS):
                _charge_size(budget, (a, b), deep=True)
            return base[name](a, b)

        sized.__name__ = name
        return sized

    def scanned(container: Any, item: Any) -> None:
        if isinstance(container, list | tuple):  # compares the item with every element
            _charge_size(budget, (container, item), deep=True)
        elif isinstance(container, str | bytes):  # a substring search
            _charge_size(budget, (container, item), deep=False)

    def member_in(item: Any, container: Any) -> Any:
        scanned(container, item)
        return base["_in_"](item, container)

    def contains(container: Any, *args: Any) -> Any:
        if len(args) == 1:
            scanned(container, args[0])
        return base["contains"](container, *args)

    def string(*args: Any) -> Any:
        if len(args) == 1 and isinstance(args[0], (*_CONTAINERS, bytes)):
            _charge_size(budget, args, deep=True)
        return base["string"](*args)

    return {
        "_+_": add,
        "_==_": compare("_==_"),
        "_!=_": compare("_!=_"),
        "_in_": member_in,
        "contains": contains,
        "string": string,
    }


class _QuietActivation(Activation):
    """cel-python's activation, without its variables in ``repr``: cel-python writes the whole
    activation into the message of an undeclared name, and a variable can hold a value whose text
    is far larger than the steps it took to build (a list holding another one many times over).
    :func:`describe_error` cuts that part off anyway."""

    def __repr__(self) -> str:
        return "Activation(...)"

    def clone(self) -> Activation:
        clone = _QuietActivation()
        clone.identifiers = self.identifiers.clone()
        clone.functions = self.functions.copy()
        clone.package = self.package
        return clone

    def nested_activation(self, annotations: Any = None, vars: Any = None) -> Activation:
        return _QuietActivation(
            annotations=annotations, vars=vars, functions=self.functions, package=self.package, based_on=self
        )


class _BudgetedEvaluator(Evaluator):
    """cel-python's evaluator charging one step per syntax-tree visit, macro bodies included."""

    def __init__(self, ast: lark.Tree, activation: Any, budget: CelBudget) -> None:
        super().__init__(ast, activation)
        self.budget = budget

    def sub_evaluator(self, ast: lark.Tree) -> Evaluator:
        return _BudgetedEvaluator(ast, self.activation, self.budget)

    def _visit_tree(self, tree: lark.Tree) -> Any:
        self.budget.step()
        return super()._visit_tree(tree)

    def member_dot(self, tree: lark.Tree) -> Any:
        """``e.f``: cel-python's field selection, except that selecting a field of a value that has
        none (a list, a number) names the value's type, not its whole text (see
        :class:`_QuietActivation`)."""
        member_tree, name_token = tree.children
        member = self.visit(member_tree)
        name = str(name_token)
        if isinstance(member, CELEvalError):
            return member
        if isinstance(member, NameContainer):
            if name in member:
                return member[name].value
            return CELEvalError(f"No {name!r} in bindings {sorted(member.keys())}", KeyError, None, tree=tree)
        if isinstance(member, celtypes.MessageType):
            return member.get(name)
        if isinstance(member, celtypes.MapType):
            try:
                return member[name]
            except KeyError:
                return CELEvalError(f"no such member in mapping: {name!r}", KeyError, None, tree=tree)
        message = f"a {cel_type_name(member)} does not support field selection ({name!r})"
        return CELEvalError(message, TypeError, None, tree=tree)


class _BudgetedRunner(celpy.InterpretedRunner):
    def __init__(self, ast: lark.Tree, functions: Mapping[str, CelFunction], budget: CelBudget) -> None:
        merged = {**base_functions, **functions}
        super().__init__(_ENV, ast, functions={**merged, **_sized_functions(budget, merged)})
        self.budget = budget

    def new_activation(self) -> Activation:
        env = self.environment
        return _QuietActivation(package=env.package, annotations=env.annotations, functions=self.functions)

    def evaluate(self, context: Any) -> Any:
        evaluator = _BudgetedEvaluator(self.ast, self.new_activation(), self.budget)
        return evaluator.evaluate(context)


def _macro_name(node: lark.Tree) -> str | None:
    if node.data != "member_dot_arg" or len(node.children) < 2:
        return None
    token = node.children[1]
    return str(token) if isinstance(token, lark.Token) and str(token) in MACROS else None


def check_limits(ast: lark.Tree, limits: CelLimits = DEFAULT_LIMITS) -> None:
    """Refuse an expression whose syntax tree is larger than ``limits.max_nodes`` or nests macro
    bodies deeper than ``limits.max_macro_depth`` (``InvalidRequest`` with ``limit``, ``fix``)."""
    nodes = 0
    deepest = 0
    stack: list[tuple[lark.Tree, int]] = [(ast, 0)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > limits.max_nodes:
            raise InvalidRequest(
                f"CEL expression has more than {limits.max_nodes} syntax nodes (limits.policy_max_nodes)",
                limit="limits.policy_max_nodes",
                max=limits.max_nodes,
                fix="shorten the expression (long literal lists can live in campaign params or labels); "
                "an owner can raise limits.policy_max_nodes in config.yaml",
            )
        macro = _macro_name(node)
        if macro is not None:
            deepest = max(deepest, depth + 1)
        for i, child in enumerate(node.children):
            if isinstance(child, lark.Tree):
                inside = macro is not None and i >= 2  # the macro's arguments: its body runs per item
                stack.append((child, depth + 1 if inside else depth))
    if deepest > limits.max_macro_depth:
        raise InvalidRequest(
            f"CEL expression nests comprehension macros (map, filter, all, exists, exists_one) "
            f"{deepest} deep, more than {limits.max_macro_depth} (limits.policy_macro_depth): each "
            "level multiplies the work by the length of its list",
            limit="limits.policy_macro_depth",
            max=limits.max_macro_depth,
            depth=deepest,
            fix="nest fewer macros (compute an inner result once, or test membership with 'in'); an "
            "owner can raise limits.policy_macro_depth in config.yaml",
        )


# ======================================================================================== parsing

PARSE_FIX = (
    "correct the CEL at that line and column and send it again (line 1 is the first line of the "
    "expression; in a policy file, the first line after its // header lines); docs/INTERFACES.md "
    "section 6 lists the variables each hook sees"
)
"""The ``fix`` of a CEL parse error (a policy file's errors give the line in the file too)."""


def parse(source: str) -> lark.Tree:
    """Parse CEL ``source`` into an AST. Raises ``InvalidRequest`` with line and column on errors.

    ASTs are cached by source text and never mutated by evaluation, so one AST may be evaluated
    from several threads at once.
    """
    with _PARSE_LOCK:
        cached = _AST_CACHE.get(source)
        if cached is not None:
            return cached
        try:
            ast = _ENV.compile(source)
        except celpy.CELParseError as exc:
            line = getattr(exc, "line", None)
            column = getattr(exc, "column", None)
            snippet = str(exc.args[0]).rstrip() if exc.args else ""
            where = f" at line {line}, column {column}" if line is not None else ""
            raise InvalidRequest(
                f"CEL parse error{where}:\n{snippet}" if snippet else f"CEL parse error{where}",
                line=line,
                column=column,
                fix=PARSE_FIX,
            ) from None
        except Exception as exc:  # lark can raise other errors on malformed input
            raise InvalidRequest(f"CEL parse error: {exc}", fix=PARSE_FIX) from None
        if len(_AST_CACHE) >= _AST_CACHE_MAX:
            _AST_CACHE.pop(next(iter(_AST_CACHE)))
        _AST_CACHE[source] = ast
        return ast


# ===================================================================================== conversion


def to_cel(value: Any) -> Any:
    """Convert a Python value into a CEL value.

    Supports ``None``, bool, int, float, str, bytes, enums (by value), aware datetimes (timestamp),
    timedeltas (duration), mappings (``None`` values dropped), lists/tuples/sets and pydantic models
    (dumped in Python mode). Raises ``TypeError`` for anything else.
    """
    if value is None:
        return None
    t = type(value)
    if t is str:
        return str.__new__(celtypes.StringType, value)
    if t is bool:
        return _CEL_TRUE if value else _CEL_FALSE
    if t is int:
        if _INT64_MIN <= value <= _INT64_MAX:
            return int.__new__(celtypes.IntType, value)
        return celtypes.IntType(value)  # raises the exact cel-python overflow ValueError
    if t is float:
        return float.__new__(celtypes.DoubleType, value)
    if t is dict:
        out = celtypes.MapType()
        setitem = dict.__setitem__
        for k, v in value.items():
            if v is not None:
                setitem(out, to_cel(k), to_cel(v))
        return out
    if t is list:
        return celtypes.ListType([to_cel(v) for v in value])
    if t in _CEL_PASSTHROUGH_TYPES:
        return value
    if t is bytes:
        return bytes.__new__(celtypes.BytesType, value)
    if isinstance(value, (*_NUMBERS, celtypes.BoolType, celtypes.StringType)):
        return value
    if isinstance(value, (celtypes.MapType, celtypes.ListType, celtypes.BytesType)):
        return value
    if isinstance(value, (celtypes.TimestampType, celtypes.DurationType)):
        return value
    if isinstance(value, bool):
        return _CEL_TRUE if value else _CEL_FALSE
    if isinstance(value, Enum):
        return to_cel(value.value)
    if isinstance(value, int):
        return celtypes.IntType(value)
    if isinstance(value, float):
        return celtypes.DoubleType(value)
    if isinstance(value, str):
        return celtypes.StringType(value)
    if isinstance(value, bytes):
        return celtypes.BytesType(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise TypeError("naive datetime; policy variables must be timezone-aware UTC")
        return celtypes.TimestampType(value)
    if isinstance(value, timedelta):
        return celtypes.DurationType(value)
    if isinstance(value, BaseModel):
        return to_cel(value.model_dump(mode="python"))
    if isinstance(value, Mapping):
        out = celtypes.MapType()
        setitem = dict.__setitem__
        for k, v in value.items():
            if v is not None:
                setitem(out, to_cel(k), to_cel(v))
        return out
    if isinstance(value, (list, tuple)):
        return celtypes.ListType([to_cel(v) for v in value])
    if isinstance(value, (set, frozenset)):
        return celtypes.ListType([to_cel(v) for v in sorted(value, key=repr)])
    raise TypeError(f"cannot pass a {t.__name__} to CEL")


def from_cel(value: Any) -> bool | int | float | str | None:
    """Convert a scalar CEL result into a Python value. Raises ``TypeError`` for other types."""
    if value is None:
        return None
    if isinstance(value, celtypes.BoolType):
        return bool(value)
    if isinstance(value, (celtypes.IntType, celtypes.UintType)):
        return int(value)
    if isinstance(value, celtypes.DoubleType):
        return float(value)
    if isinstance(value, celtypes.StringType):
        return str(value)
    raise TypeError(f"unsupported result type {cel_type_name(value)}")


def cel_type_name(value: Any) -> str:
    """CEL-style type name of a value, for error messages (``bool``, ``int``, ``map``, ...)."""
    if isinstance(value, CELEvalError):
        return "error"
    if value is None:
        return "null"
    name = type(value).__name__
    return name[:-4].lower() if name.endswith("Type") else name.lower()


# ===================================================================================== evaluation

_BASE_WITH_COMPARISONS: dict[str, CelFunction] = {**base_functions, **COMPARISONS}
_INTERPRETER_NAMES: frozenset[str] = frozenset({*_BASE_WITH_COMPARISONS, "google"})
"""Bare names cel-python resolves without a variable (``int``, ``string``, ``type``, the ``google``
package): an expression naming one runs on the interpreter."""
_LITERAL_EVAL = Evaluator(lark.Tree("root", []), _QuietActivation())
_PASSTHROUGH_NODES = frozenset(
    {
        "expr",
        "conditionalor",
        "conditionaland",
        "relation",
        "addition",
        "multiplication",
        "unary",
        "member",
        "primary",
        "paren_expr",
    }
)
_RELATION_OPS: dict[str, str] = {
    "relation_lt": "_<_",
    "relation_le": "_<=_",
    "relation_gt": "_>_",
    "relation_ge": "_>=_",
    "relation_eq": "_==_",
    "relation_ne": "_!=_",
    "relation_in": "_in_",
}
_SCALAR_ORDER_OPS: dict[str, Callable[[Any, Any], bool]] = {
    "_<_": operator.lt,
    "_<=_": operator.le,
    "_>_": operator.gt,
    "_>=_": operator.ge,
}
_ADD_OPS: dict[str, str] = {"addition_add": "_+_", "addition_sub": "_-_"}
_MUL_OPS: dict[str, str] = {
    "multiplication_mul": "_*_",
    "multiplication_div": "_/_",
    "multiplication_mod": "_%_",
}
_METHOD_ALLOW = frozenset({"contains", "startsWith", "endsWith", "matches", "size"})

_FastFn = Callable[[Mapping[str, Any], Mapping[str, CelFunction], CelBudget], Any]


def _unwrap_tree(node: lark.Tree) -> tuple[lark.Tree, int]:
    steps = 0
    while (
        node.data in _PASSTHROUGH_NODES
        and len(node.children) == 1
        and isinstance(node.children[0], lark.Tree)
    ):
        steps += 1
        node = node.children[0]
    return node, steps


def _eval_index(val: Any, key: Any) -> Any:
    try:
        return base_functions["_[_]"](val, key)
    except TypeError as exc:
        return CELEvalError(
            f"found no matching overload for _[_] applied to '({type(val)}, {type(key)})'",
            exc.__class__,
            exc.args,
        )
    except KeyError as exc:
        return CELEvalError("no such key", exc.__class__, exc.args)
    except IndexError as exc:
        return CELEvalError("invalid_argument", exc.__class__, exc.args)


def _eval_binop(op_name: str, left: Any, right: Any) -> Any:
    fn = _BASE_WITH_COMPARISONS[op_name]
    try:
        return fn(left, right)
    except (TypeError, ValueError, ZeroDivisionError, OverflowError) as exc:
        return CELEvalError(
            f"found no matching overload for {op_name} applied to '({type(left)}, {type(right)})'",
            exc.__class__,
            exc.args,
        )


def _eval_unary(op_name: str, value: Any) -> Any:
    fn = _BASE_WITH_COMPARISONS[op_name]
    try:
        return fn(value)
    except (TypeError, ValueError, OverflowError) as exc:
        return CELEvalError(
            f"found no matching overload for {op_name} applied to '({type(value)})'",
            exc.__class__,
            exc.args,
        )


def _compile_node(node: lark.Tree) -> _FastFn | None:
    tree, extra = _unwrap_tree(node)
    data = tree.data
    steps = extra + 1
    children = tree.children

    if data == "literal":
        try:
            const = _LITERAL_EVAL.literal(tree)
        except Exception:
            return None
        if isinstance(const, CELEvalError):
            return None

        def _lit(
            _v: Mapping[str, Any],
            _f: Mapping[str, CelFunction],
            budget: CelBudget,
            c: Any = const,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            return c

        return _lit

    if data == "ident" and len(children) == 1 and isinstance(children[0], lark.Token):
        name = str(children[0])
        if name in _INTERPRETER_NAMES:  # a type, function or package cel-python resolves itself
            return None

        def _ident(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            n: str = name,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            val = vars_.get(n, _MISSING)
            if val is _MISSING:
                fn = funcs.get(n)  # cel-python falls back to the functions for a name with no variable
                if fn is not None:
                    return fn
                return CELEvalError(
                    f"undeclared reference to {n!r} (in activation 'Activation(...)')", KeyError, (n,)
                )
            return val

        return _ident

    if data == "member_dot" and len(children) == 2 and isinstance(children[0], lark.Tree):
        target = _compile_node(children[0])
        if target is None or not isinstance(children[1], lark.Token):
            return None
        field = str(children[1])

        def _dot(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            t: _FastFn = target,
            f: str = field,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            val = t(vars_, funcs, budget)
            if isinstance(val, CELEvalError):
                return val
            if type(val) is celtypes.MapType:
                got = dict.get(val, f, _MISSING)
                if got is _MISSING:
                    return CELEvalError(f"no such member in mapping: {f!r}", KeyError, None)
                return got
            if isinstance(val, celtypes.MessageType):
                return val.get(f)
            return CELEvalError(
                f"a {cel_type_name(val)} does not support field selection ({f!r})", TypeError, None
            )

        return _dot

    if (
        data == "member_index"
        and len(children) == 2
        and isinstance(children[0], lark.Tree)
        and isinstance(children[1], lark.Tree)
    ):
        target = _compile_node(children[0])
        idx_fn = _compile_node(children[1])
        if target is None or idx_fn is None:
            return None

        def _index(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            t: _FastFn = target,
            i: _FastFn = idx_fn,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            val = t(vars_, funcs, budget)
            if isinstance(val, CELEvalError):
                return val
            key = i(vars_, funcs, budget)
            if isinstance(key, CELEvalError):
                return key
            if type(val) is celtypes.MapType and type(key) in _VALID_MAP_KEY_TYPES:
                got = dict.get(val, key, _MISSING)
                if got is _MISSING:
                    return CELEvalError("no such key", KeyError, (key,))
                return got
            return _eval_index(val, key)

        return _index

    if data == "ident_arg" and children and isinstance(children[0], lark.Token):
        fn_name = str(children[0])
        if fn_name == "dyn":
            return None
        if fn_name == "has":
            if (
                len(children) != 2
                or not isinstance(children[1], lark.Tree)
                or children[1].data != "exprlist"
                or len(children[1].children) != 1
                or not isinstance(children[1].children[0], lark.Tree)
            ):
                return None
            inner, arg_extra = _unwrap_tree(children[1].children[0])
            if (
                inner.data != "member_dot"
                or len(inner.children) != 2
                or not isinstance(inner.children[0], lark.Tree)
                or not isinstance(inner.children[1], lark.Token)
            ):
                return None
            parent = _compile_node(inner.children[0])
            if parent is None:
                return None
            field = str(inner.children[1])
            total_steps = steps + 1 + arg_extra + 1

            def _has(
                vars_: Mapping[str, Any],
                funcs: Mapping[str, CelFunction],
                budget: CelBudget,
                p: _FastFn = parent,
                f: str = field,
                s: int = total_steps,
            ) -> Any:
                budget.charge(s)
                val = p(vars_, funcs, budget)
                if isinstance(val, CELEvalError):
                    return _CEL_FALSE
                if type(val) is celtypes.MapType or isinstance(val, celtypes.MessageType):
                    return _CEL_TRUE if f in val else _CEL_FALSE
                return _CEL_FALSE

            return _has

        arg_fns_list: list[_FastFn] = []
        total_steps = steps
        if len(children) == 2:
            elist = children[1]
            if not isinstance(elist, lark.Tree) or elist.data != "exprlist":
                return None
            total_steps += 1
            for child in elist.children:
                if not isinstance(child, lark.Tree):
                    return None
                compiled_arg = _compile_node(child)
                if compiled_arg is None:
                    return None
                arg_fns_list.append(compiled_arg)
        elif len(children) != 1:
            return None
        arg_fns = tuple(arg_fns_list)
        is_string_fn = fn_name == "string"

        def _call(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            n: str = fn_name,
            afns: tuple[_FastFn, ...] = arg_fns,
            is_str: bool = is_string_fn,
            s: int = total_steps,
        ) -> Any:
            budget.charge(s)
            args = []
            for af in afns:
                v = af(vars_, funcs, budget)
                if isinstance(v, CELEvalError):
                    return v
                args.append(v)
            if is_str and len(args) == 1 and isinstance(args[0], (*_CONTAINERS, bytes)):
                _charge_size(budget, args, deep=True)
            callee = funcs.get(n)
            if callee is None:
                callee = _BASE_WITH_COMPARISONS.get(n)
            if callee is None:
                return CELEvalError(
                    f"undeclared reference to {n!r} (in activation 'Activation(...)')", KeyError, (n,)
                )
            try:
                return callee(*args)
            except (TypeError, ValueError, KeyError, ZeroDivisionError, OverflowError) as exc:
                return CELEvalError(str(exc), exc.__class__, exc.args)

        return _call

    if data == "member_dot_arg" and len(children) in (2, 3):
        if not isinstance(children[0], lark.Tree) or not isinstance(children[1], lark.Token):
            return None
        method = str(children[1])
        if method in MACROS or method not in _METHOD_ALLOW:
            return None
        target = _compile_node(children[0])
        if target is None:
            return None
        m_args_list: list[_FastFn] = []
        total_steps = steps
        if len(children) == 3:
            elist = children[2]
            if not isinstance(elist, lark.Tree) or elist.data != "exprlist":
                return None
            total_steps += 1
            for child in elist.children:
                if not isinstance(child, lark.Tree):
                    return None
                compiled_arg = _compile_node(child)
                if compiled_arg is None:
                    return None
                m_args_list.append(compiled_arg)
        m_args = tuple(m_args_list)
        is_contains = method == "contains"

        def _method(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            t: _FastFn = target,
            m: str = method,
            afns: tuple[_FastFn, ...] = m_args,
            chk_contains: bool = is_contains,
            s: int = total_steps,
        ) -> Any:
            budget.charge(s)
            obj = t(vars_, funcs, budget)
            if isinstance(obj, CELEvalError):
                return obj
            args = []
            for af in afns:
                v = af(vars_, funcs, budget)
                if isinstance(v, CELEvalError):
                    return v
                args.append(v)
            if chk_contains and len(args) == 1:
                if isinstance(obj, list | tuple):
                    _charge_size(budget, (obj, args[0]), deep=True)
                elif isinstance(obj, str | bytes):
                    _charge_size(budget, (obj, args[0]), deep=False)
            callee = funcs.get(m) or _BASE_WITH_COMPARISONS.get(m)
            if callee is None:
                return CELEvalError(
                    f"undeclared reference to {m!r} (in activation 'Activation(...)')", KeyError, (m,)
                )
            try:
                return callee(obj, *args)
            except (TypeError, ValueError, KeyError) as exc:
                return CELEvalError(str(exc), exc.__class__, exc.args)

        return _method

    if data == "conditionaland" and len(children) == 2:
        if not isinstance(children[0], lark.Tree) or not isinstance(children[1], lark.Tree):
            return None
        l_fn = _compile_node(children[0])
        r_fn = _compile_node(children[1])
        if l_fn is None or r_fn is None:
            return None

        def _and(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            lf: _FastFn = l_fn,
            rf: _FastFn = r_fn,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            left = lf(vars_, funcs, budget)
            right = rf(vars_, funcs, budget)
            if type(left) is celtypes.BoolType:
                if not left:
                    return _CEL_FALSE
                if type(right) is celtypes.BoolType:
                    return right
            if type(right) is celtypes.BoolType and not right:
                return _CEL_FALSE
            return _eval_binop("_&&_", left, right)

        return _and

    if data == "conditionalor" and len(children) == 2:
        if not isinstance(children[0], lark.Tree) or not isinstance(children[1], lark.Tree):
            return None
        l_fn = _compile_node(children[0])
        r_fn = _compile_node(children[1])
        if l_fn is None or r_fn is None:
            return None

        def _or(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            lf: _FastFn = l_fn,
            rf: _FastFn = r_fn,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            left = lf(vars_, funcs, budget)
            right = rf(vars_, funcs, budget)
            if type(left) is celtypes.BoolType:
                if left:
                    return _CEL_TRUE
                if type(right) is celtypes.BoolType:
                    return right
            if type(right) is celtypes.BoolType and right:
                return _CEL_TRUE
            return _eval_binop("_||_", left, right)

        return _or

    if data == "expr" and len(children) == 3:
        if not all(isinstance(c, lark.Tree) for c in children):
            return None
        c_fn = _compile_node(children[0])
        t_fn = _compile_node(children[1])
        f_fn = _compile_node(children[2])
        if c_fn is None or t_fn is None or f_fn is None:
            return None

        def _ternary(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            cf: _FastFn = c_fn,
            tf: _FastFn = t_fn,
            ff: _FastFn = f_fn,
            s: int = steps,
        ) -> Any:
            budget.charge(s)
            cond = cf(vars_, funcs, budget)
            if isinstance(cond, CELEvalError):
                return cond
            if type(cond) is celtypes.BoolType:
                return tf(vars_, funcs, budget) if cond else ff(vars_, funcs, budget)
            return CELEvalError(
                f"found no matching overload for _?_:_ applied to '({type(cond)})'", TypeError, ()
            )

        return _ternary

    if data == "relation" and len(children) == 2:
        op_tree, right_tree = children
        if (
            not isinstance(op_tree, lark.Tree)
            or not isinstance(right_tree, lark.Tree)
            or op_tree.data not in _RELATION_OPS
            or len(op_tree.children) != 1
            or not isinstance(op_tree.children[0], lark.Tree)
        ):
            return None
        op_name = _RELATION_OPS[op_tree.data]
        l_fn = _compile_node(op_tree.children[0])
        r_fn = _compile_node(right_tree)
        if l_fn is None or r_fn is None:
            return None
        total_steps = steps + 1

        if op_name in _SCALAR_ORDER_OPS:
            py_op = _SCALAR_ORDER_OPS[op_name]

            def _ord_rel(
                vars_: Mapping[str, Any],
                funcs: Mapping[str, CelFunction],
                budget: CelBudget,
                lf: _FastFn = l_fn,
                rf: _FastFn = r_fn,
                op: Callable[[Any, Any], bool] = py_op,
                name: str = op_name,
                s: int = total_steps,
            ) -> Any:
                budget.charge(s)
                left = lf(vars_, funcs, budget)
                if isinstance(left, CELEvalError):
                    return left
                right = rf(vars_, funcs, budget)
                if isinstance(right, CELEvalError):
                    return right
                lt, rt = type(left), type(right)
                if lt in _NUM_TYPES and rt in _NUM_TYPES:
                    if lt is not rt:
                        return _CEL_TRUE if op(_py_number(left), _py_number(right)) else _CEL_FALSE
                    return _CEL_TRUE if op(left, right) else _CEL_FALSE
                if lt is celtypes.StringType and rt is celtypes.StringType:
                    return _CEL_TRUE if op(left, right) else _CEL_FALSE
                return _eval_binop(name, left, right)

            return _ord_rel

        if op_name in ("_==_", "_!=_"):
            negate = op_name == "_!=_"

            def _eq_rel(
                vars_: Mapping[str, Any],
                funcs: Mapping[str, CelFunction],
                budget: CelBudget,
                lf: _FastFn = l_fn,
                rf: _FastFn = r_fn,
                neg: bool = negate,
                name: str = op_name,
                s: int = total_steps,
            ) -> Any:
                budget.charge(s)
                left = lf(vars_, funcs, budget)
                if isinstance(left, CELEvalError):
                    return left
                right = rf(vars_, funcs, budget)
                if isinstance(right, CELEvalError):
                    return right
                lt, rt = type(left), type(right)
                if lt is celtypes.StringType and rt is celtypes.StringType:
                    eq = str.__eq__(left, right)
                    return (_CEL_FALSE if eq else _CEL_TRUE) if neg else (_CEL_TRUE if eq else _CEL_FALSE)
                if lt in _NUM_TYPES and rt in _NUM_TYPES:
                    eq = _py_number(left) == _py_number(right) if lt is not rt else left == right
                    return (_CEL_FALSE if eq else _CEL_TRUE) if neg else (_CEL_TRUE if eq else _CEL_FALSE)
                if lt is celtypes.BoolType and rt is celtypes.BoolType:
                    eq = bool(left) is bool(right)
                    return (_CEL_FALSE if eq else _CEL_TRUE) if neg else (_CEL_TRUE if eq else _CEL_FALSE)
                if left is None and right is None:
                    return _CEL_FALSE if neg else _CEL_TRUE
                if isinstance(left, _CONTAINERS) and isinstance(right, _CONTAINERS):
                    _charge_size(budget, (left, right), deep=True)
                return _eval_binop(name, left, right)

            return _eq_rel

        # _in_
        def _in_rel(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            lf: _FastFn = l_fn,
            rf: _FastFn = r_fn,
            s: int = total_steps,
        ) -> Any:
            budget.charge(s)
            left = lf(vars_, funcs, budget)
            if isinstance(left, CELEvalError):
                return left
            right = rf(vars_, funcs, budget)
            if isinstance(right, CELEvalError):
                return right
            if isinstance(right, list | tuple):
                _charge_size(budget, (right, left), deep=True)
            elif isinstance(right, str | bytes):
                _charge_size(budget, (right, left), deep=False)
            return _eval_binop("_in_", left, right)

        return _in_rel

    if data == "addition" and len(children) == 2:
        op_tree, right_tree = children
        if (
            not isinstance(op_tree, lark.Tree)
            or not isinstance(right_tree, lark.Tree)
            or op_tree.data not in _ADD_OPS
            or len(op_tree.children) != 1
            or not isinstance(op_tree.children[0], lark.Tree)
        ):
            return None
        op_name = _ADD_OPS[op_tree.data]
        l_fn = _compile_node(op_tree.children[0])
        r_fn = _compile_node(right_tree)
        if l_fn is None or r_fn is None:
            return None
        total_steps = steps + 1
        is_add = op_name == "_+_"

        def _add_sub(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            lf: _FastFn = l_fn,
            rf: _FastFn = r_fn,
            name: str = op_name,
            adding: bool = is_add,
            s: int = total_steps,
        ) -> Any:
            budget.charge(s)
            left = lf(vars_, funcs, budget)
            if isinstance(left, CELEvalError):
                return left
            right = rf(vars_, funcs, budget)
            if isinstance(right, CELEvalError):
                return right
            if adding and isinstance(left, str | bytes | list) and isinstance(right, str | bytes | list):
                _charge_size(budget, (left, right), deep=False)
            lt, rt = type(left), type(right)
            if lt is celtypes.IntType and rt is celtypes.IntType:
                res = int.__add__(left, right) if adding else int.__sub__(left, right)
                if _INT64_MIN <= res <= _INT64_MAX:
                    return int.__new__(celtypes.IntType, res)
            elif lt is celtypes.DoubleType and rt is celtypes.DoubleType:
                return float.__new__(
                    celtypes.DoubleType, float.__add__(left, right) if adding else float.__sub__(left, right)
                )
            return _eval_binop(name, left, right)

        return _add_sub

    if data == "multiplication" and len(children) == 2:
        op_tree, right_tree = children
        if (
            not isinstance(op_tree, lark.Tree)
            or not isinstance(right_tree, lark.Tree)
            or op_tree.data not in _MUL_OPS
            or len(op_tree.children) != 1
            or not isinstance(op_tree.children[0], lark.Tree)
        ):
            return None
        op_name = _MUL_OPS[op_tree.data]
        l_fn = _compile_node(op_tree.children[0])
        r_fn = _compile_node(right_tree)
        if l_fn is None or r_fn is None:
            return None
        total_steps = steps + 1

        def _mul(
            vars_: Mapping[str, Any],
            funcs: Mapping[str, CelFunction],
            budget: CelBudget,
            lf: _FastFn = l_fn,
            rf: _FastFn = r_fn,
            name: str = op_name,
            s: int = total_steps,
        ) -> Any:
            budget.charge(s)
            left = lf(vars_, funcs, budget)
            if isinstance(left, CELEvalError):
                return left
            right = rf(vars_, funcs, budget)
            if isinstance(right, CELEvalError):
                return right
            return _eval_binop(name, left, right)

        return _mul

    if data == "unary" and len(children) == 2:
        op_tree, child_tree = children
        if not isinstance(op_tree, lark.Tree) or not isinstance(child_tree, lark.Tree):
            return None
        c_fn = _compile_node(child_tree)
        if c_fn is None:
            return None
        total_steps = steps + 1
        if op_tree.data == "unary_not":

            def _not(
                vars_: Mapping[str, Any],
                funcs: Mapping[str, CelFunction],
                budget: CelBudget,
                cf: _FastFn = c_fn,
                s: int = total_steps,
            ) -> Any:
                budget.charge(s)
                val = cf(vars_, funcs, budget)
                if isinstance(val, CELEvalError):
                    return val
                if type(val) is celtypes.BoolType:
                    return _CEL_FALSE if val else _CEL_TRUE
                return _eval_unary("!_", val)

            return _not
        if op_tree.data == "unary_neg":

            def _neg(
                vars_: Mapping[str, Any],
                funcs: Mapping[str, CelFunction],
                budget: CelBudget,
                cf: _FastFn = c_fn,
                s: int = total_steps,
            ) -> Any:
                budget.charge(s)
                val = cf(vars_, funcs, budget)
                if isinstance(val, CELEvalError):
                    return val
                return _eval_unary("-_", val)

            return _neg
        return None

    return None


def _get_fast(ast: lark.Tree) -> _FastFn | None:
    key = id(ast)
    with _PARSE_LOCK:
        cached = _FAST_CACHE.get(key)
        if cached is not None and cached[0]() is ast:
            return cached[1]
    compiled = _compile_node(ast)
    with _PARSE_LOCK:
        if len(_FAST_CACHE) >= _AST_CACHE_MAX:
            _FAST_CACHE.pop(next(iter(_FAST_CACHE)))
        _FAST_CACHE[key] = (weakref.ref(ast), compiled)
    return compiled


def run(
    ast: lark.Tree,
    variables: Mapping[str, Any],
    functions: Mapping[str, CelFunction] | None = None,
    *,
    budget: CelBudget | None = None,
) -> Any:
    """Evaluate ``ast`` (a parsed expression or any sub-tree of one) under ``budget`` (a new one
    with :data:`DEFAULT_LIMITS` when ``None``; pass one to share it across evaluations).

    ``variables`` must already be CEL values (see :func:`to_cel`). Returns the CEL value; raises
    ``CELEvalError`` (or, rarely, another exception from cel-python) when evaluation fails and
    :class:`BudgetExceeded` past the step budget or the deadline.
    """
    active_budget = budget or CelBudget()
    active_budget.check_deadline()
    fast = _get_fast(ast)
    if fast is not None:
        result = fast(variables, functions or {}, active_budget)
        if isinstance(result, CELEvalError):
            raise result
        return result
    runner = _BudgetedRunner(ast, {**COMPARISONS, **(functions or {})}, active_budget)
    return runner.evaluate(dict(variables))


def arm_function(arms: Mapping[str, Any] | None) -> CelFunction:
    """The ``arm(name)`` extension function over ``{arm name: CEL map}``.

    ``arms=None`` means the hook has no per-arm statistics; every call is then an error, as is a
    call with an unknown arm name (so a typo in a policy shows up instead of reading zeros).
    """

    def arm(*args: Any) -> Any:
        if len(args) != 1 or not isinstance(args[0], celtypes.StringType):
            return CELEvalError("arm() takes one argument, the arm name as a string")
        if arms is None:
            return CELEvalError("arm() has no per-arm statistics in this hook")
        value = arms.get(str(args[0]))
        if value is None:
            return CELEvalError(f"unknown arm {str(args[0])!r}")
        return value

    return arm


_CLASS_RE = re.compile(r"<class 'celpy\.(?:celtypes|evaluation)\.(\w+?)(?:Type)?'>")
_TOKEN_RE = re.compile(r"Token\('RULE', '(\w+)'\)")


def describe_error(exc: BaseException) -> str:
    """A short message for a CEL evaluation failure.

    cel-python embeds the whole activation (every variable value) in some messages; that part is
    cut off so results and events stay small and carry only what the policy author needs.
    """
    if isinstance(exc, CELEvalError):
        message = str(exc.args[0]) if exc.args else "evaluation error"
    elif isinstance(exc, BudgetExceeded):
        message = str(exc)
    elif isinstance(exc, RecursionError):
        message = "expression nested too deeply"
    else:
        message = f"{type(exc).__name__}: {exc}"
    for marker in (" (in activation", " (in container"):
        cut = message.find(marker)
        if cut != -1:
            message = message[:cut]
    message = _CLASS_RE.sub(lambda m: m.group(1).lower(), message)
    message = _TOKEN_RE.sub(r"\1", message)
    message = " ".join(message.split())
    return message if len(message) <= _ERROR_MAX else message[: _ERROR_MAX - 3] + "..."
