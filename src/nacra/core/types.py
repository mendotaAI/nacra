"""Reusable annotated field types and the base model classes."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Annotated, Any, ClassVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SerializationInfo, model_serializer
from pydantic.functional_serializers import SerializerFunctionWrapHandler

from nacra.core.ids import is_digest, is_git_oid

__all__ = [
    "HARNESS_PATTERN",
    "INT64_MAX",
    "INT64_MIN",
    "LABEL_VALUE_MAX_CHARS",
    "Digest",
    "EnvName",
    "GitOid",
    "HarnessName",
    "Int64",
    "LabelMap",
    "NacraModel",
    "Name",
    "OmitWhenUnset",
    "OpenModel",
    "int64_problem",
]


class NacraModel(BaseModel):
    """Base for all Nacra models: unknown keys are errors, so typos in specs fail loudly."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True, validate_default=True)


class OmitWhenUnset(BaseModel):
    """Mixin for models that gained fields after their wire form was fixed (the omit-when-unset
    rule): each field named in ``OMIT_WHEN_UNSET`` is left out of ``model_dump`` (and JSON) while it
    holds its default value. So a record that does not use a new field serializes byte for byte as
    before: trial keys hash the same, and strict older peers (adapters, workers, CLIs), which refuse
    unknown keys, still read it. Validation is unchanged: the field may always be sent.

    List new fields here, never old ones (removing an old field's key would break older readers that
    require it)."""

    OMIT_WHEN_UNSET: ClassVar[frozenset[str]] = frozenset()

    # No return annotation: with one, pydantic would take the serialization schema from it.
    @model_serializer(mode="wrap")
    def _omit_when_unset(self, handler: SerializerFunctionWrapHandler, info: SerializationInfo):  # type: ignore[no-untyped-def]
        data = handler(self)
        if isinstance(data, dict):
            fields = type(self).model_fields
            for name in self.OMIT_WHEN_UNSET:
                field = fields.get(name)
                key = field.alias if field is not None and field.alias and info.by_alias else name
                if (
                    field is not None
                    and key in data
                    and getattr(self, name) == field.get_default(call_default_factory=True)
                ):
                    del data[key]
        return data


class OpenModel(BaseModel):
    """Base for data produced by external programs (adapters): unknown keys are kept."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)


def _digest(value: str) -> str:
    if not is_digest(value):
        raise ValueError(f"expected 'blake3:<64 hex>', got {value!r}")
    return value


def _git_oid(value: str) -> str:
    if not is_git_oid(value):
        raise ValueError(f"expected a lowercase hex git object id, got {value!r}")
    return value


_LABEL_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,62}$")


LABEL_VALUE_MAX_CHARS = 256
"""The longest label value."""


def _labels(value: dict[str, str]) -> dict[str, str]:
    for key, val in value.items():
        if not _LABEL_KEY_RE.fullmatch(key):
            raise ValueError(f"bad label key {key!r}")
        if len(val) > LABEL_VALUE_MAX_CHARS:
            raise ValueError(f"label {key!r} value longer than {LABEL_VALUE_MAX_CHARS} characters")
    return value


Digest = Annotated[str, AfterValidator(_digest)]
"""``blake3:<64 hex>``."""

GitOid = Annotated[str, AfterValidator(_git_oid)]
"""A git object id (tree, blob or commit), 40 or 64 lowercase hex characters."""

Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
"""Names of tasks, arms, campaigns, accounts, pools, hosts and policies."""

PolicyVersion = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")]
"""A policy (model) version: a checkpoint id, a training step or a digest, such as ``step-1200``,
``sha256:ab12...`` or ``org/model@rev`` (opaque to the core)."""

HARNESS_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
"""What a harness name may be: the ``X-Nacra-Harness`` header and ``token_create``'s ``harness``."""

HarnessName = Annotated[str, Field(pattern=HARNESS_PATTERN)]
"""A short harness name such as ``claude-code`` (:data:`HARNESS_PATTERN`)."""

EnvName = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")]

LabelMap = Annotated[dict[str, str], AfterValidator(_labels)]
"""String-to-string labels. Policies read them as ``task.labels.<key>``, ``host.labels.<key>``."""

INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1
"""The range of a CEL ``int`` and of a SQLite ``INTEGER``. An int that a principal or a worker sends,
and that a policy reads or the control plane stores, must be in it (round 9, C01): a size bound on
untrusted input, not a policy."""

Int64 = Annotated[int, Field(ge=INT64_MIN, le=INT64_MAX)]
"""An int in the signed 64-bit range, for a field no stored record holds outside it (a value outside
it never reached the store: its ``INTEGER`` column refused it). Fields a stored record may hold
outside the range (host facts, a campaign spec, an account) are checked at ingress instead
(:func:`int64_problem`), so records stored before the check still load."""


def int64_problem(value: Any, path: str) -> tuple[str, str] | None:
    """The first int in ``value`` (a pydantic model, a mapping, a list or tuple, or a scalar) outside
    :data:`INT64_MIN`..:data:`INT64_MAX`, as ``(field, problem)`` with the field's dotted path under
    ``path`` (``params.X``, ``arms[0].harness.options.n``), or ``None``. ``bool`` is not an int here.
    The ingress check of the records whose stored form must keep loading (round 9, C01)."""
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="python", by_alias=False)
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if INT64_MIN <= value <= INT64_MAX:
            return None
        # bit_length, not str(): Python refuses to print an int of more than 4300 digits
        return path, (
            f"is an integer of {value.bit_length()} bits, outside the signed 64-bit range "
            f"({INT64_MIN}..{INT64_MAX}) that policies and the store hold"
        )
    if isinstance(value, Mapping):
        for key, item in value.items():
            found = int64_problem(item, f"{path}.{key}" if path else str(key))
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            found = int64_problem(item, f"{path}[{i}]")
            if found is not None:
                return found
    return None
