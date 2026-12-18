"""The task directory layout: names, tree entries, structural checks and ``task.toml`` labels.

A task directory follows the Harbor layout: ``instruction.md``, ``task.toml``, ``environment/``,
``tests/`` and ``solution/`` (see :data:`nacra.core.models.SUBTREE_PATHS`). Other top-level files are
allowed; together they form the ``other`` subtree, which is part of every dep key.

The checks here are structural only (the core is policy-neutral): they reject things that would make
a version id or a dep key lie about its content, such as nested repositories (stored as content-free
gitlinks) or symlinks that point outside the task or across subtrees.
"""

from __future__ import annotations

import datetime as dt
import math
import posixpath
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from nacra.core.errors import InvalidRequest
from nacra.core.links import resolve_in_tree
from nacra.core.models import (
    RESOURCES_CPUS_MAX,
    RESOURCES_MEMORY_MB_MAX,
    SUBTREE_PATHS,
    Resources,
    TaskSubtree,
)
from nacra.core.paths import member_path_problem

__all__ = [
    "DIR_SUBTREES",
    "FILE_SUBTREES",
    "MARKER_FILES",
    "MODE_EXEC",
    "MODE_FILE",
    "MODE_GITLINK",
    "MODE_SYMLINK",
    "MODE_TREE",
    "TreeEntry",
    "check_entries",
    "check_label_values",
    "check_task_name",
    "discover_task_dirs",
    "environment_resources",
    "is_task_dir",
    "metadata_label_report",
    "metadata_labels",
    "parse_ls_tree",
    "parse_task_toml",
    "refused_paths",
    "skipped_labels_warning",
]

MODE_TREE = "040000"
MODE_FILE = "100644"
MODE_EXEC = "100755"
MODE_SYMLINK = "120000"
MODE_GITLINK = "160000"

FILE_SUBTREES = (TaskSubtree.INSTRUCTION, TaskSubtree.CONFIG)
DIR_SUBTREES = (TaskSubtree.ENVIRONMENT, TaskSubtree.TESTS, TaskSubtree.SOLUTION)
MARKER_FILES = (SUBTREE_PATHS[TaskSubtree.CONFIG], SUBTREE_PATHS[TaskSubtree.INSTRUCTION])
"""A directory is a task directory if it has at least one of these regular files."""

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LABEL_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,62}$")
_LABEL_MAX = 256
_DIR_PATHS = {SUBTREE_PATHS[s] for s in DIR_SUBTREES}
_FILE_PATHS = {SUBTREE_PATHS[s] for s in FILE_SUBTREES}


def check_task_name(name: str) -> str:
    """Validate a task name: a core ``Name`` that is also a valid git ref component."""
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise InvalidRequest(
            f"bad task name {name!r}: use letters, digits, '.', '_' and '-' (max 128, no leading dot)",
            task=name,
        )
    if ".." in name or name.endswith((".", ".lock")):
        raise InvalidRequest(
            f"bad task name {name!r}: it may not contain '..' or end with '.' or '.lock'", task=name
        )
    return name


@dataclass(frozen=True, slots=True)
class TreeEntry:
    """One line of ``git ls-tree -z -l``: path relative to the listed tree."""

    mode: str
    type: str  # blob | tree | commit
    oid: str
    size: int | None  # None for trees and gitlinks
    path: str

    @property
    def is_file(self) -> bool:
        return self.mode in (MODE_FILE, MODE_EXEC)

    @property
    def is_exec(self) -> bool:
        return self.mode == MODE_EXEC

    @property
    def is_symlink(self) -> bool:
        return self.mode == MODE_SYMLINK

    @property
    def is_tree(self) -> bool:
        return self.type == "tree"


def parse_ls_tree(raw: bytes) -> list[TreeEntry]:
    """Parse ``git ls-tree -z -l [-r] [-t]`` output."""
    entries = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, otype, oid, size = meta.decode().split(maxsplit=3)
        size = size.strip()
        entries.append(
            TreeEntry(
                mode=mode,
                type=otype,
                oid=oid,
                size=int(size) if size.isdigit() else None,
                path=path.decode("utf-8", "surrogateescape"),
            )
        )
    return entries


def _bad(message: str, path: str) -> InvalidRequest:
    return InvalidRequest(message, path=path)


REFUSED_LIST_LIMIT = 20
"""At most this many refused paths are named in an error message (``details["paths"]`` too)."""


def refused_paths(refused: Sequence[tuple[str, str]], fix: str) -> InvalidRequest:
    """One error naming every path (up to :data:`REFUSED_LIST_LIMIT`) the task store cannot hold."""
    shown = refused[:REFUSED_LIST_LIMIT]
    listing = "; ".join(f"{path!r}: {why}" for path, why in shown)
    more = f" (and {len(refused) - len(shown)} more)" if len(refused) > len(shown) else ""
    return InvalidRequest(
        f"the task store cannot hold {len(refused)} path(s) faithfully: {listing}{more}; {fix}",
        paths=[path for path, _ in shown],
        count=len(refused),
    )


def check_entries(entries: Iterable[TreeEntry], symlink_targets: Mapping[str, str]) -> None:
    """Structural checks of a task tree listed with ``ls-tree -r -t``.

    ``symlink_targets`` maps the path of every symlink entry to its target. Raises
    :class:`InvalidRequest` naming the offending path and what to do about it.
    """
    top: dict[str, TreeEntry] = {}
    entries = list(entries)
    bad = [
        (e.path, why)
        for e in entries
        if (why := member_path_problem(e.path, symlink=e.is_symlink)) is not None
    ]
    if bad:
        raise refused_paths(bad, "rename them")
    for e in entries:
        parts = e.path.split("/")
        if e.mode == MODE_GITLINK or e.type == "commit":
            raise _bad(
                f"{e.path!r} is a nested git repository (stored without content); "
                "remove its .git directory or vendor the files",
                e.path,
            )
        if len(parts) == 1:
            top[e.path] = e
        if e.is_symlink:
            _check_symlink(e.path, symlink_targets.get(e.path, ""), symlink_targets)

    if not any(m in top and top[m].is_file for m in MARKER_FILES):
        raise InvalidRequest(
            "not a task directory: it needs a task.toml or an instruction.md (Harbor task layout)"
        )
    for name, e in top.items():
        if name in _FILE_PATHS and not e.is_file:
            raise _bad(f"{name} must be a regular file", name)
        if name in _DIR_PATHS and not e.is_tree:
            raise _bad(f"{name}/ must be a directory", name)


def _check_symlink(path: str, target: str, links: Mapping[str, str] | None = None) -> None:
    """A symlink must be relative and resolve inside the task, following the task's other links the
    way the OS would (``a/b/c/l -> ../../..`` makes ``y -> a/b/c/l/../../..`` climb out)."""
    if not target or target.startswith("/") or "\0" in target:
        raise _bad(
            f"symlink {path!r} -> {target!r} is absolute or empty; use a relative link inside the task",
            path,
        )
    lexical = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    graph = dict(links or {})
    graph[path] = target
    physical = resolve_in_tree(path, graph)
    if lexical == ".." or lexical.startswith("../") or physical is None:
        raise _bad(
            f"symlink {path!r} -> {target!r} points outside the task directory (or loops) once the "
            "task's other links are followed; use a link that stays inside the task",
            path,
        )
    resolved = physical
    top = path.split("/", 1)[0]
    if top in _DIR_PATHS and resolved.split("/", 1)[0] != top:
        raise _bad(
            f"symlink {path!r} -> {target!r} leaves {top}/; dep keys hash each subtree separately, "
            "so a link across subtrees would hide changes. Copy the file instead",
            path,
        )


_TOML_AT = re.compile(r"\(at line (\d+), column (\d+)\)\s*$")
_TOML_TABLE = re.compile(r"^\s*\[\s*([^\[\]]*?)\s*\]\s*(?:#.*)?$")
_TOML_TABLE_ARRAY = re.compile(r"^\s*\[\[")


def _in_metadata(text: str, line: int) -> bool:
    """Whether line ``line`` (1-based) of the TOML ``text`` is in its ``[metadata]`` table, as the
    last table header before it says (or a ``metadata.<key>`` dotted key on that line)."""
    lines = text.splitlines()
    table = ""
    for raw in lines[: max(line - 1, 0)]:
        if _TOML_TABLE_ARRAY.match(raw):
            table = "[["  # an array of tables: not [metadata]
        elif m := _TOML_TABLE.match(raw):
            table = m.group(1).replace('"', "").replace("'", "").strip()
    here = lines[line - 1].lstrip() if 0 < line <= len(lines) else ""
    return table == "metadata" or (table == "" and here.startswith("metadata."))


def parse_task_toml(data: bytes) -> dict[str, object]:
    """Parse ``task.toml``; raises :class:`InvalidRequest` when it is not valid TOML, with a fix that
    names where (tomllib's line and column; ``line`` and ``column`` in the details) and, when that is
    in the ``[metadata]`` table, ``field="label"``: its values are the task's labels, one line of
    plain text each, so a raw control character there is a label problem (round 6, C21)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidRequest(
            f"task.toml is not valid TOML: it is not UTF-8 (byte {exc.start})",
            path="task.toml",
            fix="save task.toml as UTF-8 text",
        ) from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        found = _TOML_AT.search(str(exc))
        line = getattr(exc, "lineno", None) or (int(found.group(1)) if found else None)
        column = getattr(exc, "colno", None) or (int(found.group(2)) if found else None)
        where = f" at line {line}, column {column}" if line and column else ""
        label = bool(line) and _in_metadata(text, int(line or 0))
        fix = f"correct task.toml{where}"
        if str(exc).startswith("Illegal character"):  # a raw control character in the text
            fix += (
                ": [metadata] values are the task's labels, one line of plain text without control "
                "characters; remove the character"
                if label
                else ": a TOML string cannot hold a raw control character; remove it, or write it as "
                "an escape such as \\u001b"
            )
        details: dict[str, object] = {"path": "task.toml", "fix": fix}
        if line and column:
            details.update(line=line, column=column)
        if label:
            details["field"] = "label"
        raise InvalidRequest(f"task.toml is not valid TOML: {exc}", **details) from exc


def _toml_kind(value: object) -> str:
    """What a non-string TOML value is, in words."""
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int):
        return "an integer"
    if isinstance(value, float):
        return "a float"
    if isinstance(value, dt.datetime | dt.date | dt.time):
        return "a date or time"
    return "not a string"


_LINE_BREAKS = re.compile("[\n\r\u2028\u2029]")
"""What ends a line in a ``[metadata]`` string: such a value is not a label (labels are one line)."""

_MULTILINE_NOT_A_LABEL = "holds a line break, and a label is one line"
_DOTTED_KEY_NOT_A_LABEL = (
    'a dotted key makes a table, not a label: quote the key to make it one ("gpu.count" = "2")'
)


def _dotted_string_leaves(prefix: str, table: Mapping[str, object]) -> list[str]:
    """The dotted paths of a ``[metadata]`` table that an unquoted dotted key (``gpu.count = "2"``)
    made, when every leaf is a string and every path a label key; else none (structured metadata
    with numbers, arrays or longer paths stays silent)."""
    paths: list[str] = []
    for key, value in table.items():
        path = f"{prefix}.{key}"
        if isinstance(value, dict):
            inner = _dotted_string_leaves(path, value)
            if not inner:
                return []
            paths += inner
        elif isinstance(value, str) and _LABEL_KEY_RE.fullmatch(path):
            paths.append(path)
        else:
            return []
    return paths


def environment_resources(data: bytes | None) -> Resources | None:
    """What ``task.toml``'s ``[environment]`` table declares a trial needs: ``memory_mb`` (a whole
    number of MiB) and ``cpus`` (a positive number), Harbor's names (task schema 1.1). A value that
    is missing, of another type or out of range is left out; ``None`` when neither is usable or the
    file is not TOML (imports reject such files up front). Arms read it only with
    ``harness.resources.from_task``."""
    if not data:
        return None
    try:
        doc = parse_task_toml(data)
    except InvalidRequest:
        return None
    env = doc.get("environment")
    if not isinstance(env, dict):
        return None
    memory = env.get("memory_mb")
    cpus = env.get("cpus")
    memory_mb = (
        memory
        if isinstance(memory, int) and not isinstance(memory, bool) and 1 <= memory <= RESOURCES_MEMORY_MB_MAX
        else None
    )
    cpu_count = (
        float(cpus)
        if isinstance(cpus, int | float)
        and not isinstance(cpus, bool)
        and math.isfinite(cpus)
        and 0 < cpus <= RESOURCES_CPUS_MAX
        else None
    )
    if memory_mb is None and cpu_count is None:
        return None
    return Resources(memory_mb=memory_mb, cpus=cpu_count)


def metadata_label_report(data: bytes | None) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """The labels of ``task.toml`` (the string values of its ``[metadata]`` table whose key and
    value are valid labels) and the ``[metadata]`` keys that look like labels but are skipped, each
    with why: a key that is not a label key (letters, digits, ``.``, ``_``, ``/``, ``-``, at most
    63, starting with a letter or digit: what ``--label`` takes), a scalar value that is not a
    string (a number, a boolean, a date), a string holding a line break (``\n``, ``\r``, U+2028,
    U+2029: a multi-line description is not a label, and is never printed as one; an owner default
    of round 7, C17) or a value longer than 256 characters, and the dotted paths of a table whose
    leaves are all strings under label keys (what an unquoted dotted key such as
    ``gpu.count = "2"`` makes: quote it, ``"gpu.count" = "2"``). An array, or another table
    (structured metadata, such as Harbor's ``tags`` list), is never a label and not reported. All of
    them stay in ``task.toml``; only labels are matched by label selectors. An unparseable file
    yields neither (imports reject such files up front)."""
    if not data:
        return {}, []
    try:
        doc = parse_task_toml(data)
    except InvalidRequest:
        return {}, []
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return {}, []
    labels: dict[str, str] = {}
    skipped: list[tuple[str, str]] = []
    for k, v in meta.items():
        if isinstance(v, list):
            continue  # structured metadata, not a label that went missing
        if isinstance(v, dict):  # an unquoted dotted key's table is named; other tables are silent
            skipped += [(path, _DOTTED_KEY_NOT_A_LABEL) for path in _dotted_string_leaves(str(k), v)]
            continue
        if not isinstance(k, str) or not _LABEL_KEY_RE.fullmatch(k):
            skipped.append(
                (
                    str(k),
                    "not a label key: letters, digits, '.', '_', '/' and '-', at most 63, starting with a "
                    "letter or digit",
                )
            )
        elif not isinstance(v, str):
            skipped.append((k, f"{_toml_kind(v)}, not a string"))
        elif _LINE_BREAKS.search(v):
            skipped.append((k, _MULTILINE_NOT_A_LABEL))
        elif len(v) > _LABEL_MAX:
            skipped.append((k, f"{len(v)} characters, over {_LABEL_MAX}"))
        else:
            labels[k] = v
    return labels, skipped


def metadata_labels(data: bytes | None) -> dict[str, str]:
    """String values of the ``[metadata]`` table of ``task.toml`` that are valid labels (the keys
    it skips: :func:`metadata_label_report`)."""
    return metadata_label_report(data)[0]


_SHOWN_KEY_MAX = 64  # characters of a skipped key a warning shows


def skipped_labels_warning(skipped: Sequence[tuple[str, str]]) -> str | None:
    """The import or commit warning that names the ``[metadata]`` keys of ``task.toml`` that are
    not labels (:func:`metadata_label_report`), each escaped, grouped by why; ``None`` when none."""
    if not skipped:
        return None
    from nacra.core.text import escape_unsafe

    def shown(key: str) -> str:
        cut = key if len(key) <= _SHOWN_KEY_MAX else key[:_SHOWN_KEY_MAX] + "..."
        return "'" + escape_unsafe(cut, allow="") + "'"

    by_why: dict[str, list[str]] = {}
    for key, why in skipped[:REFUSED_LIST_LIMIT]:
        by_why.setdefault(why, []).append(shown(key))
    listed = "; ".join(f"{', '.join(keys)} ({why})" for why, keys in by_why.items())
    more = f"; and {len(skipped) - REFUSED_LIST_LIMIT} more" if len(skipped) > REFUSED_LIST_LIMIT else ""
    return (
        f"task.toml [metadata] has {len(skipped)} key(s) that are not task labels (they stay in "
        f"task.toml, but task_list and label selectors do not see them): {listed}{more}; a label is a "
        'one-line string value of at most 256 characters under a label key, such as level = "3"'
    )


def check_label_values(labels: Mapping[str, str], where: str) -> None:
    """Refuse a new label value holding a control, bidirectional or tag character (an ESC
    sequence, U+202E; in a label set through Nacra a line feed too: a multi-line ``[metadata]``
    string is no label, :func:`metadata_label_report`): ``task list`` and ``task get`` would print
    it to a human's terminal. The owner default of R5 C04; existing values are still shown escaped.
    The refusal is ``invalid`` with ``field: label`` and ``label: <key>``, and counts the place in
    characters of the value (``at character 4 of its value``)."""
    from nacra.core.text import LABEL_VALUE_FIX, refuse_unsafe

    for key, value in sorted(labels.items()):
        refuse_unsafe(
            value,
            what=f"{where} label {key!r}",
            fix=LABEL_VALUE_FIX,
            counted_in="its value",
            field="label",
            label=key,
        )


def is_task_dir(path: Path) -> bool:
    """True if ``path`` is a directory holding a ``task.toml`` or ``instruction.md`` file."""
    return path.is_dir() and any((path / m).is_file() for m in MARKER_FILES)


def discover_task_dirs(root: Path) -> tuple[dict[str, Path], dict[str, str]]:
    """Task directories of a directory layout: the children of ``root/tasks`` if that exists,
    else the children of ``root``. Returns ``(tasks by name, skipped name -> reason)``."""
    base = root / "tasks" if (root / "tasks").is_dir() and not is_task_dir(root / "tasks") else root
    found: dict[str, Path] = {}
    skipped: dict[str, str] = {}
    for child in sorted(base.iterdir()):
        if child.name.startswith(".") or not is_task_dir(child):
            continue
        try:
            check_task_name(child.name)
        except InvalidRequest as exc:
            skipped[child.name] = exc.message
            continue
        found[child.name] = child
    return found, skipped
