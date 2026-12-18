"""task.toml: which [metadata] keys are labels, and the refusal of a file that is not TOML (round 6)."""

from __future__ import annotations

import pytest

from nacra.core.errors import InvalidRequest
from nacra.core.models import Resources
from nacra.tasks.layout import (
    check_label_values,
    environment_resources,
    metadata_label_report,
    metadata_labels,
    parse_task_toml,
    skipped_labels_warning,
)


def test_skipped_metadata_keys_are_reported():
    """R6-NC-4: keys that are not labels were skipped with no word; they are now reported with why,
    and the warning shows each key escaped."""
    toml = (
        '[metadata]\n"team name" = "red"\nlevel = 3\nlong = "' + "x" * 300 + '"\n_private = "y"\n'
        '"ke\\u001b[31my" = "v"\nflag = true\ntags = ["a"]\nsuite = "toy"\n'
    ).encode()
    labels, skipped = metadata_label_report(toml)
    assert labels == {"suite": "toy"} == metadata_labels(toml)
    why = dict(skipped)
    assert set(why) == {"team name", "level", "long", "_private", "ke\x1b[31my", "flag"}  # not the array
    assert why["level"] == "an integer, not a string"
    assert why["flag"] == "a boolean, not a string" and why["long"] == "300 characters, over 256"
    assert why["team name"].startswith("not a label key")
    text = skipped_labels_warning(skipped)
    assert text is not None and "6 key(s) that are not task labels" in text
    assert "'ke\\x1b[31my'" in text and "\x1b" not in text  # escaped, never raw
    assert "'level' (an integer, not a string)" in text
    assert "'team name', '_private', 'ke\\x1b[31my' (not a label key" in text  # grouped by why
    assert skipped_labels_warning([]) is None
    assert metadata_label_report(b'[metadata]\nsuite = "toy"\n') == ({"suite": "toy"}, [])


def test_a_raw_control_character_in_task_toml_has_a_fix():
    """R6-MCP-6: a raw ESC in task.toml was 'not valid TOML' with no fix and no field (the one refusal
    without a fix in the MCP run). It names the line and column, and inside [metadata] it is a label
    problem (field label) whose fix says what a label value may hold."""
    with pytest.raises(InvalidRequest) as info:
        parse_task_toml(b'version = "1.0"\n\n[metadata]\nsuite = "toy"\nnote = "bad\x1bred"\n')
    err = info.value
    assert err.details["field"] == "label" and (err.details["line"], err.details["column"]) == (5, 12)
    assert err.details["fix"].startswith("correct task.toml at line 5, column 12")
    assert "one line of plain text without control characters" in err.details["fix"]
    with pytest.raises(InvalidRequest) as info:  # outside [metadata]: a TOML string problem
        parse_task_toml(b'note = "a\x1bb"\n[metadata]\nsuite = "toy"\n')
    assert "field" not in info.value.details and "\\u001b" in info.value.details["fix"]
    with pytest.raises(InvalidRequest) as info:  # any other syntax error names where too
        parse_task_toml(b"[verifier]\ntimeout_sec = \n")
    assert info.value.details["fix"] == "correct task.toml at line 2, column 15"
    assert "field" not in info.value.details
    with pytest.raises(InvalidRequest) as info:
        parse_task_toml(b"\xff\xfe")
    assert info.value.details["fix"] == "save task.toml as UTF-8 text"


def test_a_multiline_metadata_value_is_skipped_with_a_warning():
    """R7-NC-5 / R7-MCP-3 (round 7, C17, owner default): a short multi-line [metadata] value (a
    description) refused the whole import while longer ones were only skipped. Any value holding a
    line break is now not a label: skipped with the skipped-labels warning, never refused."""
    for brk in ("\\n", "\\r", "\\u2028", "\\u2029"):
        toml = f'[metadata]\nsuite = "toy"\nnote = "first{brk}second"\n'.encode()
        labels, skipped = metadata_label_report(toml)
        assert labels == {"suite": "toy"} and skipped == [
            ("note", "holds a line break, and a label is one line")
        ]
    toml = b'[metadata]\nsuite = "toy"\ndescription = """\nA longer text\nover two lines\n"""\n'
    labels, skipped = metadata_label_report(toml)
    assert labels == {"suite": "toy"} and [k for k, _ in skipped] == ["description"]
    text = skipped_labels_warning(skipped)
    assert text is not None and "'description' (holds a line break, and a label is one line)" in text
    assert "A longer text" not in text  # the value is never printed
    check_label_values(metadata_labels(toml), "task.toml [metadata]")  # nothing left to refuse
    # a multi-line value with an ESC is no label either: it is never printed as one
    labels, skipped = metadata_label_report(b'[metadata]\nnote = "a\\nb\\u001b[31m"\n')
    assert labels == {} and [k for k, _ in skipped] == ["note"]


def test_label_refusal_carries_field_label():
    """R7-MCP-3: a one-line value with an ESC or a bidi control stays refused (R5 C04 owner
    default), now with field 'label' as AGENTS.md item 4 and INTERFACES section 5 say, and the
    place counted in characters of the value."""
    with pytest.raises(InvalidRequest) as info:
        check_label_values({"note": "ok\x1b[31m"}, "task.toml [metadata]")
    err = info.value.to_dict()
    assert err["field"] == "label" and err["label"] == "note", err
    assert err["message"] == (
        "task.toml [metadata] label 'note' holds a raw control, bidirectional or tag character: "
        "U+001B (\\x1b) at character 3 of its value"
    )
    with pytest.raises(InvalidRequest) as info:
        check_label_values({"suite": "a‮b‮c"}, "the")
    assert info.value.details["field"] == "label"
    assert "U+202E (\\u202e) at character 2 of its value (and 1 more)" in info.value.message
    with pytest.raises(InvalidRequest) as info:  # a label set through Nacra is one line too
        check_label_values({"note": "one\ntwo"}, "the")
    assert "at character 4 of its value" in info.value.message


def test_an_unquoted_dotted_key_is_named_in_the_skipped_labels():
    """R7-NC-10 (round 7, C34): gpu.count = "2" makes a TOML table, which was dropped without a
    word although label keys may hold '.'. A table whose leaves are all strings under label-key
    paths is named, with the fix to quote the key; arrays and other structured tables stay silent."""
    labels, skipped = metadata_label_report(b'[metadata]\ngpu.count = "2"\ngpu.kind = "x"\nsuite = "toy"\n')
    assert labels == {"suite": "toy"}
    assert [k for k, _ in skipped] == ["gpu.count", "gpu.kind"]
    text = skipped_labels_warning(skipped)
    assert text is not None
    assert "'gpu.count', 'gpu.kind' (a dotted key makes a table, not a label" in text
    assert 'quote the key to make it one ("gpu.count" = "2")' in text
    quoted = b'[metadata]\n"gpu.count" = "2"\n'
    assert metadata_label_report(quoted) == ({"gpu.count": "2"}, [])
    structured = (
        b'[metadata]\ntags = ["a"]\nlimits.cpu = 2\n[metadata.author]\nname = "x"\nemails = ["a@b"]\n'
    )
    assert metadata_label_report(structured) == ({}, [])  # a number or an array inside: silent


# ------------------------------------------------------------------- [environment] resources (#10)


@pytest.mark.parametrize(
    ("toml", "expected"),
    [
        ("[environment]\nmemory_mb = 2048\ncpus = 1\n", Resources(memory_mb=2048, cpus=1)),
        ("[environment]\ncpus = 0.5\n", Resources(cpus=0.5)),
        ("[environment]\nmemory_mb = 512\ncpus = true\n", Resources(memory_mb=512)),  # a bool is no count
        ('[environment]\nmemory_mb = "2G"\n', None),  # not a whole number of MiB
        ("[environment]\nmemory_mb = 0\ncpus = -1\n", None),  # out of range
        ("[environment]\nmemory_mb = 2048.5\n", None),
        ("[environment]\ncpus = nan\n", None),
        ('[environment]\ndocker_image = "x"\n', None),
        ('[metadata]\nsuite = "toy"\n', None),
        ("not toml [", None),
        ("", None),
    ],
)
def test_environment_resources(toml: str, expected: Resources | None) -> None:
    assert environment_resources(toml.encode()) == expected
