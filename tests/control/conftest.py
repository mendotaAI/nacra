"""Fixtures of the control-plane tests (fakes live in ``control_fakes``)."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from control_fakes import ALICE, Env, make_env

from nacra.core.clock import FakeClock
from nacra.core.config import NacraConfig
from nacra.core.models import Role


@pytest.fixture
def env(config: NacraConfig, clock: FakeClock) -> Iterator[Env]:
    """A started control plane with fake components; users alice (all roles), bob, carol, vic."""
    yield from _env(config, clock, real_cel=False)


@pytest.fixture
def cel_env(config: NacraConfig, clock: FakeClock) -> Iterator[Env]:
    """:func:`env` with the real CEL engine and verdict machine (policies are CEL, not Python)."""
    yield from _env(config, clock, real_cel=True)


def _env(config: NacraConfig, clock: FakeClock, *, real_cel: bool) -> Iterator[Env]:
    environment = make_env(config, clock, real_cel=real_cel)
    environment.plane.bootstrap("alice")
    for user, roles in (
        ("bob", [Role.CONTROLLER, Role.AUDITOR, Role.VIEWER]),
        ("carol", [Role.OWNER]),
        ("vic", [Role.VIEWER]),
    ):
        environment.api(ALICE).user_create(user, roles, environment.op("user.create"))
    yield environment
    environment.plane.close()
