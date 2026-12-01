"""Session fixtures for the v4.3 independent-federation acceptance suite.

One session-scoped two-deployment stack (two real uvicorn subprocesses, two
SQLite databases, two KMS vaults, two federation service credentials) is
booted, onboarded, and trusted once; the test files exercise the programme
against it. Tests that need a *fresh* or destructively-mutated world spin up
their own throwaway stack so they never disturb the shared one.

The KMS-failure test uses ``fresh_stack`` + ``set_kms_unavailable`` on a
running deployment: the outage is modelled by creating the deployment's KMS
down-flag file (the server consults it before every managed signing op), and
recovery by removing it - no restart required.

Teardown ALWAYS runs (try/finally) so a failed onboarding step can never
leak uvicorn servers or SQLite handles into the next fixture.
"""
from __future__ import annotations

import pytest

from tests.federation_independent._stack import TwoDeploymentStack


@pytest.fixture(scope="session")
def fed_stack():
    stack = TwoDeploymentStack()
    try:
        stack.boot()
        stack.onboard()
        stack.establish_trust()
        yield stack
    finally:
        stack.close()


@pytest.fixture()
def fresh_stack():
    """A throwaway two-deployment world (booted + onboarded + trusted),
    isolated from the session stack. Use when a test mutates trust or keys
    destructively (rotation, revocation, KMS outage, negative verify rows).
    Each call is a clean world: no cross-test contamination."""
    stack = TwoDeploymentStack()
    try:
        stack.boot()
        stack.onboard()
        stack.establish_trust()
        yield stack
    finally:
        stack.close()
