"""Fixtures of the black-box contract suite. See README.md."""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from helmc.agent import KIND, Agent  # noqa: E402

# Variables of the developer's shell must not leak into the agents under test.
for _name in [k for k in os.environ if k.startswith("HELM_") and k not in ("HELM_CONTRACT_BIN", "HELM_OPENAPI")]:
    del os.environ[_name]


def pytest_report_header(config):
    return f"helm agent under test: {KIND}"


def pytest_sessionstart(session):
    subprocess.run(["nft", "flush", "ruleset"], capture_output=True)


@pytest.fixture
def make_agent(request):
    made = []

    def make(**kw):
        a = Agent(**kw)
        made.append(a)
        return a

    yield make
    failed = getattr(request.node, "rep_call", None) is not None and request.node.rep_call.failed
    for a in made:
        if failed:
            log = a.log()
            if log.strip():
                sys.stderr.write(f"\n----- agent log ({a.kind}) -----\n{log[-4000:]}\n")
        a.close()


@pytest.fixture
def agent(make_agent):
    """A started agent with the owner and member phones paired, default fakes."""
    return make_agent().start()


@pytest.fixture
def unclaimed(make_agent):
    """A started agent nobody has claimed yet."""
    return make_agent(devices=False).start()


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, "rep_" + rep.when, rep)
