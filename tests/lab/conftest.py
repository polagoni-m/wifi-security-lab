"""Session fixture: run every scenario WLAB_REPEAT times on hwsim, keep the
pcaps/logs under run/lab/, and (with WLAB_WRITE_RESULTS=1) write the
aggregated tables to results/."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

import pytest

from wlab import analyze, lab, report
from wlab.cases import CASES

REPEAT = int(os.environ.get("WLAB_REPEAT", "3"))
ONLY = [s for s in os.environ.get("WLAB_CASES", "").split(",") if s]
BASE = lab.REPO / "run" / "lab"

_RUNS: Dict[str, List[lab.RunResult]] = {}
_TESTS: Dict[str, str] = {}


def selected_cases():
    return [c for c in CASES if not ONLY or c.name in ONLY]


def pytest_collection_modifyitems(config, items):
    reason = lab.lab_available()
    if reason:
        skip = pytest.mark.skip(reason=f"hwsim lab unavailable: {reason}")
        for it in items:
            if "tests/lab" in str(it.fspath):
                it.add_marker(skip)


@pytest.fixture(scope="session")
def runs():
    """name -> [RunResult]; scenarios execute lazily, once per session."""
    class _Lazy(dict):
        def __missing__(self, name):
            case = next(c for c in CASES if c.name == name)
            rs = [lab.run_case(case, i, BASE) for i in range(REPEAT)]
            self[name] = rs
            _RUNS[name] = rs
            return rs
    return _Lazy()


@pytest.fixture(scope="session")
def caps(runs):
    class _Lazy(dict):
        def __missing__(self, name):
            v = [analyze.load(r.pcap) for r in runs[name]]
            self[name] = v
            return v
    return _Lazy()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_makereport(item, call):
    if call.when == "call" and "tests/lab" in str(item.fspath):
        if call.excinfo is None:
            _TESTS[item.name] = "passed"
        elif call.excinfo.errisinstance(pytest.skip.Exception):
            _TESTS[item.name] = "skipped"
        else:
            _TESTS[item.name] = "failed"


def pytest_sessionfinish(session, exitstatus):
    if os.environ.get("WLAB_WRITE_RESULTS") != "1" or not _RUNS:
        return
    order = [c.name for c in CASES if c.name in _RUNS]
    summary = {n: report.summarize_case(_RUNS[n]) for n in order}
    report.write(lab.REPO / "results", summary, dict(sorted(_TESTS.items())),
                 report.environment(lab._tool, lab.radius_env()))
