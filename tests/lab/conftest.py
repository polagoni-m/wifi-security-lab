"""Session fixture: run every scenario WLAB_REPEAT times on hwsim, keep the
pcaps/logs under run/lab/, and (with WLAB_WRITE_RESULTS=1) write the
aggregated tables to results/.

Roaming scenarios (test_roaming.py) run every case for its own number of
sessions (wlab.roam_cases) under run/roam/; WLAB_WRITE_ROAM=1 writes
results/roaming.md + roaming.json."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

import pytest

from wlab import analyze, lab, report, roam_lab, roam_report
from wlab.cases import CASES
from wlab.roam_cases import ROAM_CASES

REPEAT = int(os.environ.get("WLAB_REPEAT", "3"))
ONLY = [s for s in os.environ.get("WLAB_CASES", "").split(",") if s]
BASE = lab.REPO / "run" / "lab"

ROAM_ONLY = [s for s in os.environ.get("WLAB_ROAM_CASES", "").split(",") if s]
ROAM_BASE = lab.REPO / "run" / "roam"

_RUNS: Dict[str, List[lab.RunResult]] = {}
_TESTS: Dict[str, str] = {}
_ROAM_RUNS: Dict[str, List[roam_lab.RoamRunResult]] = {}
_ROAM_TESTS: Dict[str, str] = {}


def selected_cases():
    return [c for c in CASES if not ONLY or c.name in ONLY]


def selected_roam_cases():
    return [c for c in ROAM_CASES if not ROAM_ONLY or c.name in ROAM_ONLY]


def pytest_collection_modifyitems(config, items):
    reason = lab.lab_available()
    roam_reason = reason or roam_lab.roam_available()
    for it in items:
        p = str(it.fspath)
        if "tests/lab" not in p:
            continue
        r = roam_reason if p.endswith("test_roaming.py") else reason
        if r:
            it.add_marker(pytest.mark.skip(reason=f"hwsim lab unavailable: {r}"))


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


@pytest.fixture(scope="session")
def roam_runs():
    """name -> [RoamRunResult], one per session; executed lazily."""
    class _Lazy(dict):
        def __missing__(self, name):
            case = next(c for c in ROAM_CASES if c.name == name)
            rs = [roam_lab.run_roam_case(case, s, ROAM_BASE) for s in range(case.sessions)]
            self[name] = rs
            _ROAM_RUNS[name] = rs
            return rs
    return _Lazy()


@pytest.fixture(scope="session")
def roam_caps(roam_runs):
    """name -> [{"handoffs": [...], "checks": [...]}] per session."""
    class _Lazy(dict):
        def __missing__(self, name):
            case = next(c for c in ROAM_CASES if c.name == name)
            v = [roam_report.analyze_run(case, r) for r in roam_runs[name]]
            self[name] = v
            return v
    return _Lazy()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_makereport(item, call):
    if call.when == "call" and "tests/lab" in str(item.fspath):
        d = _ROAM_TESTS if str(item.fspath).endswith("test_roaming.py") else _TESTS
        if call.excinfo is None:
            d[item.name] = "passed"
        elif call.excinfo.errisinstance(pytest.skip.Exception):
            d[item.name] = "skipped"
        else:
            d[item.name] = "failed"


def pytest_sessionfinish(session, exitstatus):
    if os.environ.get("WLAB_WRITE_ROAM") == "1" and _ROAM_RUNS:
        names = roam_report.order(_ROAM_RUNS)
        summary = {n: roam_report.summarize_case(roam_report.case(n), _ROAM_RUNS[n]) for n in names}
        fails = {n: roam_report.failure_summary(roam_report.case(n), _ROAM_RUNS[n])
                 for n in names if n in roam_report.FALLBACK_CASES}
        env = report.environment(lab._tool, lab.radius_env())
        env["radios"] = "mac80211_hwsim radios=3 (AP1 ch 1, STA, AP2 ch 11) + hwsim0 monitor"
        roam_report.write(lab.REPO / "results", summary, dict(sorted(_ROAM_TESTS.items())), env, fails)
    if os.environ.get("WLAB_WRITE_RESULTS") != "1" or not _RUNS:
        return
    order = [c.name for c in CASES if c.name in _RUNS]
    summary = {n: report.summarize_case(_RUNS[n]) for n in order}
    report.write(lab.REPO / "results", summary, dict(sorted(_TESTS.items())),
                 report.environment(lab._tool, lab.radius_env()))
