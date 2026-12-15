"""Aggregate scenario runs into results/ (JSON + Markdown tables)."""

from __future__ import annotations

import json
import platform
import statistics
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional

from . import analyze
from .cases import BY_NAME

TIMING_KEYS = ["sae_ms", "eap_ms", "fourway_ms", "auth_to_m4_ms"]
COUNT_KEYS = ["beacon", "probe_req", "probe_resp", "auth", "sae_commit", "sae_confirm",
              "assoc_req", "assoc_resp", "eap", "eapol_key", "deauth", "data_protected", "total"]


def _stats(vals: List[float]) -> Optional[Dict[str, float]]:
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return {"n": len(vals), "median": round(statistics.median(vals), 3),
            "min": round(min(vals), 3), "max": round(max(vals), 3)}


def summarize_case(runs) -> Dict:
    caps = [analyze.load(r.pcap) for r in runs]
    timings = {k: _stats([c.timings_ms()[k] for c in caps]) for k in TIMING_KEYS}
    timings["wall_connect_s"] = _stats([r.wall_connect_s for r in runs])
    # a run that ended on the observation timeout only shows the teardown
    # deauth, which is not a rejection by the network
    timings["reject_ms"] = _stats([c.reject_ms() for c, r in zip(caps, runs) if r.outcome != "timeout"])
    r0 = runs[0] if runs else None
    evidence = []
    if r0 is not None:
        evidence += [e for e in r0.ap_events if any(k in e for k in (
            "PSK-MISMATCH", "Confirm mismatch", "Resending RADIUS", "Connection refused"))][:2]
        evidence += [l for l in r0.radius_log if "OpenSSL says error" in l or "Alert" in l][:2]
        evidence += [e for e in r0.sta_events if "skip RSN IE" in e or "AUTH-REJECT" in e
                     or "4-Way Handshake failed" in e][:1]
    counts = [c.counts() for c in caps]
    med_counts = {k: statistics.median([c.get(k, 0) for c in counts]) for k in COUNT_KEYS}
    return {
        "runs": len(runs),
        "connected": sum(r.connected for r in runs),
        "outcomes": sorted({r.outcome for r in runs}),
        "timings": timings,
        "frame_counts_median": med_counts,
        "evidence": evidence,
        "m1_sent_median": statistics.median([c.key_labels().count("M1") for c in caps]) if caps else 0,
        "eapol_key_sequence": caps[0].key_labels() if caps else [],
        "eap_sequence": caps[0].eap_codes() if caps else [],
    }


def _tool_version(cmd: List[str], env=None) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5, env=env)
        return (out.stdout + out.stderr).strip().splitlines()[0]
    except Exception:  # noqa: BLE001
        return "?"


def environment(tools, radius_env=None) -> Dict:
    return {
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "hostapd": _tool_version([tools("hostapd"), "-v"]),
        "wpa_supplicant": _tool_version([tools("wpa_supplicant"), "-v"]),
        "freeradius": _tool_version([tools("freeradius"), "-v"], radius_env).split(",")[0],
        "radios": "mac80211_hwsim (2 radios used + hwsim0 monitor)",
    }


def _fmt(s: Optional[Dict]) -> str:
    if not s:
        return "-"
    return f"{s['median']:.3f} ({s['min']:.3f}-{s['max']:.3f})"


def write(outdir: Path, summary: Dict, tests: Dict[str, str], env: Dict) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    data = {"environment": env, "cases": summary, "tests": tests}
    (outdir / "summary.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    # per-case pass/fail: a case passes when every test parametrised on it passed
    lines = ["| case | scenario | expected | observed outcome | runs | tests passed | result |",
             "|---|---|---|---|---|---|---|"]
    for name, s in summary.items():
        mine = {k: v for k, v in tests.items() if f"[{name}]" in k or f"[{name}-" in k}
        ok = sum(v == "passed" for v in mine.values())
        verdict = "PASS" if mine and ok == len(mine) else "FAIL"
        obs = ", ".join(s["outcomes"])
        lines.append(f"| `{name}` | {BY_NAME[name].title} | {BY_NAME[name].expect} | {obs} "
                     f"| {s['runs']} | {ok}/{len(mine)} | {verdict} |")
    (outdir / "cases.md").write_text("\n".join(lines) + "\n")

    lines = ["Median (min-max) over runs, from hwsim0 capture timestamps; ms unless noted.", "",
             "| case | SAE commit->confirm | EAP start->Success | 4-way M1->M4 | first Auth->M4 | wall: supplicant start->CONNECTED (s) |",
             "|---|---|---|---|---|---|"]
    for name, s in summary.items():
        if not s["connected"]:
            continue
        t = s["timings"]
        lines.append(f"| `{name}` | {_fmt(t['sae_ms'])} | {_fmt(t['eap_ms'])} | {_fmt(t['fourway_ms'])} "
                     f"| {_fmt(t['auth_to_m4_ms'])} | {_fmt(t['wall_connect_s'])} |")
    (outdir / "timings.md").write_text("\n".join(lines) + "\n")

    hdr = ["case"] + COUNT_KEYS
    lines = ["Median frame counts per run (hwsim0, retries de-duplicated).", "",
             "| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    for name, s in summary.items():
        c = s["frame_counts_median"]
        lines.append("| `" + name + "` | " + " | ".join(f"{c[k]:g}" for k in COUNT_KEYS) + " |")
    (outdir / "frame_counts.md").write_text("\n".join(lines) + "\n")

    lines = ["Rejection cases: what the capture and logs show (evidence from run 0).", "",
             "| case | observed outcome | first Auth -> rejecting frame (ms) | M1 sent | EAP frames | EAPOL-Key | evidence |",
             "|---|---|---|---|---|---|---|"]
    for name, s in summary.items():
        if BY_NAME[name].expect != "reject":
            continue
        ev = "<br>".join(f"`{e}`" for e in s["evidence"]) or "-"
        c = s["frame_counts_median"]
        lines.append(f"| `{name}` | {', '.join(s['outcomes'])} | {_fmt(s['timings']['reject_ms'])} "
                     f"| {s['m1_sent_median']:g} | {c['eap']:g} | {c['eapol_key']:g} | {ev} |")
    (outdir / "failures.md").write_text("\n".join(lines) + "\n")

    lines = ["| item | value |", "|---|---|"] + [f"| {k} | {v} |" for k, v in env.items()]
    (outdir / "environment.md").write_text("\n".join(lines) + "\n")


def regenerate(repo: Path) -> None:
    """Rebuild results/ from the saved per-run result.json + pcaps of the
    last lab session (run/lab/), keeping the recorded pytest outcomes."""
    from .cases import CASES
    from .lab import RunResult, _tool, radius_env
    base = repo / "run" / "lab"
    old = json.loads((repo / "results" / "summary.json").read_text())
    runs = {}
    for c in CASES:
        d = base / c.name
        if d.is_dir():
            runs[c.name] = [RunResult(**json.loads((x / "result.json").read_text()))
                            for x in sorted(d.iterdir()) if (x / "result.json").exists()]
    summary = {n: summarize_case(r) for n, r in runs.items()}
    env = old["environment"]
    env["freeradius"] = _tool_version([_tool("freeradius"), "-v"], radius_env()).split(",")[0]
    write(repo / "results", summary, old["tests"], env)


if __name__ == "__main__":
    regenerate(Path(__file__).resolve().parent.parent)
