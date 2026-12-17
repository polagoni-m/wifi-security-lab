"""Aggregate roaming runs into results/roaming.md + results/roaming.json."""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Dict, List, Optional

from . import action, crypto, dot11, roam
from .cases import PSK
from .roam_cases import ROAM_BY_NAME, ROAM_CASES
from .report import _fmt, _stats

AKM_LABEL = {"psk": "WPA2-PSK", "sae": "WPA3-SAE", "eap": "802.1X EAP-TLS"}


def xxkey_for(case, run) -> Optional[bytes]:
    if case.mode == "psk":
        return crypto.pmk_from_passphrase(PSK, case.ssid)
    return roam.xxkey_from_log(Path(run.dir) / "wpa_supplicant.log")


def analyze_run(case, run) -> Dict:
    hs = roam.load(run.pcap, run.sta_mac)
    checks: List[Optional[roam.FtCheck]] = []
    xx = xxkey_for(case, run) if case.ft else None
    if xx is not None:
        checks = roam.verify_chain(hs, xx, case.ssid.encode())
    return {"handoffs": hs, "checks": checks}


def _btm_facts(run) -> Dict:
    """802.11k / 802.11v frames of one BTM run (unprotected: FT-PSK, no PMF)."""
    frames = dot11.load(run.pcap)
    out: Dict = {}
    for f in frames:
        if f.name == "rm_neighbor_req" and "nr_req" not in out:
            out["nr_req"] = f.ts
        elif f.name == "rm_neighbor_resp" and "nr_resp" not in out:
            out["nr_resp"] = f.ts
            out["nr_bssids"] = [n.bssid for n in action.parse_rm_neighbor(f.body).neighbors]
        elif f.name == "wnm_btm_req" and "btm_req" not in out:
            b = action.parse_btm(f.body)
            out["btm_req"] = f.ts
            out["btm_mode"] = b.request_mode
            out["btm_candidates"] = [n.bssid for n in b.candidates]
        elif f.name == "wnm_btm_resp" and "btm_resp" not in out:
            b = action.parse_btm(f.body)
            out["btm_resp"] = f.ts
            out["btm_status"] = b.status_name
            out["btm_target"] = b.target_bssid
    return out


def summarize_case(case, runs) -> Dict:
    samples, verdicts, attempts = [], [], []
    initial_ok, ft_checked = [], []
    btm = []
    for r in runs:
        a = analyze_run(case, r)
        attempts += r.attempts
        rs = [h for h in a["handoffs"] if not h.initial]
        for h, c in zip(a["handoffs"], a["checks"] or [None] * len(a["handoffs"])):
            if c is not None and h.initial:
                initial_ok.append(c.all_ok)
            elif c is not None:
                ft_checked.append(c.all_ok)
        for h in rs:
            samples.append({
                "kind": h.kind, "ok": h.ok, "src": h.src, "dst": h.dst,
                "keys_ms": h.keys_ms, "data_ms": h.data_ms, "frames": h.mgmt_eapol_frames,
                "auth_algs": h.auth_algs, "eap_frames": h.eap_frames, "eapol_keys": h.key_labels,
                "failed_by": h.failed_by, "status": h.status})
        if case.method == "btm":
            btm.append(_btm_facts(r))
        verdicts.append(r.connected)
    roams_ok = [s for s in samples if s["ok"] and s["kind"] == case.expect]
    out = {
        "title": case.title, "mode": case.mode, "method": case.method, "expect": case.expect,
        "sessions": len(runs), "attempts": len(attempts),
        "capture_drops": sum(getattr(r, "capture_drops", 0) for r in runs),
        "attempt_outcomes": sorted({a["outcome"] for a in attempts}),
        "roams_expected_kind": len(roams_ok),
        "keys_ms": _stats([s["keys_ms"] for s in roams_ok]),
        "data_ms": _stats([s["data_ms"] for s in roams_ok]),
        "wall_ms": _stats([a["wall_ms"] for a in attempts if a["outcome"] == "connected"]),
        "frames_median": statistics.median([s["frames"] for s in roams_ok]) if roams_ok else None,
        "eap_frames_median": statistics.median([s["eap_frames"] for s in roams_ok]) if roams_ok else None,
        "ft_verified": f"{sum(ft_checked)}/{len(ft_checked)}" if ft_checked else "-",
        "initial_verified": f"{sum(initial_ok)}/{len(initial_ok)}" if initial_ok else "-",
        "samples": samples,
    }
    if btm:
        def d(b, x, y):
            return None if x not in b or y not in b else round((b[y] - b[x]) * 1000.0, 3)
        out["btm"] = {
            "runs": btm,
            "nr_req_to_resp_ms": _stats([d(b, "nr_req", "nr_resp") for b in btm]),
            "btm_req_to_resp_ms": _stats([d(b, "btm_req", "btm_resp") for b in btm]),
            "btm_statuses": sorted({b.get("btm_status") or "-" for b in btm}),
        }
        # BTM Response -> first FT Authentication of the steered roam
        gaps = []
        for b, r in zip(btm, runs):
            hs = [h for h in roam.load(r.pcap, r.sta_mac) if not h.initial]
            if hs and "btm_resp" in b:
                gaps.append(round((hs[0].t_start - b["btm_resp"]) * 1000.0, 3))
        out["btm"]["btm_resp_to_roam_start_ms"] = _stats(gaps)
    return out


def _md_table(summary: Dict) -> List[str]:
    lines = ["| case | security | trigger | transition | samples (roams of the expected kind) | handoff: first roam frame -> keys installed (ms) "
             "| handoff: first roam frame -> first protected data via target (ms) | mgmt+EAPOL frames per handoff (median) "
             "| EAP frames per handoff (median) | FT key hierarchy verified |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for name, s in summary.items():
        if s["expect"] == "fail":
            continue
        trig = {"ft_air": "ROAM", "full": "ROAM", "ft_ds": "FT_DS", "btm": "BSS_TM_REQ"}[s["method"]]
        lines.append(f"| `{name}` | {AKM_LABEL[s['mode']]} | {trig} | {s['expect']} | {s['roams_expected_kind']}/{s['attempts']} "
                     f"| {_fmt(s['keys_ms'])} | {_fmt(s['data_ms'])} | {s['frames_median']:g} "
                     f"| {s['eap_frames_median']:g} | {s['ft_verified']} |")
    return lines


def write(outdir: Path, summary: Dict, tests: Dict[str, str], env: Dict, failures: Dict) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    data = {"environment": env, "cases": summary, "failures": failures, "tests": tests}
    (outdir / "roaming.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    L = ["# Roaming results (802.11r/k/v on mac80211_hwsim)", "",
         "Simulated radios: no RF, no real channel or scan timing. Latencies are the software path "
         "(hostapd, wpa_supplicant, mac80211, hwsim) on one host, from hwsim0 capture timestamps, "
         "and are not representative of real hardware.", "",
         "Median (min-max) over all roams of the expected kind.", ""]
    L += _md_table(summary)
    drops = {n: s["capture_drops"] for n, s in summary.items() if s["capture_drops"]}
    if drops:
        L += ["", "tcpdump reported frames dropped by the kernel in: " + ", ".join(
            f"`{n}` ({d})" for n, d in drops.items()) + ". A roam whose key-setup frame is missing "
            "from the capture for that reason has no measured latency and is not in the sample count."]
    L += ["", "Initial association (FT AKMs): PMKR1Name in M2 and the M2/M3/M4 MICs re-derived from "
          "the FT key hierarchy, and the first data frame decrypted with the derived TK:", "",
          "| case | sessions verified |", "|---|---|"]
    for name, s in summary.items():
        if s["initial_verified"] != "-":
            L.append(f"| `{name}` | {s['initial_verified']} |")
    for name, s in summary.items():
        if "btm" in s:
            b = s["btm"]
            L += ["", f"802.11k/v steering (`{name}`): Neighbor Report request->response "
                  f"{_fmt(b['nr_req_to_resp_ms'])} ms; BTM Request->Response {_fmt(b['btm_req_to_resp_ms'])} ms "
                  f"(status {', '.join(b['btm_statuses'])}); BTM Response->first FT Authentication "
                  f"{_fmt(b['btm_resp_to_roam_start_ms'])} ms."]
    L += ["", "## Failure and fallback cases", "",
          "| case | sessions | attempt outcome | what the capture shows | evidence (logs, session 0) |",
          "|---|---|---|---|---|"]
    for name, f in failures.items():
        ev = "<br>".join(f"`{e}`" for e in f["evidence"]) or "-"
        L.append(f"| `{name}` | {f['sessions']} | {', '.join(f['outcomes'])} | {f['capture']} | {ev} |")
    L += ["", "## Environment", "", "| item | value |", "|---|---|"] + [f"| {k} | {v} |" for k, v in env.items()]
    (outdir / "roaming.md").write_text("\n".join(L) + "\n")


def order(names) -> List[str]:
    return [c.name for c in ROAM_CASES if c.name in names]


def case(name):
    return ROAM_BY_NAME[name]


FALLBACK_CASES = ("ft_md_mismatch", "ft_rrkey_mismatch", "ft_disabled_target")

EVIDENCE = {
    "wpa_supplicant.log": ["SME: FT mobility domain", "SME: Trying to use FT over-the-air",
                           "SME: Authentication timed out", "into ignore list"],
    "hostapd.log": ["FT(RRB): Failed to decrypt", "No PMK-R1 available in local cache"],
}


def _evidence(run) -> List[str]:
    out = []
    for log, needles in EVIDENCE.items():
        try:
            lines = (Path(run.dir) / log).read_text(errors="replace").splitlines()
        except FileNotFoundError:
            continue
        start = next((i for i, l in enumerate(lines) if "Control interface command 'ROAM" in l), 0) \
            if log == "wpa_supplicant.log" else 0
        for n in needles:
            hit = next((l for l in lines[start:] if n in l), None)
            if hit:
                out.append(hit.split(": ", 1)[1].strip() if hit[:10].isdigit() else hit.strip())
    return out


def describe_fallback(run) -> str:
    hs = roam.roams(roam.load(run.pcap, run.sta_mac))
    if not hs:
        return "no roam attempt"
    h = hs[0]
    parts = []
    if h.kind == "ft_air":
        req = [f for f in h.frames if f.subtype == 11 and f.addr2 == run.sta_mac]
        resp = [f for f in h.frames if f.subtype == 11 and f.addr1 == run.sta_mac]
        mde = {f.ies.get(54, b"")[:2].hex() for f in req}
        parts.append(f"{len(req)} FT Auth requests (alg 2, MDID {', '.join(sorted(mde))}) to the target, "
                     f"{len(resp)} answered")
    elif h.ok:
        algs = sorted(set(h.auth_algs))
        parts.append(f"{h.kind} roam to the target: auth alg {algs}, reassoc without FTE, "
                     f"4-way {'-'.join(h.key_labels)}")
    if not h.ok and len(hs) > 1:
        fb = hs[1]
        where = "the previous AP" if fb.dst == h.src else "the target"
        parts.append(f"then a {'successful' if fb.ok else 'failed'} full association with {where} "
                     f"(auth alg {sorted(set(fb.auth_algs))}, 4-way {'-'.join(fb.key_labels)})")
    return "; ".join(parts)


def failure_summary(case, runs) -> Dict:
    outs = sorted({a["outcome"] for r in runs for a in r.attempts})
    return {"sessions": len(runs), "outcomes": outs,
            "capture": describe_fallback(runs[0]) if runs else "-",
            "evidence": _evidence(runs[0]) if runs else []}
