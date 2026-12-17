"""End-to-end roaming checks on hwsim captures (two APs, one STA).
Every assertion runs against every session and every roam of a case."""

from __future__ import annotations

from pathlib import Path

import pytest

from wlab import action, ccmp, crypto, dot11, ft, roam
from wlab.cases import PSK
from wlab.roam_cases import MDID, OTHER_MDID, ROAM_BY_NAME

from .conftest import selected_roam_cases

ALL = [c.name for c in selected_roam_cases()]
OK = [n for n in ALL if ROAM_BY_NAME[n].expect != "fail"]
FT = [n for n in OK if ROAM_BY_NAME[n].expect in ("ft_air", "ft_ds")]
FULL = [n for n in OK if ROAM_BY_NAME[n].expect == "full"]
FAIL = [n for n in ALL if ROAM_BY_NAME[n].expect == "fail"]


def _only(names, *wanted):
    return [n for n in wanted if n in names]


def _roams(cap):
    return roam.roams(cap["handoffs"])


def _complete(name, r, cap):
    """Roams of a session, minus any whose key setup is missing from the
    capture only because tcpdump dropped frames (reported by tcpdump, and the
    daemons' logs show the handshake completed).  At most one per case."""
    rs = _roams(cap)
    if not r.capture_drops:
        return rs
    keep = []
    for h in rs:
        if not h.ok and h.failed_by in ("deauth", "abandoned", None) and h.kind == "full" \
                and h.key_labels == ["M1", "M2", "M3"]:
            ap_log = (Path(r.dir) / "hostapd.log").read_text(errors="replace")
            assert "received EAPOL-Key frame (4/4 Pairwise)" in ap_log
            _LOST.setdefault(name, set()).add((r.session, round(h.t_start, 6)))
            continue
        keep.append(h)
    assert len(_LOST.get(name, ())) <= 1, _LOST
    return keep


def _lost_in(name, session):
    return sum(1 for s, _ in _LOST.get(name, ()) if s == session)


# case -> {(session, handoff start)}: a set, because several tests call
# _complete on the same capture and one gap must not be counted twice
_LOST: dict = {}


# ------------------------------------------------------------- outcomes
@pytest.mark.parametrize("name", ALL)
def test_roam_attempt_outcomes(name, roam_runs):
    c = ROAM_BY_NAME[name]
    want = "connected_other" if c.expect == "fail" else "connected"
    for r in roam_runs[name]:
        assert r.connected, f"{name}#{r.session}: initial connection failed"
        assert r.first_bssid == r.ap1, "initial association must be with AP1 (bssid_hint)"
        assert len(r.attempts) == c.roams, r.attempts
        assert [a["outcome"] for a in r.attempts] == [want] * c.roams, r.attempts


@pytest.mark.parametrize("name", OK)
def test_handoff_kind_and_alternation(name, roam_runs, roam_caps):
    c = ROAM_BY_NAME[name]
    for r, cap in zip(roam_runs[name], roam_caps[name]):
        rs = _complete(name, r, cap)
        # only a roam excused by _complete (tcpdump drop, hostapd saw M4) may be missing
        assert len(rs) == c.roams - _lost_in(name, r.session), [(h.kind, h.ok) for h in rs]
        if not rs:
            continue
        assert [h.kind for h in rs] == [c.expect] * len(rs), [(h.kind, h.ok) for h in rs]
        assert all(h.ok for h in rs)
        # alternates AP1 -> AP2 -> AP1 ... and matches what was commanded
        if len(rs) == c.roams:
            assert [(h.src, h.dst) for h in rs] == [(a["src"], a["dst"]) for a in r.attempts]
        assert rs[0].src == r.ap1 and rs[0].dst == r.ap2
        for h in rs:
            assert h.keys_ms is not None and h.keys_ms > 0
            assert h.data_ms is not None and h.data_ms >= h.keys_ms, "data only after key setup"


# ------------------------------------------------------------- FT roams
@pytest.mark.parametrize("name", FT)
def test_ft_roam_frames(name, roam_caps):
    """FT: four frames, no EAP, no SAE, no EAPOL-Key 4-way handshake."""
    c = ROAM_BY_NAME[name]
    for cap in roam_caps[name]:
        for h in _roams(cap):
            assert h.mgmt_eapol_frames == 4, [f.name for f in h.frames]
            assert not h.keys and h.eap_frames == 0
            assert h.auth_algs == ([2] if c.expect == "ft_air" else [])
            rreq = h.first("reassoc_req")
            rresp = h.first("reassoc_resp")
            assert rreq is not None and rresp is not None and rresp.status == 0
            el = ft.frame_elements(rreq)
            assert el.mde_parsed.mdid == bytes.fromhex(MDID)
            assert el.rsn.akm_ids == [{"psk": 4, "sae": 9, "eap": 3}[c.mode]]
            assert not el.fte_parsed.mic_zero
            fte = ft.frame_elements(rresp).fte_parsed
            assert fte.gtk is not None, "Reassociation Response must deliver the GTK in the FTE"
            if c.mode == "sae":
                assert fte.igtk is not None, "PMF: IGTK in the FTE"


@pytest.mark.parametrize("name", _only(FT, "ft_psk_ds"))
def test_ft_over_ds_action_frames_in_clear(name, roam_caps):
    """Without PMF the FT Request/Response Action frames are readable and
    go through the current AP, naming the target."""
    for cap in roam_caps[name]:
        for h in _roams(cap):
            req = h.first("ft_request")
            resp = h.first("ft_response")
            assert req is not None and resp is not None
            assert req.addr1 == h.src and resp.addr2 == h.src
            a = action.parse_ft_action(req.body)
            assert a.sta == h.sta and a.target_ap == h.dst
            assert action.parse_ft_action(resp.body).status == 0


@pytest.mark.parametrize("name", FT)
def test_mde_over_ds_bit(name, roam_caps):
    over_ds = ROAM_BY_NAME[name].method == "ft_ds"
    for cap in roam_caps[name]:
        for h in _roams(cap):
            assert ft.frame_elements(h.first("reassoc_resp")).mde_parsed.over_ds == over_ds


@pytest.mark.parametrize("name", FT)
def test_ft_key_hierarchy_verifies(name, roam_caps):
    """PMK-R0 -> PMK-R1 -> PTK re-derived offline (XXKey: passphrase for
    FT-PSK; the lab's supplicant debug log for FT-SAE / FT-EAP): PMKR0Name and
    PMKR1Name match the RSNEs, both FTE MICs verify, PMF-protected FT Action
    frames decrypt under the previous TK, and the first data frame through the
    target decrypts under the new TK and carries the lab's probe payload."""
    pytest.importorskip("cryptography")
    for cap in roam_caps[name]:
        pairs = [(h, c) for h, c in zip(cap["handoffs"], cap["checks"]) if h.ok]
        assert len(cap["checks"]) == len(cap["handoffs"])
        h0, c0 = pairs[0]
        assert h0.initial and c0 is not None, "initial FT association"
        assert c0.all_ok, c0
        assert len(c0.eapol_mics) == 3
        assert len(pairs) == 1 + ROAM_BY_NAME[name].roams
        for h, chk in pairs[1:]:
            assert chk is not None and chk.all_ok, (h.kind, chk)
            # the first protected data frame through the target is normally the
            # probe; the STA's kernel may send an IPv6 MLD report first.  Either
            # way it must decrypt to an LLC/SNAP IPv6 frame under the derived TK
            pt = ccmp.decrypt(h.data_frame, chk.keys.tk)
            assert pt is not None and pt.startswith(bytes.fromhex("aaaa0300000086dd"))
            if ROAM_BY_NAME[name].method == "ft_ds" and ROAM_BY_NAME[name].mode != "psk":
                assert chk.ds_action_decrypted is True


@pytest.mark.parametrize("name", _only(FT, "ft_psk_air"))
def test_ft_wrong_passphrase_does_not_verify(name, roam_caps):
    """Negative control: the same chain under a wrong XXKey fails."""
    pytest.importorskip("cryptography")
    for cap in roam_caps[name]:
        bad = crypto.pmk_from_passphrase("not-the-right-one-42", "wlab")
        checks = roam.verify_chain(cap["handoffs"], bad, b"wlab")
        assert not any(c.all_ok for c in checks if c is not None)


# ----------------------------------------------------------- full roams
@pytest.mark.parametrize("name", FULL)
def test_full_roam_reauthenticates(name, roam_runs, roam_caps):
    c = ROAM_BY_NAME[name]
    for r, cap in zip(roam_runs[name], roam_caps[name]):
        for h in _complete(name, r, cap):
            assert h.key_labels == ["M1", "M2", "M3", "M4"]
            assert set(h.auth_algs) == ({3} if c.mode == "sae" else {0})
            if c.mode == "sae":
                assert h.auth_algs == [3, 3], "commit + confirm"
            rreq = h.first("reassoc_req")
            assert rreq is not None and ft.EID_FTE not in rreq.ies
            if c.mode == "eap":
                assert h.eap_frames >= 4, "a full EAP-TLS exchange on every roam"
            else:
                assert h.eap_frames == 0


@pytest.mark.parametrize("name", _only(FULL, "full_psk", "ft_disabled_target"))
def test_full_psk_roam_mics_verify(name, roam_runs, roam_caps):
    """Non-FT WPA2-PSK roam: PMK from the passphrase, PTK per 4-way."""
    from wlab import analyze
    for r, cap in zip(roam_runs[name], roam_caps[name]):
        for h in _complete(name, r, cap):
            sub = analyze.Capture(frames=h.frames, ap=h.dst, ssid="wlab", keys=h.keys)
            res = crypto.check_psk_handshake(sub, PSK)
            assert [(r[0], r[2]) for r in res] == [("M2", True), ("M3", True), ("M4", True)]


@pytest.mark.parametrize("name", FULL)
def test_full_roam_costs_more_frames_than_ft(name, roam_caps):
    for cap in roam_caps[name]:
        for h in _roams(cap):
            assert h.mgmt_eapol_frames > 4


# ------------------------------------------------------------- 802.11k/v
@pytest.mark.parametrize("name", _only(OK, "ft_psk_btm"))
def test_btm_steered_roam(name, roam_runs, roam_caps):
    for r, cap in zip(roam_runs[name], roam_caps[name]):
        frames = dot11.load(r.pcap)
        nreq = [f for f in frames if f.name == "rm_neighbor_req" and f.addr2 == r.sta_mac]
        nresp = [f for f in frames if f.name == "rm_neighbor_resp" and f.addr1 == r.sta_mac]
        assert nreq and nresp
        nbrs = action.parse_rm_neighbor(nresp[0].body).neighbors
        assert r.ap2 in [n.bssid for n in nbrs]
        breq = [f for f in frames if f.name == "wnm_btm_req" and f.addr1 == r.sta_mac]
        bresp = [f for f in frames if f.name == "wnm_btm_resp" and f.addr2 == r.sta_mac]
        assert breq and bresp
        q = action.parse_btm(breq[0].body)
        assert q.request_mode & action.BTM_PREF_LIST and q.request_mode & action.BTM_DISASSOC_IMMINENT
        assert [n.bssid for n in q.candidates] == [r.ap2]
        p = action.parse_btm(bresp[0].body)
        assert p.status_name == "accept" and p.target_bssid == r.ap2
        assert p.dialog_token == q.dialog_token
        h = _roams(cap)[0]
        assert h.kind == "ft_air" and h.dst == r.ap2 and h.t_start > bresp[0].ts


# ------------------------------------------------- failure / fallback cases
@pytest.mark.parametrize("name", _only(FAIL, "ft_md_mismatch", "ft_rrkey_mismatch"))
def test_ft_attempt_unanswered_then_fallback(name, roam_runs, roam_caps):
    """The target never answers the FT Authentication request; the STA times
    out, puts the target on its ignore list, and makes a full (initial
    mobility domain) association with the AP it came from."""
    for r, cap in zip(roam_runs[name], roam_caps[name]):
        rs = _roams(cap)
        attempt, fallback = rs[0], rs[1]
        assert attempt.kind == "ft_air" and not attempt.ok and attempt.dst == r.ap2
        reqs = [f for f in attempt.frames if f.subtype == 11 and f.addr2 == r.sta_mac]
        assert len(reqs) >= 2 and not [f for f in attempt.frames if f.addr1 == r.sta_mac]
        mdid = {ft.frame_elements(f).mde_parsed.mdid for f in reqs}
        assert mdid == {bytes.fromhex(OTHER_MDID if name == "ft_md_mismatch" else MDID)}
        assert fallback.ok and fallback.kind == "full" and fallback.dst == r.ap1
        assert fallback.key_labels == ["M1", "M2", "M3", "M4"] and set(fallback.auth_algs) == {0}
        sta_log = (Path(r.dir) / "wpa_supplicant.log").read_text(errors="replace")
        assert "SME: Authentication timed out" in sta_log
        if name == "ft_rrkey_mismatch":
            ap_log = (Path(r.dir) / "hostapd.log").read_text(errors="replace")
            assert "FT(RRB): Failed to decrypt" in ap_log
        else:
            assert f"SME: FT mobility domain {OTHER_MDID}" in sta_log


@pytest.mark.parametrize("name", _only(OK, "ft_disabled_target"))
def test_ft_disabled_target_full_roam(name, roam_runs, roam_caps):
    for r, cap in zip(roam_runs[name], roam_caps[name]):
        frames = dot11.load(r.pcap)
        b2 = next(f for f in frames if f.name == "beacon" and f.addr2 == r.ap2)
        b1 = next(f for f in frames if f.name == "beacon" and f.addr2 == r.ap1)
        assert ft.EID_MDE not in b2.ies and b2.rsn.akms == ["PSK"]
        assert ft.EID_MDE in b1.ies and b1.rsn.akms == ["FT-PSK"]
        h = _roams(cap)[0]
        assert h.kind == "full" and h.ok and h.auth_algs == [0]
        assert ft.frame_elements(h.first("reassoc_req")).rsn.akm_ids == [2]
