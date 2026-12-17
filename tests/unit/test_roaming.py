"""802.11r/k/v parsing, FT key hierarchy, FTE MIC and CCMP, on synthetic
frames and on fixtures cut from real hwsim roaming captures
(scripts/make_roam_fixtures.py)."""

import json
import struct
from pathlib import Path

import pytest

from wlab import action, analyze, ccmp, crypto, dot11, ft, pcap, roam
from wlab.cases import PSK

from . import frames as F

FIX = Path(__file__).resolve().parents[2] / "fixtures" / "roaming"
META = json.loads((FIX / "keys.json").read_text())
SSID = b"wlab"
MDID = bytes.fromhex("a1b2")
AP2 = bytes.fromhex("020000000200")


def handoffs(name):
    return roam.load(FIX / f"{name}.pcap", META[name]["sta"])


def xxkey(name):
    if "xxkey" in META[name]:
        return bytes.fromhex(META[name]["xxkey"])
    return crypto.pmk_from_passphrase(PSK, "wlab")


# ----------------------------------------------------------- elements
def _fte(anonce=b"\x0a" * 32, snonce=b"\x0b" * 32, mic=bytes(16), r1=None, r0=None, mc=0):
    b = struct.pack("<H", mc) + mic + anonce + snonce
    if r1:
        b += bytes([1, len(r1)]) + r1
    if r0:
        b += bytes([3, len(r0)]) + r0
    return F.ie(55, b)


def test_parse_mde_and_fte():
    m = ft.parse_mde(MDID + b"\x01")
    assert m.mdid == MDID and m.over_ds and not m.resource_req
    with pytest.raises(ft.FtError):
        ft.parse_mde(b"\x01\x02")
    f = ft.parse_fte(_fte(r1=AP2, r0=b"ap1.wlab.test", mc=0x0301)[2:])
    assert f.anonce == b"\x0a" * 32 and f.snonce == b"\x0b" * 32
    assert f.r1kh_id == AP2 and f.r0kh_id == b"ap1.wlab.test"
    assert f.element_count == 3 and f.rsnxe_used and f.mic_zero
    with pytest.raises(ft.FtError):
        ft.parse_fte(b"\x00" * 50)


def test_rsn_pmkid_list_and_ft_auth_name():
    body = struct.pack("<HHH", 2, 1, 0) + F.rsn_ie(akm=4, pmkids=1) + F.ie(54, MDID + b"\x00") + _fte()
    f = dot11.parse_frame(F.mgmt(11, AP2, F.STA, AP2, body))
    assert f.name == "ft_auth" and f.auth_alg == 2
    assert f.rsn.akms == ["FT-PSK"] and f.rsn.pmkids == [b"\x11" * 16]
    el = ft.frame_elements(f)
    assert el.pmkid == b"\x11" * 16 and el.mde_parsed.mdid == MDID


def test_ft_mic_roundtrip():
    pytest.importorskip("cryptography")
    kck = b"\x42" * 16
    fixed = struct.pack("<HH", 0x0431, 0) + F.STA
    els = F.rsn_ie(akm=4, pmkids=1) + F.ie(54, MDID + b"\x00") + _fte(r1=AP2, r0=b"ap1")
    f = dot11.parse_frame(F.mgmt(2, AP2, F.STA, AP2, fixed + els))
    el = ft.frame_elements(f)
    mic = ft.compute_fte_mic(kck, "02:00:00:00:01:00", "02:00:00:00:02:00", 5, el)
    signed = el.fte[:4] + mic + el.fte[20:]
    el2 = ft.FtElements(el.rsne, el.mde, signed)
    assert ft.verify_fte_mic(kck, "02:00:00:00:01:00", "02:00:00:00:02:00", 5, el2) is True
    # the transaction sequence number and the AP address are MIC inputs
    assert ft.verify_fte_mic(kck, "02:00:00:00:01:00", "02:00:00:00:02:00", 6, el2) is False
    assert ft.verify_fte_mic(kck, "02:00:00:00:01:00", "02:00:00:00:00:00", 5, el2) is False


def test_ft_key_hierarchy_matches_hostapd_log():
    """Known answer: hostapd 2.10's own FT derivation (debug log of the
    ft_psk_air lab run, initial association with AP1) for an XXKey that is
    the PBKDF2 PSK of the lab passphrase."""
    k = META["kat_ft_psk_air"]
    xx = bytes.fromhex(k["XXKey"])
    assert xx == crypto.pmk_from_passphrase(PSK, "wlab")
    sta, ap1 = META["ft_psk_air"]["sta"], META["ft_psk_air"]["ap1"]
    assert bytes.fromhex(k["R1KH-ID"]) == bytes.fromhex(ap1.replace(":", ""))
    keys = ft.derive(xx, SSID, MDID, b"ap1.wlab.test", bytes.fromhex(k["R1KH-ID"]), sta, ap1,
                     bytes.fromhex(k["SNonce"]), bytes.fromhex(k["ANonce"]))
    assert keys.pmk_r0.hex() == k["PMK-R0"]
    assert keys.pmk_r0_name.hex() == k["PMKR0Name"]
    assert keys.pmk_r1.hex() == k["PMK-R1"]
    assert keys.pmk_r1_name.hex() == k["PMKR1Name"]
    assert keys.ptk.hex() == k["PTK"]
    assert keys.ptk_name.hex() == k["PTKName"]


def test_xxkey_from_msk():
    msk = bytes(range(64))
    assert ft.xxkey_from_msk(msk) == bytes(range(32, 64))
    with pytest.raises(ft.FtError):
        ft.xxkey_from_msk(b"\x00" * 32)


# ------------------------------------------------------- action frames
def _nr(bssid, info=0x8F, opc=81, ch=11, phy=7, sub=b""):
    return F.ie(52, bssid + struct.pack("<I", info) + bytes([opc, ch, phy]) + sub)


def test_action_names_and_ft_action():
    req = bytes([6, 1]) + F.STA + AP2 + F.rsn_ie(akm=4) + F.ie(54, MDID + b"\x01") + _fte()
    f = dot11.parse_frame(F.mgmt(13, F.AP, F.STA, F.AP, req))
    assert f.name == "ft_request" and (f.category, f.action_code) == (6, 1)
    a = action.parse_ft_action(f.body)
    assert a.sta == "02:00:00:00:01:00" and a.target_ap == "02:00:00:00:02:00" and a.status is None
    assert ft.frame_elements(f).mde_parsed.over_ds
    resp = bytes([6, 2]) + F.STA + AP2 + struct.pack("<H", 53)
    assert action.parse_ft_action(resp).status == 53
    assert action.action_name(10, 7) == "wnm_btm_req" and action.action_name(99, 1) == "action99_1"
    with pytest.raises(action.ActionError):
        action.parse_ft_action(bytes([5, 4, 1]))


def test_neighbor_report_and_btm():
    resp = bytes([5, 5, 7]) + _nr(AP2, info=0x48F) + _nr(F.AP, ch=1)
    r = action.parse_rm_neighbor(resp)
    assert r.dialog_token == 7 and [n.bssid for n in r.neighbors] == ["02:00:00:00:02:00", "02:00:00:00:00:00"]
    assert r.neighbors[0].channel == 11 and r.neighbors[0].reachable == 3 and r.neighbors[0].mobility_domain
    req = bytes([5, 4, 1]) + F.ie(0, b"wlab")
    assert action.parse_rm_neighbor(req).ssid == "wlab"
    mode = action.BTM_PREF_LIST | action.BTM_ABRIDGED | action.BTM_DISASSOC_IMMINENT
    btm = bytes([10, 7, 3, mode]) + struct.pack("<H", 100) + bytes([255]) + _nr(AP2, sub=b"\x03\x01\xff")
    q = action.parse_btm(btm)
    assert q.request_mode == mode and q.disassoc_timer == 100 and q.validity_interval == 255
    assert [n.bssid for n in q.candidates] == ["02:00:00:00:02:00"] and q.candidates[0].subelements == b"\x03\x01\xff"
    p = action.parse_btm(bytes([10, 8, 3, 0, 0]) + AP2)
    assert p.status_name == "accept" and p.target_bssid == "02:00:00:00:02:00"
    p = action.parse_btm(bytes([10, 8, 3, 7, 0]))
    assert p.status_name == "reject-no-suitable-candidates" and p.target_bssid is None


def test_non_radiotap_records_are_skipped(tmp_path):
    """hwsim0 also carries the host's own packets (no radiotap header)."""
    eth = b"\xff" * 6 + b"\x12" * 6 + b"\x86\xdd" + b"\x60" + b"\x00" * 39
    recs = [pcap.Record(1.0, eth, len(eth)),
            pcap.Record(2.0, F.radiotap() + F.beacon(), len(F.radiotap() + F.beacon()))]
    p = tmp_path / "x.pcap"
    pcap.write(p, pcap.LINKTYPE_IEEE802_11_RADIOTAP, recs)
    fr = dot11.load(p)
    assert [f.name for f in fr] == ["beacon"]


# ----------------------------------------------------- fixture captures
def test_roaming_fixtures_small():
    files = sorted(FIX.glob("*.pcap"))
    assert len(files) == 13
    assert all(f.stat().st_size < 32768 for f in files)


FT_FIX = {"ft_psk_air": "ft_air", "ft_psk_ds": "ft_ds", "ft_sae_air": "ft_air", "ft_sae_ds": "ft_ds",
          "ft_eap_air": "ft_air", "ft_eap_ds": "ft_ds", "ft_psk_btm": "ft_air"}


@pytest.mark.parametrize("name,kind", sorted(FT_FIX.items()))
def test_ft_fixture_handoffs(name, kind):
    hs = handoffs(name)
    assert hs[0].initial and hs[0].ok and hs[0].key_labels == ["M1", "M2", "M3", "M4"]
    rs = roam.roams(hs)
    assert rs and all(h.kind == kind and h.ok for h in rs)
    for h in rs:
        assert h.mgmt_eapol_frames == 4 and not h.keys
        assert 0 < h.keys_ms <= h.data_ms


@pytest.mark.parametrize("name", sorted(FT_FIX))
def test_ft_fixture_key_hierarchy(name):
    """Initial association (M2/M3/M4 MICs from the FT PTK, PMKR1Name in M2)
    and every FT roam (PMKR0Name, PMKR1Name, both FTE MICs), and the first
    data frame after each handoff decrypts under the derived TK."""
    pytest.importorskip("cryptography")
    checks = roam.verify_chain(handoffs(name), xxkey(name), SSID)
    assert checks and all(c is not None and c.all_ok for c in checks), checks
    assert all(c.probe_seen for c in checks[1:])
    if name in ("ft_sae_ds", "ft_eap_ds"):
        # PMF: the FT Action frames were CCMP-protected with the previous TK
        assert all(c.ds_action_decrypted for c in checks[1:])


@pytest.mark.parametrize("name", ["ft_psk_air", "ft_sae_air"])
def test_ft_fixture_wrong_key_fails(name):
    pytest.importorskip("cryptography")
    checks = roam.verify_chain(handoffs(name), b"\x00" * 32, SSID)
    assert not any(c.all_ok for c in checks if c is not None)
    h = roam.roams(handoffs(name))[0]
    assert ccmp.decrypt(h.data_frame, b"\x00" * 16) is None


def test_ft_sae_eapol_uses_akm_defined_descriptor():
    hs = handoffs("ft_sae_air")
    assert {k.key.version for k in hs[0].keys} == {0}
    assert {k.key.version for k in handoffs("ft_psk_air")[0].keys} == {3}


@pytest.mark.parametrize("name,algs,eap", [("full_psk", [0], 0), ("full_sae", [3, 3], 0), ("full_eap", [0], 1)])
def test_full_fixture_handoffs(name, algs, eap):
    rs = roam.roams(handoffs(name))
    assert len(rs) == 1 and rs[0].kind == "full" and rs[0].ok
    h = rs[0]
    assert h.auth_algs == algs and h.key_labels == ["M1", "M2", "M3", "M4"]
    assert (h.eap_frames > 0) == bool(eap)
    assert h.mgmt_eapol_frames > 4


def test_full_psk_fixture_mics():
    h = roam.roams(handoffs("full_psk"))[0]
    sub = analyze.Capture(frames=h.frames, ap=h.dst, ssid="wlab", keys=h.keys)
    assert [(r[0], r[2]) for r in crypto.check_psk_handshake(sub, PSK)] == [("M2", True), ("M3", True), ("M4", True)]


def test_btm_fixture():
    fr = dot11.load(FIX / "ft_psk_btm.pcap")
    m = META["ft_psk_btm"]
    resp = next(f for f in fr if f.name == "rm_neighbor_resp")
    assert m["ap2"] in [n.bssid for n in action.parse_rm_neighbor(resp.body).neighbors]
    q = action.parse_btm(next(f for f in fr if f.name == "wnm_btm_req").body)
    p = action.parse_btm(next(f for f in fr if f.name == "wnm_btm_resp").body)
    assert [n.bssid for n in q.candidates] == [m["ap2"]]
    assert p.status == 0 and p.target_bssid == m["ap2"] and p.dialog_token == q.dialog_token


@pytest.mark.parametrize("name,mdid", [("ft_md_mismatch", "c3d4"), ("ft_rrkey_mismatch", "a1b2")])
def test_unanswered_ft_auth_then_fallback(name, mdid):
    m = META[name]
    rs = roam.roams(handoffs(name))
    att, fb = rs[0], rs[1]
    assert att.kind == "ft_air" and not att.ok and att.dst == m["ap2"]
    reqs = [f for f in att.frames if f.addr2 == m["sta"]]
    assert len(reqs) >= 2 and all(f.auth_alg == 2 for f in reqs)
    assert not [f for f in att.frames if f.addr1 == m["sta"]], "the target never answered"
    assert {ft.frame_elements(f).mde_parsed.mdid.hex() for f in reqs} == {mdid}
    assert fb.ok and fb.kind == "full" and fb.dst == m["ap1"] and fb.key_labels == ["M1", "M2", "M3", "M4"]


def test_ft_disabled_target_fixture():
    m = META["ft_disabled_target"]
    fr = dot11.load(FIX / "ft_disabled_target.pcap")
    b2 = next(f for f in fr if f.name == "beacon" and f.addr2 == m["ap2"])
    assert 54 not in b2.ies and b2.rsn.akms == ["PSK"]
    h = roam.roams(handoffs("ft_disabled_target"))[0]
    assert h.kind == "full" and h.ok and h.auth_algs == [0]
    assert ft.frame_elements(h.first("reassoc_req")).rsn.akms == ["PSK"]
