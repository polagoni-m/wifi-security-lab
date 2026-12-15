"""Parser + analyzer on the committed fixture captures (cut from real
hwsim runs by scripts/make_fixtures.py; TLS record fragments removed)."""

from pathlib import Path

import pytest

from wlab import analyze, crypto
from wlab.cases import PSK, WRONG

FIX = Path(__file__).resolve().parents[2] / "fixtures"


def cap(name):
    return analyze.load(FIX / f"{name}.pcap")


def test_fixture_files_small():
    files = list(FIX.glob("*.pcap"))
    assert len(files) == 10
    assert all(f.stat().st_size < 8192 for f in files)


@pytest.mark.parametrize("name", ["wpa2_psk", "wpa3_sae", "wpa3_sae_h2e", "wpa2_ent_tls", "wpa3_ent_tls"])
def test_fourway_complete(name):
    c = cap(name)
    assert c.key_labels()[:4] == ["M1", "M2", "M3", "M4"]
    rcs = [k.key.replay_counter for k in c.keys[:4]]
    assert rcs[0] == rcs[1] < rcs[2] == rcs[3]
    assert [k.key.mic_present for k in c.keys[:4]] == [False, True, True, True]
    t = c.timings_ms()
    assert t["fourway_ms"] is not None and t["fourway_ms"] > 0


def test_wpa2_psk_mic_verifies():
    res = crypto.check_psk_handshake(cap("wpa2_psk"), PSK)
    assert [(r[0], r[2]) for r in res] == [("M2", True), ("M3", True), ("M4", True)]


def test_psk_wrong_fixture():
    c = cap("psk_wrong")
    assert set(c.key_labels()) == {"M1", "M2"}
    m1 = [k.key.replay_counter for k in c.keys if k.label == "M1"]
    assert m1 == sorted(m1) and len(set(m1)) == len(m1) >= 2
    good, bad = crypto.check_psk_handshake(c, PSK), crypto.check_psk_handshake(c, WRONG)
    # one verdict per M2, so the all() checks below cannot pass on an empty list
    assert len(good) == len(bad) == c.key_labels().count("M2") >= 2
    assert all(ok is False for *_, ok in good)
    assert all(ok is True for *_, ok in bad)


@pytest.mark.parametrize("name,status", [("wpa3_sae", 0), ("wpa3_sae_h2e", 126)])
def test_sae_fixture(name, status):
    c = cap(name)
    commits = [s for s in c.saes if s.sae.seq == 1]
    assert [s.sae.status for s in commits] == [status, status]
    assert all(s.sae.group == 19 for s in commits)
    assert c.sae_exchange_ok()
    assert c.beacon_rsn.akms == ["SAE"] and c.beacon_rsn.mfpr


def test_sae_wrong_fixture():
    c = cap("sae_wrong")
    assert not c.sae_exchange_ok()
    assert any(s.sae.seq == 2 and s.sae.status != 0 for s in c.saes)
    assert not c.keys


def test_eaptls_fixture_order():
    c = cap("wpa2_ent_tls")
    codes = c.eap_codes()
    assert codes[0] == "Request/Identity" and codes[-1] == "Success"
    succ = next(e for e in c.eaps if e.eap and e.eap.code == 3)
    assert succ.ts < c.keys[0].ts
    assert c.timings_ms()["eap_ms"] > 0


def test_wpa3_enterprise_fixture_uses_cmac_descriptor():
    c = cap("wpa3_ent_tls")
    assert c.beacon_rsn.akms == ["802.1X-SHA256"] and c.beacon_rsn.mfpr
    assert {k.key.version for k in c.keys} == {3}


def test_tls_revoked_fixture():
    c = cap("tls_revoked")
    assert c.eap_codes()[-1] == "Failure" and not c.keys


def test_radius_down_fixture():
    c = cap("radius_down")
    assert c.eap_codes() == ["Request/Identity", "Response/Identity"]
    assert not c.keys


def test_pmf_fixture():
    c = cap("pmf_required_sta_no_pmf")
    assert c.beacon_rsn.mfpr and "PSK-SHA256" in c.beacon_rsn.akms
    assert not c.auths and not c.keys


def test_counts_consistent():
    c = cap("wpa2_psk")
    n = c.counts()
    assert n["eapol_key"] == 4 and n["beacon"] == 2 and n["total"] == len(c.frames)
