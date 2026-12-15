"""End-to-end checks on hwsim captures.  Every assertion runs against
every repetition of the scenario (WLAB_REPEAT)."""

from __future__ import annotations

import pytest

from wlab import crypto
from wlab.cases import BY_NAME, PSK, WRONG
from wlab.eapol import KI_INSTALL, KI_MIC

from .conftest import selected_cases

ALL = [c.name for c in selected_cases()]
CONNECT = [c.name for c in selected_cases() if c.expect == "connect"]
REJECT = [c.name for c in selected_cases() if c.expect == "reject"]
PSK_LIKE_OK = [n for n in CONNECT if BY_NAME[n].mode in ("psk", "sae")]
SAE_OK = [n for n in CONNECT if BY_NAME[n].mode == "sae"]
EAP_OK = [n for n in CONNECT if BY_NAME[n].mode == "eap"]


def _only(names, *wanted):
    return [n for n in wanted if n in names]


# ---------------------------------------------------------------- outcome
@pytest.mark.parametrize("name", ALL)
def test_outcome_matches_expectation(name, runs):
    for r in runs[name]:
        assert r.connected == (r.expect == "connect"), f"{name}#{r.iteration}: {r.outcome}"


# ------------------------------------------------------ 4-way handshake
@pytest.mark.parametrize("name", CONNECT)
def test_fourway_message_order(name, caps):
    for cap in caps[name]:
        labels = cap.key_labels()
        assert labels[:4] == ["M1", "M2", "M3", "M4"], labels
        assert cap.fourway_complete()
        # direction: M1/M3 from the AP, M2/M4 from the STA
        ap = cap.ap
        for k in cap.keys[:4]:
            from_ap = k.frame.addr2 == ap
            assert from_ap == (k.label in ("M1", "M3")), (k.label, k.frame.addr2)


@pytest.mark.parametrize("name", CONNECT)
def test_fourway_mic_present(name, caps):
    for cap in caps[name]:
        m1, m2, m3, m4 = cap.keys[:4]
        assert not m1.key.has(KI_MIC) and not any(m1.key.mic), "M1 must not carry a MIC"
        for m in (m2, m3, m4):
            assert m.key.mic_present, f"{m.label} has no MIC"
        assert m3.key.has(KI_INSTALL)
        assert m3.key.key_data, "M3 must carry the (encrypted) GTK KDE"


@pytest.mark.parametrize("name", CONNECT)
def test_replay_counter_monotonic(name, caps):
    for cap in caps[name]:
        m1, m2, m3, m4 = cap.keys[:4]
        # authenticator increments for every message it sends ...
        assert m3.key.replay_counter > m1.key.replay_counter
        # ... and the supplicant echoes the value it is answering
        assert m2.key.replay_counter == m1.key.replay_counter
        assert m4.key.replay_counter == m3.key.replay_counter
        from_ap = [k.key.replay_counter for k in cap.keys if k.frame.addr2 == cap.ap]
        assert all(b > a for a, b in zip(from_ap, from_ap[1:])), from_ap


@pytest.mark.parametrize("name", CONNECT)
def test_nonces_fresh(name, caps):
    seen = set()
    for cap in caps[name]:
        m1, m2 = cap.keys[0], cap.keys[1]
        assert not m1.key.nonce_zero and not m2.key.nonce_zero
        assert m1.key.nonce != m2.key.nonce
        for n in (m1.key.nonce, m2.key.nonce):
            assert n not in seen, "nonce reused across runs"
            seen.add(n)


@pytest.mark.parametrize("name", _only(CONNECT, "wpa2_psk"))
def test_psk_mics_verify_offline(name, caps):
    """Re-derive PMK -> PTK from the passphrase and verify M2/M3/M4 MICs."""
    for cap in caps[name]:
        res = crypto.check_psk_handshake(cap, PSK)
        assert [r[0] for r in res] == ["M2", "M3", "M4"]
        assert all(r[2] is True for r in res), res


# ----------------------------------------------------------------- SAE
@pytest.mark.parametrize("name", SAE_OK)
def test_sae_commit_confirm(name, caps):
    h2e = BY_NAME[name].ap.get("sae_pwe") == "1"
    for cap in caps[name]:
        commits = [s for s in cap.saes if s.sae.seq == 1]
        confirms = [s for s in cap.saes if s.sae.seq == 2]
        assert len(commits) == 2 and len(confirms) == 2
        assert {c.frame.addr2 for c in commits} == {cap.ap, commits[0].frame.addr2} and \
            len({c.frame.addr2 for c in commits}) == 2, "commit must flow both ways"
        for c in commits:
            assert c.sae.status == (126 if h2e else 0)
            assert c.sae.group == 19
            assert len(c.sae.scalar) == 32 and len(c.sae.element) == 64
        assert commits[0].sae.scalar != commits[1].sae.scalar
        for c in confirms:
            assert c.sae.status == 0 and c.sae.send_confirm is not None
            assert len(c.sae.confirm) == 32
        # SAE completes before association, which precedes the 4-way handshake
        assoc = next(f for f in cap.assoc if f.name == "assoc_req")
        assert max(c.ts for c in confirms) < assoc.ts < cap.keys[0].ts
        assert cap.sae_exchange_ok()


@pytest.mark.parametrize("name", SAE_OK + _only(CONNECT, "wpa3_ent_tls"))
def test_wpa3_beacon_requires_pmf(name, caps):
    for cap in caps[name]:
        assert cap.beacon_rsn is not None and cap.beacon_rsn.mfpr and cap.beacon_rsn.mfpc
        want = "802.1X-SHA256" if BY_NAME[name].mode == "eap" else "SAE"
        assert cap.beacon_rsn.akms == [want], cap.beacon_rsn.akms


# --------------------------------------------------------- EAP-TLS
@pytest.mark.parametrize("name", EAP_OK)
def test_eaptls_success_then_fourway(name, caps, runs):
    for cap, r in zip(caps[name], runs[name]):
        codes = cap.eap_codes()
        assert codes[0] == "Request/Identity" and codes[1] == "Response/Identity"
        assert "Request/TLS" in codes and "Response/TLS" in codes
        assert codes[-1] == "Success"
        ident = next(e.eap.identity for e in cap.eaps if e.eap and e.eap.identity)
        assert ident == "sta-good@lab.test"
        success = next(e for e in cap.eaps if e.eap and e.eap.code == 3)
        assert success.ts < cap.keys[0].ts, "4-way must start after EAP-Success"
        assert any("Login OK" in l for l in r.radius_log), r.radius_log


@pytest.mark.parametrize("name", _only(CONNECT, "wpa3_ent_tls"))
def test_wpa3_enterprise_uses_sha256_akm(name, caps):
    for cap in caps[name]:
        assert cap.beacon_rsn.akms == ["802.1X-SHA256"]
        assert cap.keys[1].key.version == 3      # AES-128-CMAC MIC, SHA-256 KDF


# ------------------------------------------------------------ failures
@pytest.mark.parametrize("name", REJECT)
def test_no_completed_fourway_on_failure(name, caps):
    for cap in caps[name]:
        assert not cap.fourway_complete()
        assert "M3" not in cap.key_labels()
        assert cap.counts().get("data_protected", 0) == 0


@pytest.mark.parametrize("name", _only(REJECT, "psk_wrong"))
def test_wrong_psk(name, caps, runs):
    for cap, r in zip(caps[name], runs[name]):
        labels = cap.key_labels()
        assert set(labels) == {"M1", "M2"} and labels[0] == "M1"
        m1_rc = [k.key.replay_counter for k in cap.keys if k.label == "M1"]
        assert len(m1_rc) >= 2 and all(b > a for a, b in zip(m1_rc, m1_rc[1:])), m1_rc
        # the M2 MICs fail under the AP's passphrase but verify under the
        # passphrase the STA was (mis)configured with
        good, bad = crypto.check_psk_handshake(cap, PSK), crypto.check_psk_handshake(cap, WRONG)
        # one verdict per M2, so the all() checks cannot pass on an empty list
        assert len(good) == len(bad) == labels.count("M2") >= 1
        assert all(ok is False for _, _, ok in good)
        assert all(ok is True for _, _, ok in bad)
        assert any(f.addr2 == cap.ap and f.reason is not None for f in cap.deauths)
        assert any("AP-STA-POSSIBLE-PSK-MISMATCH" in e for e in r.ap_events)
        assert r.outcome == "wrong_key"


@pytest.mark.parametrize("name", _only(REJECT, "sae_wrong"))
def test_wrong_sae_password(name, caps, runs):
    for cap, r in zip(caps[name], runs[name]):
        assert len([s for s in cap.saes if s.sae.seq == 1]) >= 2
        assert not cap.sae_exchange_ok()
        # the AP answers the STA's (bad) confirm with a non-zero status
        assert any(s.sae.seq == 2 and s.sae.status != 0 and s.frame.addr2 == cap.ap for s in cap.saes)
        assert not [f for f in cap.assoc if f.name == "assoc_req"]
        assert not cap.keys
        assert any("SAE: Confirm mismatch" in e for e in r.ap_events)
        assert r.outcome == "auth_reject", r.outcome


TLS_REASON = {
    "tls_expired": "certificate has expired",
    "tls_revoked": "certificate revoked",
    "tls_wrong_ca": "unable to get local issuer certificate",
}


@pytest.mark.parametrize("name", _only(REJECT, *TLS_REASON))
def test_eaptls_rejected(name, caps, runs):
    for cap, r in zip(caps[name], runs[name]):
        codes = cap.eap_codes()
        assert codes[0] == "Request/Identity"
        assert "Response/TLS" in codes, "client must have sent its certificate"
        assert codes[-1] == "Failure" and "Success" not in codes
        assert not cap.keys, "no EAPOL-Key after EAP-Failure"
        assert r.outcome == "eap_failure"
        assert any(TLS_REASON[name] in l for l in r.radius_log), r.radius_log
        assert any("Login incorrect" in l for l in r.radius_log)


@pytest.mark.parametrize("name", _only(REJECT, "radius_down"))
def test_radius_down(name, caps, runs):
    for cap, r in zip(caps[name], runs[name]):
        codes = cap.eap_codes()
        assert codes[:2] == ["Request/Identity", "Response/Identity"]
        assert "Success" not in codes and "Failure" not in codes
        assert "Request/TLS" not in codes, "no EAP method without a server"
        assert not cap.keys
        assert any("Resending RADIUS message" in e for e in r.ap_events)
        assert any("Connection refused" in e for e in r.ap_events)
        # no supplicant terminal event: the attempt is still pending when
        # the observation window closes (see README, Limitations)
        assert r.outcome == "timeout", r.outcome


@pytest.mark.parametrize("name", _only(REJECT, "pmf_required_sta_no_pmf"))
def test_pmf_required_sta_without_pmf(name, caps, runs):
    for cap, r in zip(caps[name], runs[name]):
        assert cap.beacon_rsn.mfpr, "AP must advertise MFPR"
        sta = r.sta_mac
        assert not [f for f in cap.auths if f.addr2 == sta], "STA must not attempt auth"
        assert not [f for f in cap.assoc if f.addr2 == sta]
        assert not cap.keys
        assert r.outcome == "pmf_bss_skipped"
