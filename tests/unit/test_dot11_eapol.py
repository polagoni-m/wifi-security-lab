import struct

import pytest

from wlab import dot11, eapol
from wlab.eapol import KI_ACK, KI_INSTALL, KI_MIC, KI_PAIRWISE, KI_SECURE, KI_ENC_KEY_DATA

from . import frames as F

V2 = 2
NONCE_A = bytes(range(32))
NONCE_S = bytes(range(32, 64))
MIC = b"\x5a" * 16


def test_beacon_ssid_and_rsn():
    f = dot11.parse_frame(F.beacon("lab-net", akm=8, caps=0x00C0))
    assert f.name == "beacon" and f.ssid == "lab-net"
    assert f.addr2 == "02:00:00:00:00:00"
    assert f.rsn.akms == ["SAE"] and f.rsn.pairwise == ["CCMP-128"]
    assert f.rsn.mfpc and f.rsn.mfpr


def test_rsn_with_pmkid_and_group_mgmt_cipher():
    body = F.rsn_ie(akm=5, caps=0x0080, pmkids=1, gmgmt=True)[2:]
    r = dot11.parse_rsn(body)
    assert r.akms == ["802.1X-SHA256"] and r.mfpc and not r.mfpr
    assert r.group_mgmt_cipher == "BIP-CMAC-128"


def test_parse_ies_tolerates_truncated_tail():
    ies = dot11.parse_ies(F.ie(0, b"abc") + b"\x30\x10\x01")
    assert ies == {0: b"abc"}


def test_auth_open_and_sae():
    f = dot11.parse_frame(F.mgmt(11, F.AP, F.STA, F.AP, struct.pack("<HHH", 0, 1, 0)))
    assert f.name == "auth" and f.auth_alg == 0 and f.auth_seq == 1
    f = dot11.parse_frame(F.mgmt(11, F.AP, F.STA, F.AP, F.sae_commit()))
    assert f.name == "sae_commit"
    s = eapol.parse_sae(f.body)
    assert s.group == 19 and s.scalar == b"\x01" * 32 and s.element == b"\x02" * 64
    f = dot11.parse_frame(F.mgmt(11, F.STA, F.AP, F.AP, F.sae_confirm(send_confirm=1)))
    s = eapol.parse_sae(f.body)
    assert f.name == "sae_confirm" and s.send_confirm == 1 and len(s.confirm) == 32


def test_sae_h2e_status_and_unknown_group():
    s = eapol.parse_sae(F.sae_commit(status=126))
    assert s.status == 126 and len(s.scalar) == 32
    s = eapol.parse_sae(F.sae_commit(group=99))
    assert s.group == 99 and s.scalar == b""
    with pytest.raises(eapol.EapolError):
        eapol.parse_sae(struct.pack("<HHH", 0, 1, 0))


def test_assoc_resp_status_and_deauth_reason():
    f = dot11.parse_frame(F.mgmt(1, F.STA, F.AP, F.AP, struct.pack("<HHH", 0x0411, 30, 0xC001)))
    assert f.name == "assoc_resp" and f.status == 30
    f = dot11.parse_frame(F.mgmt(12, F.STA, F.AP, F.AP, struct.pack("<H", 15)))
    assert f.name == "deauth" and f.reason == 15


def test_data_frame_llc_snap_eapol_and_fcs():
    pdu = F.eapol_key(KI_PAIRWISE | KI_ACK | V2, 1, NONCE_A)
    raw = F.data_frame(F.AP, F.STA, pdu) + b"\xde\xad\xbe\xef"
    f = dot11.parse_frame(raw, has_fcs=True)
    assert f.is_eapol and f.payload == pdu and f.name == "eapol"
    assert f.addr1 == "02:00:00:00:01:00"


def test_protected_data_not_decoded():
    f = dot11.parse_frame(F.data_frame(F.AP, F.STA, b"\x00" * 20, protected=True))
    assert f.protected and f.ethertype is None


def test_ctrl_and_short_frames():
    ack = bytes([0xD4, 0]) + b"\x00\x00" + F.STA
    f = dot11.parse_frame(ack)
    assert f.name == "ack" and f.ftype == dot11.T_CTRL
    with pytest.raises(dot11.Dot11Error):
        dot11.parse_frame(b"\x80\x00\x00")
    with pytest.raises(dot11.Dot11Error):
        dot11.parse_frame(bytes([0x80, 0]) + b"\x00" * 16)


def _key(ki, rc=1, nonce=NONCE_A, mic=MIC, kd=b""):
    e = eapol.parse_eapol(F.eapol_key(ki, rc, nonce, mic, kd))
    return eapol.parse_key(e)


@pytest.mark.parametrize("ki,nonce,mic,kd,label", [
    (KI_PAIRWISE | KI_ACK | V2, NONCE_A, b"\x00" * 16, b"", "M1"),
    (KI_PAIRWISE | KI_MIC | V2, NONCE_S, MIC, b"\x30\x14" + b"\x00" * 20, "M2"),
    (KI_PAIRWISE | KI_ACK | KI_MIC | KI_INSTALL | KI_SECURE | KI_ENC_KEY_DATA | V2, NONCE_A, MIC, b"\x00" * 56, "M3"),
    (KI_PAIRWISE | KI_MIC | KI_SECURE | V2, b"\x00" * 32, MIC, b"", "M4"),
    (KI_ACK | KI_MIC | KI_SECURE | KI_ENC_KEY_DATA | V2, b"\x00" * 32, MIC, b"\x00" * 24, "G1"),
    (KI_MIC | KI_SECURE | V2, b"\x00" * 32, MIC, b"", "G2"),
])
def test_eapol_key_message_classification(ki, nonce, mic, kd, label):
    k = _key(ki, nonce=nonce, mic=mic, kd=kd)
    assert k.message() == label
    assert k.version == 2
    assert k.key_data == kd


def test_rekey_m2_with_secure_bit_is_still_m2():
    k = _key(KI_PAIRWISE | KI_MIC | KI_SECURE | V2, nonce=NONCE_S, kd=b"\x30\x14" + b"\x00" * 20)
    assert k.message() == "M2"


def test_eapol_key_fields():
    k = _key(KI_PAIRWISE | KI_ACK | V2, rc=0x0102030405060708)
    assert k.replay_counter == 0x0102030405060708
    assert k.nonce == NONCE_A and k.descriptor == 2
    assert k.mic_offset == 81
    assert not _key(KI_PAIRWISE | KI_ACK | V2, mic=b"\x00" * 16).mic_present


def test_eapol_key_mic_len_24_inferred():
    body = struct.pack(">BHHQ", 2, KI_PAIRWISE | KI_MIC, 32, 2) + NONCE_S + b"\x00" * 32 \
        + b"\x77" * 24 + struct.pack(">H", 3) + b"abc"
    pdu = struct.pack(">BBH", 2, 3, len(body)) + body
    k = eapol.parse_key(eapol.parse_eapol(pdu))
    assert len(k.mic) == 24 and k.key_data == b"abc"


def test_eapol_errors():
    with pytest.raises(eapol.EapolError):
        eapol.parse_eapol(b"\x02\x03")
    with pytest.raises(eapol.EapolError):
        eapol.parse_eapol(b"\x02\x03\x00\x50" + b"\x00" * 10)
    bad = bytearray(F.eapol_key(KI_PAIRWISE | KI_ACK | V2, 1))
    bad[-1 - 0] = 0  # keep length, but corrupt key data length below
    struct.pack_into(">H", bad, 4 + 77 + 16, 9)
    with pytest.raises(eapol.EapolError):
        eapol.parse_key(eapol.parse_eapol(bytes(bad)))


def test_eap_identity_tls_success():
    e = eapol.parse_eap(eapol.parse_eapol(F.eap(2, 7, 1, b"sta@lab.test")))
    assert e.code_name == "Response" and e.type_name == "Identity" and e.identity == "sta@lab.test"
    e = eapol.parse_eap(eapol.parse_eapol(F.eap(1, 8, 13, bytes([eapol.TLS_FLAG_S]))))
    assert e.type_name == "TLS" and e.tls_flags == eapol.TLS_FLAG_S and e.tls_payload_len == 0
    frag = bytes([eapol.TLS_FLAG_L | eapol.TLS_FLAG_M]) + struct.pack(">I", 3000) + b"\x16" * 100
    e = eapol.parse_eap(eapol.parse_eapol(F.eap(1, 9, 13, frag)))
    assert e.tls_payload_len == 100
    e = eapol.parse_eap(eapol.parse_eapol(F.eap(3, 9)))
    assert e.code_name == "Success" and e.etype is None
    e = eapol.parse_eapol(struct.pack(">BBH", 2, 1, 0))
    assert e.type_name == "EAPOL-Start"
