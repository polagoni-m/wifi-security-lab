import hashlib
import hmac

from wlab import crypto, eapol
from wlab.eapol import KI_MIC, KI_PAIRWISE

from . import frames as F


def test_pmk_ieee_vectors():
    # IEEE 802.11 passphrase-to-PSK mapping test vectors
    assert crypto.pmk_from_passphrase("password", "IEEE").hex() == \
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
    assert crypto.pmk_from_passphrase("ThisIsAPassword", "ThisIsASSID").hex() == \
        "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"


def test_prf_matches_definition():
    key, data = b"\x0b" * 20, b"Hi There"
    out = crypto.prf_sha1(key, "prefix", data, 512)
    ref = b"".join(hmac.new(key, b"prefix\x00" + data + bytes([i]), hashlib.sha1).digest()
                   for i in range(4))[:64]
    assert out == ref and len(out) == 64


def test_kdf_sha256_length_and_counter():
    out = crypto.kdf_sha256(b"k" * 32, "Pairwise key expansion", b"d", 384)
    first = hmac.new(b"k" * 32, b"\x01\x00Pairwise key expansiond\x80\x01", hashlib.sha256).digest()
    assert len(out) == 48 and out[:32] == first


def test_ptk_input_is_order_independent():
    a, s = "02:00:00:00:00:00", "02:00:00:00:01:00"
    n1, n2 = b"\x01" * 32, b"\x02" * 32
    assert crypto.ptk_input(a, s, n1, n2) == crypto.ptk_input(s, a, n2, n1)


def test_mic_roundtrip_v2():
    kck = b"\x42" * 16
    pdu = F.eapol_key(KI_PAIRWISE | KI_MIC | 2, 1, b"\x09" * 32, b"\x00" * 16, b"\x30\x00")
    key = eapol.parse_key(eapol.parse_eapol(pdu))
    mic = crypto.compute_mic(kck, pdu, key)
    signed = pdu[:key.mic_offset] + mic + pdu[key.mic_offset + 16:]
    skey = eapol.parse_key(eapol.parse_eapol(signed))
    assert crypto.verify_mic(kck, signed, skey) is True
    assert crypto.verify_mic(b"\x43" * 16, signed, skey) is False


def test_mic_version0_unsupported():
    pdu = F.eapol_key(KI_PAIRWISE | KI_MIC | 0, 1, mic=b"\x01" * 16)
    key = eapol.parse_key(eapol.parse_eapol(pdu))
    assert crypto.verify_mic(b"\x00" * 16, pdu, key) is None
