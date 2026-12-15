import hashlib
import hmac

import pytest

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


# EAPOL-Key PDUs of one WPA2-PSK-SHA256 (AKM 6, key descriptor version 3)
# 4-way handshake captured on hwsim (SSID "wlab", passphrase cases.PSK).
# A real capture is an independent check of the SHA-256 KDF PTK path and
# the AES-128-CMAC MIC: a wrong KDF, nonce/MAC order or MIC algorithm
# cannot make all three MICs verify.
SHA256_AA, SHA256_SPA = "02:00:00:00:00:00", "02:00:00:00:01:00"
SHA256_PDUS = {
    "M1": "0203005f02008b001000000000000000018504e4dfb6e3ea1916b3f3c4ced1a7bf11b07e90f0df1a54b9c39f8ef4a67f"
          "220000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
          "000000",
    "M2": "0103007502010b000000000000000000016a12535258823b79cb82f07dec4266c725da951b6e08c890f89c3b45d624df"
          "010000000000000000000000000000000000000000000000000000000000000000764f203fc5737af04220d4094c9d6e"
          "c4001630140100000fac040100000fac040100000fac060000",
    "M3": "020300970213cb001000000000000000028504e4dfb6e3ea1916b3f3c4ced1a7bf11b07e90f0df1a54b9c39f8ef4a67f"
          "2200000000000000000000000000000000000000000000000000000000000000009ca14f570104dedfada4a206be3f21"
          "0a00385f92d0fe8276d3aa625b52acdca719548ef47c472dd754185a0c1a1a93f02049ae2d67287279dc8a305c4b037e"
          "9cf9a58c65e9e1ee849e4a",
    "M4": "0103005f02030b0000000000000000000200000000000000000000000000000000000000000000000000000000000000"
          "00000000000000000000000000000000000000000000000000000000000000000065e42f0baee58fd78e3db1152150aa"
          "bc0000",
}


def test_psk_sha256_capture_kdf_and_cmac():
    pytest.importorskip("cryptography")
    from wlab.cases import PSK, WRONG
    keys = {n: eapol.parse_key(eapol.parse_eapol(bytes.fromhex(h))) for n, h in SHA256_PDUS.items()}
    assert {k.version for k in keys.values()} == {3}
    assert [keys[n].message() for n in ("M1", "M2", "M3", "M4")] == ["M1", "M2", "M3", "M4"]

    def verdicts(passphrase, version):
        pmk = crypto.pmk_from_passphrase(passphrase, "wlab")
        ptk = crypto.derive_ptk(pmk, SHA256_AA, SHA256_SPA, keys["M1"].nonce, keys["M2"].nonce, version)
        return [crypto.verify_mic(ptk[:16], bytes.fromhex(SHA256_PDUS[n]), keys[n]) for n in ("M2", "M3", "M4")]

    assert verdicts(PSK, 3) == [True, True, True]
    assert verdicts(WRONG, 3) == [False, False, False]
    # the SHA-1 PRF gives a different PTK, so the MICs must not verify
    pmk = crypto.pmk_from_passphrase(PSK, "wlab")
    data = crypto.ptk_input(SHA256_AA, SHA256_SPA, keys["M1"].nonce, keys["M2"].nonce)
    kck_sha1 = crypto.prf_sha1(pmk, "Pairwise key expansion", data, 384)[:16]
    assert crypto.verify_mic(kck_sha1, bytes.fromhex(SHA256_PDUS["M2"]), keys["M2"]) is False
