"""RSN key hierarchy helpers for offline handshake verification.

    PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 256 bits)      (WPA2-PSK)
    PTK = PRF-X(PMK, "Pairwise key expansion",
                min(AA,SPA) || max(AA,SPA) || min(AN,SN) || max(AN,SN))
    KCK = PTK[0:16], KEK = PTK[16:32], TK = PTK[32:48]  (CCMP-128)

MIC (Key Descriptor Version 2) = HMAC-SHA1(KCK, EAPOL PDU with MIC=0)[:16]
Version 1 uses HMAC-MD5; version 3 uses AES-128-CMAC and the SHA-256 KDF,
which needs the optional `cryptography` package.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional

from .eapol import EapolKey


def pmk_from_passphrase(passphrase: str, ssid: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)


def prf_sha1(key: bytes, label: str, data: bytes, bits: int) -> bytes:
    """IEEE 802.11 PRF (12.7.1.2): HMAC-SHA1 over label||0||data||i."""
    out = b""
    i = 0
    while len(out) * 8 < bits:
        out += hmac.new(key, label.encode() + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:bits // 8]


def kdf_sha256(key: bytes, label: str, data: bytes, bits: int) -> bytes:
    """IEEE 802.11 KDF (12.7.1.7.2): HMAC-SHA256 over i(LE16)||label||data||L(LE16)."""
    out = b""
    i = 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack("<H", i) + label.encode() + data + struct.pack("<H", bits),
                        hashlib.sha256).digest()
        i += 1
    return out[:bits // 8]


def _mac(s: str) -> bytes:
    return bytes.fromhex(s.replace(":", ""))


def ptk_input(aa: str, spa: str, anonce: bytes, snonce: bytes) -> bytes:
    a, s = _mac(aa), _mac(spa)
    return min(a, s) + max(a, s) + min(anonce, snonce) + max(anonce, snonce)


def derive_ptk(pmk: bytes, aa: str, spa: str, anonce: bytes, snonce: bytes,
               version: int = 2, bits: int = 384) -> bytes:
    data = ptk_input(aa, spa, anonce, snonce)
    if version in (1, 2):
        return prf_sha1(pmk, "Pairwise key expansion", data, bits)
    return kdf_sha256(pmk, "Pairwise key expansion", data, bits)


def zero_mic(pdu: bytes, key: EapolKey) -> bytes:
    o = key.mic_offset
    return pdu[:o] + bytes(len(key.mic)) + pdu[o + len(key.mic):]


def compute_mic(kck: bytes, pdu: bytes, key: EapolKey) -> Optional[bytes]:
    msg = zero_mic(pdu, key)
    v = key.version
    if v == 1:
        return hmac.new(kck, msg, hashlib.md5).digest()[:16]
    if v == 2:
        return hmac.new(kck, msg, hashlib.sha1).digest()[:16]
    if v == 3:
        try:
            from cryptography.hazmat.primitives.cmac import CMAC
            from cryptography.hazmat.primitives.ciphers import algorithms
        except ImportError:
            return None
        c = CMAC(algorithms.AES(kck))
        c.update(msg)
        return c.finalize()[:16]
    return None      # version 0: AKM-defined (SAE, OWE, ...) - not handled


def verify_mic(kck: bytes, pdu: bytes, key: EapolKey) -> Optional[bool]:
    """True/False, or None if the descriptor version is not supported."""
    m = compute_mic(kck, pdu, key)
    if m is None:
        return None
    return hmac.compare_digest(m, key.mic[:16])


def check_psk_handshake(cap, passphrase: str):
    """Re-derive the PTK for every M1/M2 pair in a capture and verify each
    MIC-bearing EAPOL-Key frame.  Returns [(label, replay_counter, ok)],
    where ok is None for unsupported descriptor versions."""
    if not cap.keys or not cap.ssid:
        return []
    pmk = pmk_from_passphrase(passphrase, cap.ssid)
    out = []
    anonce = ptk = None
    aa = spa = None
    for k in cap.keys:
        if k.label == "M1":
            anonce, aa, ptk = k.key.nonce, k.frame.addr2, None
        elif k.label == "M2" and anonce is not None:
            spa = k.frame.addr2
            ptk = derive_ptk(pmk, aa, spa, anonce, k.key.nonce, k.key.version)
        if k.key.has(0x0100) and ptk is not None:
            out.append((k.label, k.key.replay_counter, verify_mic(ptk[:16], k.pdu, k.key)))
    return out
