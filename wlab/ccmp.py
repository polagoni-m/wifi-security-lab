"""CCMP-128 decryption of captured 802.11 frames (802.11-2020 12.5.3).

Used to check a derived temporal key end to end: if the TK is right,
AES-CCM authenticates (8-octet MIC) and decrypts the frame; if it is
wrong, decryption fails.  Works for data frames and for protected
(PMF) management frames such as FT Action frames.  Needs the optional
`cryptography` package.
"""

from __future__ import annotations

import struct
from typing import Optional

from .dot11 import FC_ORDER, T_DATA, T_MGMT, Frame


class CcmpError(ValueError):
    pass


def ccmp_pn(body: bytes) -> int:
    if len(body) < 8 or not body[3] & 0x20:
        raise CcmpError("no CCMP header (ExtIV not set)")
    return int.from_bytes(bytes([body[7], body[6], body[5], body[4], body[1], body[0]]), "big")


def _aad_nonce(f: Frame) -> tuple:
    h = f.hdr
    if len(h) < 24:
        raise CcmpError("frame has no MAC header")
    fc0, fc1 = h[0], h[1]
    qos = f.ftype == T_DATA and bool(f.subtype & 0x8)
    if f.ftype == T_DATA:
        fc0 &= 0x8F                     # subtype bits b4-b6 masked
    fc1 &= ~0x38 & 0xFF                 # Retry, PwrMgt, MoreData masked
    fc1 |= 0x40                         # Protected
    if qos:
        fc1 &= ~FC_ORDER & 0xFF
    sc = struct.unpack_from("<H", h, 22)[0] & 0x000F      # fragment number only
    aad = bytes([fc0, fc1]) + h[4:22] + struct.pack("<H", sc)
    off = 24
    if f.ftype == T_DATA and (h[1] & 0x03) == 0x03:
        aad += h[24:30]
        off = 30
    prio = 0
    if qos:
        qc = struct.unpack_from("<H", h, off)[0]
        prio = qc & 0x0F
        aad += struct.pack("<H", qc & 0x000F)
    flags = prio | (0x10 if f.ftype == T_MGMT else 0)
    pn = ccmp_pn(f.body).to_bytes(6, "big")
    nonce = bytes([flags]) + h[10:16] + pn
    return aad, nonce


def decrypt(f: Frame, tk: bytes) -> Optional[bytes]:
    """Plaintext of a protected frame body, or None if the MIC does not
    verify under `tk`.  Raises CcmpError for frames that are not CCMP."""
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    except ImportError as e:            # pragma: no cover
        raise CcmpError("cryptography package not installed") from e
    if not f.protected:
        raise CcmpError("frame is not protected")
    aad, nonce = _aad_nonce(f)
    if len(f.body) < 16:
        raise CcmpError("short CCMP body")
    try:
        return AESCCM(tk, tag_length=8).decrypt(nonce, f.body[8:], aad)
    except InvalidTag:
        return None
