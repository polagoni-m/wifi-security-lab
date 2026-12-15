"""Builders for synthetic 802.11 / EAPOL frames used by the unit tests."""

from __future__ import annotations

import struct

AP = bytes.fromhex("020000000000")
STA = bytes.fromhex("020000000100")
BCAST = b"\xff" * 6


def radiotap(flags: int = 0, freq: int = 2437, tsft: bool = True) -> bytes:
    present = (1 << 1) | (1 << 3)
    body = b""
    if tsft:
        present |= 1
        body += struct.pack("<Q", 123456)
    body += bytes([flags])
    # channel is 2-byte aligned relative to the start of the radiotap header
    off = 8 + len(body)
    if off % 2:
        body += b"\x00"
    body += struct.pack("<HH", freq, 0x00a0)
    return struct.pack("<BBHI", 0, 0, 8 + len(body), present) + body


def mgmt(subtype: int, a1: bytes, a2: bytes, a3: bytes, body: bytes, seq: int = 1,
         flags: int = 0) -> bytes:
    fc = bytes([(subtype << 4) | (0 << 2), flags])
    return fc + b"\x00\x00" + a1 + a2 + a3 + struct.pack("<H", seq << 4) + body


def ie(eid: int, data: bytes) -> bytes:
    return bytes([eid, len(data)]) + data


def rsn_ie(akm: int = 2, caps: int = 0, pmkids: int = 0, gmgmt: bool = False) -> bytes:
    b = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04"
    b += struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([akm]) + struct.pack("<H", caps)
    if pmkids or gmgmt:
        b += struct.pack("<H", pmkids) + b"\x11" * 16 * pmkids
        if gmgmt:
            b += b"\x00\x0f\xac\x06"
    return ie(48, b)


def beacon(ssid: str = "wlab", akm: int = 2, caps: int = 0) -> bytes:
    fixed = struct.pack("<QHH", 0, 100, 0x0411)
    return mgmt(8, BCAST, AP, AP, fixed + ie(0, ssid.encode()) + rsn_ie(akm, caps))


def data_frame(src: bytes, dst: bytes, payload: bytes, qos: bool = True, from_ds: bool = True,
               ethertype: int = 0x888E, protected: bool = False) -> bytes:
    subtype = 8 if qos else 0
    flags = (0x02 if from_ds else 0x01) | (0x40 if protected else 0)
    fc = bytes([(subtype << 4) | (2 << 2), flags])
    if from_ds:
        a1, a2, a3 = dst, AP, src
    else:
        a1, a2, a3 = AP, src, dst
    hdr = fc + b"\x00\x00" + a1 + a2 + a3 + struct.pack("<H", 7 << 4)
    if qos:
        hdr += b"\x00\x00"
    return hdr + b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + payload


def eapol_key(key_info: int, rc: int, nonce: bytes = b"\x00" * 32, mic: bytes = b"\x00" * 16,
              key_data: bytes = b"", desc: int = 2) -> bytes:
    body = struct.pack(">BHHQ", desc, key_info, 16, rc) + nonce + b"\x00" * 16 + b"\x00" * 8 \
        + b"\x00" * 8 + mic + struct.pack(">H", len(key_data)) + key_data
    return struct.pack(">BBH", 2, 3, len(body)) + body


def eap(code: int, ident: int, etype=None, data: bytes = b"") -> bytes:
    p = bytes([etype]) + data if etype is not None else data
    e = struct.pack(">BBH", code, ident, 4 + len(p)) + p
    return struct.pack(">BBH", 2, 0, len(e)) + e


def sae_commit(group: int = 19, status: int = 0, scalar: bytes = b"\x01" * 32,
               element: bytes = b"\x02" * 64) -> bytes:
    return struct.pack("<HHHH", 3, 1, status, group) + scalar + element


def sae_confirm(send_confirm: int = 1, status: int = 0, confirm: bytes = b"\x03" * 32) -> bytes:
    return struct.pack("<HHHH", 3, 2, status, send_confirm) + confirm
