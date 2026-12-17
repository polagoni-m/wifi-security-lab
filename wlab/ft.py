"""IEEE 802.11r Fast BSS Transition: element decoders, the FT key
hierarchy and the FTE MIC (802.11-2020 9.4.2.46-47, 12.7.1.7, 13.8).

Key hierarchy for the SHA-256 FT AKMs (3 FT-802.1X, 4 FT-PSK, 9 FT-SAE):

    R0-Key-Data = KDF-SHA256-384(XXKey, "FT-R0",
                    SSIDlen || SSID || MDID || R0KHlen || R0KH-ID || S0KH-ID)
    PMK-R0      = R0-Key-Data[0:32],  PMK-R0Name-Salt = R0-Key-Data[32:48]
    PMKR0Name   = Truncate-128(SHA-256("FT-R0N" || PMK-R0Name-Salt))
    PMK-R1      = KDF-SHA256-256(PMK-R0, "FT-R1", R1KH-ID || S1KH-ID)
    PMKR1Name   = Truncate-128(SHA-256("FT-R1N" || PMKR0Name || R1KH-ID || S1KH-ID))
    PTK         = KDF-SHA256-384(PMK-R1, "FT-PTK", SNonce || ANonce || BSSID || STA)
    PTKName     = Truncate-128(SHA-256(PMKR1Name || "FT-PTKN" || SNonce || ANonce || BSSID || STA))

XXKey is the PSK for FT-PSK, the second 256 bits of the MSK for
FT-802.1X, and the SAE PMK for FT-SAE.  The FTE MIC (AKMs 3/4/9) is

    AES-128-CMAC(KCK, STA || AP || transaction seq || RSNE || MDE || FTE(MIC=0) [|| RIC] [|| RSNXE])

with sequence 5 for the Reassociation Request and 6 for the Response.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .crypto import kdf_sha256

EID_RSN, EID_MDE, EID_FTE, EID_TIE, EID_RIC, EID_RSNXE = 48, 54, 55, 56, 57, 244
FT_AKMS = {3: "FT-802.1X", 4: "FT-PSK", 9: "FT-SAE"}

# FTE subelements
SUB_R1KH_ID, SUB_GTK, SUB_R0KH_ID, SUB_IGTK, SUB_OCI = 1, 2, 3, 4, 5

SEQ_REASSOC_REQ, SEQ_REASSOC_RESP = 5, 6


class FtError(ValueError):
    pass


def _mac(s: str) -> bytes:
    return bytes.fromhex(s.replace(":", ""))


# --------------------------------------------------------------- elements
@dataclass
class Mde:
    mdid: bytes
    capability: int

    @property
    def over_ds(self) -> bool:
        return bool(self.capability & 0x01)

    @property
    def resource_req(self) -> bool:
        return bool(self.capability & 0x02)


def parse_mde(body: bytes) -> Mde:
    if len(body) != 3:
        raise FtError("MDE must be 3 octets")
    return Mde(body[:2], body[2])


@dataclass
class Fte:
    mic_control: int
    mic: bytes
    anonce: bytes
    snonce: bytes
    r1kh_id: Optional[bytes] = None
    r0kh_id: Optional[bytes] = None
    gtk: Optional[bytes] = None
    igtk: Optional[bytes] = None
    oci: Optional[bytes] = None

    @property
    def element_count(self) -> int:
        return self.mic_control >> 8

    @property
    def rsnxe_used(self) -> bool:
        return bool(self.mic_control & 0x01)

    @property
    def mic_zero(self) -> bool:
        return not any(self.mic)


def parse_fte(body: bytes, mic_len: int = 16) -> Fte:
    """FTE body (no header).  The MIC is 16 octets for the SHA-256 FT AKMs
    (24 for FT-802.1X-SHA384, not used here)."""
    fixed = 2 + mic_len + 64
    if len(body) < fixed:
        raise FtError("short FTE")
    (mc,) = struct.unpack_from("<H", body, 0)
    f = Fte(mc, body[2:2 + mic_len], body[2 + mic_len:34 + mic_len], body[34 + mic_len:fixed])
    i = fixed
    while i + 2 <= len(body):
        sid, ln = body[i], body[i + 1]
        v = body[i + 2:i + 2 + ln]
        if len(v) != ln:
            raise FtError("truncated FTE subelement")
        if sid == SUB_R1KH_ID:
            f.r1kh_id = v
        elif sid == SUB_R0KH_ID:
            f.r0kh_id = v
        elif sid == SUB_GTK:
            f.gtk = v
        elif sid == SUB_IGTK:
            f.igtk = v
        elif sid == SUB_OCI:
            f.oci = v
        i += 2 + ln
    return f


@dataclass
class FtElements:
    """RSNE / MDE / FTE (+ RIC, RSNXE) of one frame, kept raw (with the
    2-byte headers) because they are the MIC input."""
    rsne: Optional[bytes] = None
    mde: Optional[bytes] = None
    fte: Optional[bytes] = None
    ric: bytes = b""
    rsnxe: Optional[bytes] = None

    @property
    def mde_parsed(self) -> Optional[Mde]:
        return parse_mde(self.mde[2:]) if self.mde else None

    @property
    def fte_parsed(self) -> Optional[Fte]:
        return parse_fte(self.fte[2:]) if self.fte else None

    @property
    def rsn(self):
        from .dot11 import parse_rsn
        return parse_rsn(self.rsne[2:]) if self.rsne else None

    @property
    def pmkid(self) -> Optional[bytes]:
        r = self.rsn
        return r.pmkids[0] if r is not None and r.pmkids else None


def elements_from(ie_list: List[Tuple[int, bytes]]) -> FtElements:
    e = FtElements()
    ric: List[bytes] = []
    for eid, raw in ie_list:
        if eid == EID_RSN and e.rsne is None:
            e.rsne = raw
        elif eid == EID_MDE and e.mde is None:
            e.mde = raw
        elif eid == EID_FTE and e.fte is None:
            e.fte = raw
        elif eid == EID_RSNXE and e.rsnxe is None:
            e.rsnxe = raw
        elif eid == EID_RIC:
            ric.append(raw)
    e.ric = b"".join(ric)
    return e


def frame_elements(frame) -> FtElements:
    """FT-relevant elements of a dot11.Frame: Authentication,
    (Re)Association Request/Response, or FT Action Request/Response."""
    from .dot11 import parse_ie_list
    b = frame.body
    if frame.subtype == 11:
        return elements_from(parse_ie_list(b[6:]))
    if frame.subtype == 0:
        return elements_from(parse_ie_list(b[4:]))
    if frame.subtype == 2:
        return elements_from(parse_ie_list(b[10:]))
    if frame.subtype in (1, 3):
        return elements_from(parse_ie_list(b[6:]))
    if frame.subtype == 13:
        from .action import parse_ft_action
        return elements_from(parse_ft_action(b).elements)
    raise FtError(f"no FT elements in {frame.name}")


# ---------------------------------------------------------- key hierarchy
def _trunc128(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()[:16]


def xxkey_from_msk(msk: bytes) -> bytes:
    """FT-802.1X (SHA-256 AKM): XXKey = L(MSK, 256, 256)."""
    if len(msk) < 64:
        raise FtError("MSK shorter than 512 bits")
    return msk[32:64]


def pmk_r0(xxkey: bytes, ssid: bytes, mdid: bytes, r0kh_id: bytes, s0kh_id: str) -> Tuple[bytes, bytes]:
    data = bytes([len(ssid)]) + ssid + mdid + bytes([len(r0kh_id)]) + r0kh_id + _mac(s0kh_id)
    r0 = kdf_sha256(xxkey, "FT-R0", data, 384)
    return r0[:32], _trunc128(b"FT-R0N", r0[32:48])


def pmk_r1(r0: bytes, r0_name: bytes, r1kh_id: bytes, s1kh_id: str) -> Tuple[bytes, bytes]:
    s1 = _mac(s1kh_id)
    return (kdf_sha256(r0, "FT-R1", r1kh_id + s1, 256),
            _trunc128(b"FT-R1N", r0_name, r1kh_id, s1))


def ft_ptk(r1: bytes, r1_name: bytes, snonce: bytes, anonce: bytes, bssid: str, sta: str,
           bits: int = 384) -> Tuple[bytes, bytes]:
    data = snonce + anonce + _mac(bssid) + _mac(sta)
    return kdf_sha256(r1, "FT-PTK", data, bits), _trunc128(r1_name, b"FT-PTKN", data)


@dataclass
class FtKeys:
    pmk_r0: bytes
    pmk_r0_name: bytes
    pmk_r1: bytes
    pmk_r1_name: bytes
    ptk: bytes
    ptk_name: bytes

    @property
    def kck(self) -> bytes:
        return self.ptk[:16]

    @property
    def kek(self) -> bytes:
        return self.ptk[16:32]

    @property
    def tk(self) -> bytes:
        return self.ptk[32:48]


def derive(xxkey: bytes, ssid: bytes, mdid: bytes, r0kh_id: bytes, r1kh_id: bytes, sta: str,
           bssid: str, snonce: bytes, anonce: bytes) -> FtKeys:
    r0, r0n = pmk_r0(xxkey, ssid, mdid, r0kh_id, sta)
    r1, r1n = pmk_r1(r0, r0n, r1kh_id, sta)
    ptk, ptkn = ft_ptk(r1, r1n, snonce, anonce, bssid, sta)
    return FtKeys(r0, r0n, r1, r1n, ptk, ptkn)


def verify_eapol_mic(kck: bytes, pdu: bytes, key) -> Optional[bool]:
    """EAPOL-Key MIC for the FT AKMs.  FT-PSK / FT-802.1X use key
    descriptor version 3 (AES-128-CMAC); FT-SAE (AKM 9) uses version 0,
    "AKM-defined", which for AKM 9 is also AES-128-CMAC (802.11-2020
    Table 12-11)."""
    from .crypto import verify_mic, zero_mic
    if key.version != 0:
        return verify_mic(kck, pdu, key)
    try:
        from cryptography.hazmat.primitives.cmac import CMAC
        from cryptography.hazmat.primitives.ciphers import algorithms
    except ImportError:
        return None
    c = CMAC(algorithms.AES(kck))
    c.update(zero_mic(pdu, key))
    return hmac.compare_digest(c.finalize(), key.mic[:16])


# --------------------------------------------------------------- FTE MIC
def zero_fte_mic(fte_raw: bytes, mic_len: int = 16) -> bytes:
    return fte_raw[:4] + bytes(mic_len) + fte_raw[4 + mic_len:]


def mic_input(sta: str, ap: str, seq: int, el: FtElements) -> bytes:
    if el.fte is None:
        raise FtError("no FTE")
    parts = [_mac(sta), _mac(ap), bytes([seq]), el.rsne or b"", el.mde or b"",
             zero_fte_mic(el.fte), el.ric]
    if el.rsnxe and el.fte_parsed.rsnxe_used:
        parts.append(el.rsnxe)
    return b"".join(parts)


def compute_fte_mic(kck: bytes, sta: str, ap: str, seq: int, el: FtElements) -> Optional[bytes]:
    try:
        from cryptography.hazmat.primitives.cmac import CMAC
        from cryptography.hazmat.primitives.ciphers import algorithms
    except ImportError:
        return None
    c = CMAC(algorithms.AES(kck))
    c.update(mic_input(sta, ap, seq, el))
    return c.finalize()


def verify_fte_mic(kck: bytes, sta: str, ap: str, seq: int, el: FtElements) -> Optional[bool]:
    """True/False, or None if the optional `cryptography` package is missing."""
    m = compute_fte_mic(kck, sta, ap, seq, el)
    if m is None:
        return None
    return hmac.compare_digest(m, el.fte_parsed.mic)
