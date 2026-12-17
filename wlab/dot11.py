"""IEEE 802.11 MAC frame parser (the subset a security test bench needs).

Decodes the MAC header for all frame types, management bodies for
beacon / probe response / authentication / (re)association / deauth /
disassoc / action, the SSID and RSN elements, and the LLC/SNAP header of
data frames so EAPOL (ethertype 0x888e) can be handed to wlab.eapol.
Fast BSS Transition elements and Action frame bodies are decoded further
by wlab.ft and wlab.action.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import radiotap
from .pcap import LINKTYPE_IEEE802_11, LINKTYPE_IEEE802_11_RADIOTAP, Record

T_MGMT, T_CTRL, T_DATA = 0, 1, 2

MGMT_SUBTYPES = {
    0: "assoc_req", 1: "assoc_resp", 2: "reassoc_req", 3: "reassoc_resp",
    4: "probe_req", 5: "probe_resp", 8: "beacon", 9: "atim",
    10: "disassoc", 11: "auth", 12: "deauth", 13: "action",
}

AUTH_ALG = {0: "open", 1: "shared", 2: "ft", 3: "sae", 4: "fils", 5: "fils_pfs"}

# RSN AKM suite selectors (00-0f-ac:N)
AKM_NAMES = {
    1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256",
    6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE", 11: "802.1X-SuiteB",
    12: "802.1X-SuiteB-192", 18: "OWE", 24: "SAE-EXT-KEY",
}
CIPHER_NAMES = {1: "WEP40", 2: "TKIP", 4: "CCMP-128", 5: "WEP104", 6: "BIP-CMAC-128",
                8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256"}

ETH_P_PAE = 0x888E
LLC_SNAP = b"\xaa\xaa\x03\x00\x00\x00"

FC_TODS, FC_FROMDS, FC_MOREFRAG, FC_RETRY = 0x01, 0x02, 0x04, 0x08
FC_PROTECTED, FC_ORDER = 0x40, 0x80


class Dot11Error(ValueError):
    pass


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


@dataclass
class RSNInfo:
    version: int
    group_cipher: str
    pairwise: List[str]
    akms: List[str]
    capabilities: int
    akm_ids: List[int] = field(default_factory=list)
    group_mgmt_cipher: Optional[str] = None
    pmkids: List[bytes] = field(default_factory=list)   # PMKID / PMKR0Name / PMKR1Name

    @property
    def mfpc(self) -> bool:      # management frame protection capable
        return bool(self.capabilities & 0x0080)

    @property
    def mfpr(self) -> bool:      # management frame protection required
        return bool(self.capabilities & 0x0040)


@dataclass
class Frame:
    index: int
    ts: float
    ftype: int
    subtype: int
    flags: int
    addr1: str
    addr2: Optional[str]
    addr3: Optional[str]
    seq: Optional[int]
    body: bytes
    freq_mhz: Optional[int] = None
    name: str = ""
    # decoded extras
    ies: Dict[int, bytes] = field(default_factory=dict)
    ssid: Optional[str] = None
    rsn: Optional[RSNInfo] = None
    auth_alg: Optional[int] = None
    auth_seq: Optional[int] = None
    status: Optional[int] = None
    reason: Optional[int] = None
    ethertype: Optional[int] = None
    payload: bytes = b""         # payload after LLC/SNAP for data frames
    category: Optional[int] = None   # Action frames (unprotected only)
    action_code: Optional[int] = None
    hdr: bytes = b""             # raw MAC header (CCMP AAD / nonce input)

    @property
    def protected(self) -> bool:
        return bool(self.flags & FC_PROTECTED)

    @property
    def retry(self) -> bool:
        return bool(self.flags & FC_RETRY)

    @property
    def is_eapol(self) -> bool:
        return self.ethertype == ETH_P_PAE

    @property
    def src(self) -> Optional[str]:
        return self.addr2

    @property
    def dst(self) -> str:
        return self.addr1


def parse_ies(buf: bytes) -> Dict[int, bytes]:
    """Element ID -> body.  Later duplicates are ignored; a trailing
    truncated element is dropped rather than raising."""
    out: Dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(buf):
        eid, ln = buf[i], buf[i + 1]
        if i + 2 + ln > len(buf):
            break
        out.setdefault(eid, buf[i + 2:i + 2 + ln])
        i += 2 + ln
    return out


def parse_ie_list(buf: bytes) -> List[Tuple[int, bytes]]:
    """All elements in order as (element ID, element bytes *including* the
    2-byte header); needed where duplicates matter (Neighbor Report) or
    where the raw element is an input to a MIC (FT)."""
    out: List[Tuple[int, bytes]] = []
    i = 0
    while i + 2 <= len(buf):
        eid, ln = buf[i], buf[i + 1]
        if i + 2 + ln > len(buf):
            break
        out.append((eid, buf[i:i + 2 + ln]))
        i += 2 + ln
    return out


def _suite(b: bytes) -> int:
    if b[:3] != b"\x00\x0f\xac":
        return -1
    return b[3]


def parse_rsn(body: bytes) -> RSNInfo:
    if len(body) < 2:
        raise Dot11Error("short RSN element")
    (ver,) = struct.unpack_from("<H", body, 0)
    off = 2
    group = "none"
    if off + 4 <= len(body):
        group = CIPHER_NAMES.get(_suite(body[off:off + 4]), "?")
        off += 4
    pairwise: List[str] = []
    if off + 2 <= len(body):
        (n,) = struct.unpack_from("<H", body, off)
        off += 2
        for _ in range(n):
            pairwise.append(CIPHER_NAMES.get(_suite(body[off:off + 4]), "?"))
            off += 4
    akms: List[str] = []
    akm_ids: List[int] = []
    if off + 2 <= len(body):
        (n,) = struct.unpack_from("<H", body, off)
        off += 2
        for _ in range(n):
            s = _suite(body[off:off + 4])
            akm_ids.append(s)
            akms.append(AKM_NAMES.get(s, f"akm{s}"))
            off += 4
    caps = 0
    if off + 2 <= len(body):
        (caps,) = struct.unpack_from("<H", body, off)
        off += 2
    gmgmt = None
    pmkids: List[bytes] = []
    if off + 2 <= len(body):
        (npmkid,) = struct.unpack_from("<H", body, off)
        off += 2
        for _ in range(npmkid):
            if off + 16 <= len(body):
                pmkids.append(body[off:off + 16])
            off += 16
        if off + 4 <= len(body):
            gmgmt = CIPHER_NAMES.get(_suite(body[off:off + 4]), "?")
    return RSNInfo(ver, group, pairwise, akms, caps, akm_ids, gmgmt, pmkids)


def parse_frame(raw: bytes, index: int = 0, ts: float = 0.0, has_fcs: bool = False,
                freq_mhz: Optional[int] = None) -> Frame:
    if has_fcs:
        raw = raw[:-4]
    if len(raw) < 10:
        raise Dot11Error("frame shorter than minimal header")
    fc0, flags = raw[0], raw[1]
    ftype = (fc0 >> 2) & 0x3
    subtype = (fc0 >> 4) & 0xF
    addr1 = mac_str(raw[4:10])
    addr2 = addr3 = None
    seq = None
    hdr = 10
    if ftype == T_CTRL:
        if len(raw) >= 16:
            addr2 = mac_str(raw[10:16])
            hdr = 16
        name = {11: "rts", 12: "cts", 13: "ack", 9: "block_ack", 8: "block_ack_req"}.get(subtype, f"ctrl{subtype}")
        return Frame(index, ts, ftype, subtype, flags, addr1, addr2, None, None, b"", freq_mhz, name)
    if len(raw) < 24:
        raise Dot11Error("short mgmt/data header")
    addr2 = mac_str(raw[10:16])
    addr3 = mac_str(raw[16:22])
    seq = struct.unpack_from("<H", raw, 22)[0] >> 4
    hdr = 24
    if ftype == T_DATA:
        if (flags & FC_TODS) and (flags & FC_FROMDS):
            hdr += 6
        if subtype & 0x8:      # QoS data
            hdr += 2
            if flags & FC_ORDER:
                hdr += 4
    elif ftype == T_MGMT and flags & FC_ORDER:
        hdr += 4
    body = raw[hdr:]
    f = Frame(index, ts, ftype, subtype, flags, addr1, addr2, addr3, seq, body, freq_mhz)
    f.hdr = raw[:hdr]
    if ftype == T_MGMT:
        f.name = MGMT_SUBTYPES.get(subtype, f"mgmt{subtype}")
        _parse_mgmt(f)
    elif ftype == T_DATA:
        f.name = "qos_data" if subtype & 0x8 else "data"
        if subtype & 0x4:
            f.name = "null" if not subtype & 0x8 else "qos_null"
        elif not f.protected and body[:6] == LLC_SNAP and len(body) >= 8:
            f.ethertype = struct.unpack_from(">H", body, 6)[0]
            f.payload = body[8:]
            if f.ethertype == ETH_P_PAE:
                f.name = "eapol"
    else:
        f.name = f"type3_{subtype}"
    return f


def _parse_mgmt(f: Frame) -> None:
    b = f.body
    st = f.subtype
    if f.protected:
        return
    ie_off = None
    if st in (8, 5) and len(b) >= 12:          # beacon / probe resp
        ie_off = 12
    elif st == 4:                               # probe req
        ie_off = 0
    elif st == 0 and len(b) >= 4:               # assoc req
        ie_off = 4
    elif st == 2 and len(b) >= 10:              # reassoc req
        ie_off = 10
    elif st in (1, 3) and len(b) >= 6:          # (re)assoc resp
        f.status = struct.unpack_from("<H", b, 2)[0]
        ie_off = 6
    elif st == 11 and len(b) >= 6:              # auth
        f.auth_alg, f.auth_seq, f.status = struct.unpack_from("<HHH", b, 0)
        if f.auth_alg == 3:
            f.name = "sae_commit" if f.auth_seq == 1 else "sae_confirm" if f.auth_seq == 2 else "auth"
        else:
            # open / FT authentication: elements follow the fixed fields
            # (FT: RSNE, MDE, FTE); the SAE body is not element-encoded
            ie_off = 6
            if f.auth_alg == 2:
                f.name = "ft_auth"
    elif st in (10, 12) and len(b) >= 2:        # disassoc / deauth
        f.reason = struct.unpack_from("<H", b, 0)[0]
    elif st == 13 and len(b) >= 2:              # action (body decoded by wlab.action)
        f.category, f.action_code = b[0], b[1]
        from .action import action_name
        f.name = action_name(f.category, f.action_code)
    if ie_off is not None:
        f.ies = parse_ies(b[ie_off:])
        if 0 in f.ies:
            f.ssid = f.ies[0].decode("utf-8", "replace")
        if 48 in f.ies:
            try:
                f.rsn = parse_rsn(f.ies[48])
            except Dot11Error:
                f.rsn = None


def frames_from_records(records: List[Record], linktype: int) -> List[Frame]:
    out: List[Frame] = []
    for i, r in enumerate(records):
        data = r.data
        fcs = False
        freq = None
        if linktype == LINKTYPE_IEEE802_11_RADIOTAP:
            try:
                rt = radiotap.parse(data)
            except radiotap.RadiotapError:
                # hwsim0 is also a plain netdev: packets the host itself sends
                # on it (e.g. IPv6 MLD reports right after it comes up) are
                # captured without a radiotap header.  They are not 802.11.
                continue
            if rt.flags & radiotap.F_BADFCS:
                continue
            fcs = rt.has_fcs
            freq = rt.freq_mhz
            data = data[rt.length:]
        elif linktype != LINKTYPE_IEEE802_11:
            raise Dot11Error(f"unsupported linktype {linktype}")
        try:
            out.append(parse_frame(data, i, r.ts, fcs, freq))
        except Dot11Error:
            continue
    return out


def load(path) -> List[Frame]:
    from . import pcap
    p = pcap.read(path)
    return frames_from_records(p.records, p.linktype)
