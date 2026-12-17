"""Action frame bodies used around roaming: Fast BSS Transition over the
DS (category 6), 802.11k Neighbor Report (Radio Measurement, category 5)
and 802.11v BSS Transition Management (WNM, category 10).

Only unprotected Action frames can be decoded here.  With PMF these
categories are robust, so on a PMF link they arrive CCMP-protected and
only their presence is visible (dot11 names them "action").
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

CAT_PUBLIC, CAT_RM, CAT_FT, CAT_SA_QUERY, CAT_WNM = 4, 5, 6, 8, 10

ACTION_NAMES = {
    (3, 0): "addba_req", (3, 1): "addba_resp", (3, 2): "delba",
    (5, 0): "rm_meas_req", (5, 1): "rm_meas_report",
    (5, 4): "rm_neighbor_req", (5, 5): "rm_neighbor_resp",
    (6, 1): "ft_request", (6, 2): "ft_response", (6, 3): "ft_confirm", (6, 4): "ft_ack",
    (8, 0): "sa_query_req", (8, 1): "sa_query_resp",
    (10, 6): "wnm_btm_query", (10, 7): "wnm_btm_req", (10, 8): "wnm_btm_resp",
}

EID_NEIGHBOR_REPORT = 52

# BTM Request Mode bits (802.11-2020 9.6.13.9)
BTM_PREF_LIST, BTM_ABRIDGED, BTM_DISASSOC_IMMINENT, BTM_TERM_INCLUDED, BTM_ESS_DISASSOC = 1, 2, 4, 8, 16

BTM_STATUS = {0: "accept", 1: "reject-unspecified", 2: "reject-insufficient-beacon",
              3: "reject-insufficient-capacity", 4: "reject-bss-termination-undesired",
              5: "reject-bss-termination-delay", 6: "reject-sta-candidate-list",
              7: "reject-no-suitable-candidates", 8: "reject-leaving-ess"}


class ActionError(ValueError):
    pass


def action_name(category: int, action: int) -> str:
    return ACTION_NAMES.get((category, action), f"action{category}_{action}")


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _ies(buf: bytes) -> List[Tuple[int, bytes]]:
    from .dot11 import parse_ie_list
    return parse_ie_list(buf)


@dataclass
class FtAction:
    """FT Request (1) / Response (2) / Confirm (3) / ACK (4), 9.6.8."""
    action: int
    sta: str
    target_ap: str
    status: Optional[int]
    elements: List[Tuple[int, bytes]]      # (EID, element incl. header)

    def element(self, eid: int) -> Optional[bytes]:
        return next((e for i, e in self.elements if i == eid), None)


def parse_ft_action(body: bytes) -> FtAction:
    if len(body) < 14 or body[0] != CAT_FT:
        raise ActionError("not an FT action frame")
    act = body[1]
    sta, tgt = _mac(body[2:8]), _mac(body[8:14])
    off, status = 14, None
    if act in (2, 4):                       # Response / ACK carry a status code
        if len(body) < 16:
            raise ActionError("short FT response")
        (status,) = struct.unpack_from("<H", body, 14)
        off = 16
    return FtAction(act, sta, tgt, status, _ies(body[off:]))


@dataclass
class NeighborReport:
    bssid: str
    bssid_info: int
    op_class: int
    channel: int
    phy_type: int
    subelements: bytes = b""

    @property
    def reachable(self) -> int:            # 1 = not reachable, 2 = unknown, 3 = reachable
        return self.bssid_info & 0x3

    @property
    def mobility_domain(self) -> bool:     # BSSID info bit 10: same MD as the reporting AP
        return bool(self.bssid_info & (1 << 10))


def parse_neighbor_report(elem_body: bytes) -> NeighborReport:
    if len(elem_body) < 13:
        raise ActionError("short Neighbor Report element")
    (info,) = struct.unpack_from("<I", elem_body, 6)
    return NeighborReport(_mac(elem_body[:6]), info, elem_body[10], elem_body[11], elem_body[12],
                          elem_body[13:])


def _neighbors(buf: bytes) -> List[NeighborReport]:
    return [parse_neighbor_report(e[2:]) for i, e in _ies(buf) if i == EID_NEIGHBOR_REPORT]


@dataclass
class RmNeighbor:
    """Radio Measurement Neighbor Report Request (4) / Response (5), 9.6.6.6-7."""
    action: int
    dialog_token: int
    neighbors: List[NeighborReport] = field(default_factory=list)
    ssid: Optional[str] = None


def parse_rm_neighbor(body: bytes) -> RmNeighbor:
    if len(body) < 3 or body[0] != CAT_RM or body[1] not in (4, 5):
        raise ActionError("not a Neighbor Report request/response")
    r = RmNeighbor(body[1], body[2])
    rest = body[3:]
    if r.action == 5:
        r.neighbors = _neighbors(rest)
    else:
        ssid = next((e[2:] for i, e in _ies(rest) if i == 0), None)
        r.ssid = ssid.decode("utf-8", "replace") if ssid is not None else None
    return r


@dataclass
class Btm:
    """WNM BSS Transition Management Query (6) / Request (7) / Response (8)."""
    action: int
    dialog_token: int
    request_mode: Optional[int] = None
    disassoc_timer: Optional[int] = None
    validity_interval: Optional[int] = None
    reason: Optional[int] = None            # query
    status: Optional[int] = None            # response
    termination_delay: Optional[int] = None
    target_bssid: Optional[str] = None
    candidates: List[NeighborReport] = field(default_factory=list)

    @property
    def status_name(self) -> Optional[str]:
        return None if self.status is None else BTM_STATUS.get(self.status, f"status{self.status}")


def parse_btm(body: bytes) -> Btm:
    if len(body) < 3 or body[0] != CAT_WNM or body[1] not in (6, 7, 8):
        raise ActionError("not a BSS Transition Management frame")
    act, tok = body[1], body[2]
    b = Btm(act, tok)
    if act == 6:
        if len(body) < 4:
            raise ActionError("short BTM query")
        b.reason = body[3]
        b.candidates = _neighbors(body[4:])
    elif act == 7:
        if len(body) < 7:
            raise ActionError("short BTM request")
        b.request_mode = body[3]
        (b.disassoc_timer,) = struct.unpack_from("<H", body, 4)
        b.validity_interval = body[6]
        off = 7
        if b.request_mode & BTM_TERM_INCLUDED:
            off += 12                        # BSS Termination Duration subelement
        if b.request_mode & BTM_ESS_DISASSOC and off < len(body):
            off += 1 + body[off]             # Session Information URL
        if b.request_mode & BTM_PREF_LIST:
            b.candidates = _neighbors(body[off:])
    else:
        if len(body) < 5:
            raise ActionError("short BTM response")
        b.status, b.termination_delay = body[3], body[4]
        off = 5
        if b.status == 0 and len(body) >= 11:
            b.target_bssid = _mac(body[5:11])
            off = 11
        b.candidates = _neighbors(body[off:])
    return b
