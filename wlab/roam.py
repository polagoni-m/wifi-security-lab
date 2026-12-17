"""Find BSS transitions (roams) of one STA in a capture, time them, and
check the 802.11r key hierarchy against the captured frames.

A handoff starts with the STA's first frame of the transition protocol:

    ft_air   FT Authentication request (auth algorithm 2) to the target AP
    ft_ds    FT Action Request to the current AP (when PMF protects the Action
             frame, the STA's last protected Action frame to the current AP
             before an FT Reassociation Request that had no FT Authentication)
    full     Open System / SAE Authentication to the target AP

and its keys are in place at

    ft_*     the Reassociation Response (status 0): the PTK is derived from
             PMK-R1 and installed without an EAPOL 4-way handshake
    full     4-way handshake message 4 from the STA (after any EAP exchange)

`data` is the first CCMP-protected data frame from the STA to the target
AP after that point.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import analyze, ccmp, dot11, eapol, ft
from .action import ActionError, parse_ft_action
from .dot11 import T_DATA, T_MGMT, Frame

PROBE_PAYLOAD = b"wlab-roam-probe"


@dataclass
class Handoff:
    sta: str
    src: Optional[str]                 # previous BSSID (None: initial association)
    dst: str
    kind: str                          # ft_air | ft_ds | full
    t_start: float
    frames: List[Frame] = field(default_factory=list)
    t_assoc: Optional[float] = None
    t_keys: Optional[float] = None
    t_data: Optional[float] = None
    ok: bool = False
    status: Optional[int] = None       # non-zero status code that ended a failed attempt
    failed_by: Optional[str] = None    # frame name that ended a failed attempt
    keys: List[analyze.KeyMsg] = field(default_factory=list)
    data_frame: Optional[Frame] = None

    @property
    def initial(self) -> bool:
        return self.src is None

    def _ms(self, t: Optional[float]) -> Optional[float]:
        return None if t is None else round((t - self.t_start) * 1000.0, 3)

    @property
    def keys_ms(self) -> Optional[float]:
        return self._ms(self.t_keys)

    @property
    def data_ms(self) -> Optional[float]:
        return self._ms(self.t_data)

    def named(self, *names: str) -> List[Frame]:
        return [f for f in self.frames if f.name in names]

    def first(self, name: str, src: Optional[str] = None) -> Optional[Frame]:
        return next((f for f in self.frames if f.name == name and (src is None or f.addr2 == src)), None)

    @property
    def auth_algs(self) -> List[int]:
        return [f.auth_alg for f in self.frames if f.subtype == 11 and f.ftype == T_MGMT
                and f.addr2 == self.sta and f.auth_alg is not None]

    @property
    def eap_frames(self) -> int:
        n = 0
        for f in self.frames:
            if f.is_eapol:
                try:
                    if eapol.parse_eapol(f.payload).ptype == eapol.EAPOL_EAP:
                        n += 1
                except eapol.EapolError:
                    pass
        return n

    @property
    def key_labels(self) -> List[str]:
        return [k.label for k in self.keys]

    @property
    def mgmt_eapol_frames(self) -> int:
        """Management + EAPOL frames of the handoff up to key installation
        (the frames that had to cross the air before data could flow)."""
        end = self.t_keys if self.t_keys is not None else float("inf")
        return sum(1 for f in self.frames if f.ts <= end)


def _ft_target(f: Frame) -> Optional[str]:
    try:
        return parse_ft_action(f.body).target_ap
    except ActionError:
        return None


def find_handoffs(frames: List[Frame], sta: str) -> List[Handoff]:
    frames = analyze.dedupe_retries(frames)
    out: List[Handoff] = []
    cur: Optional[str] = None                 # BSSID the STA is associated with
    pend: Optional[Handoff] = None
    last_done = 0.0
    prot_actions: List[Frame] = []            # protected Action frames STA <-> current AP

    def close(h: Handoff, ok: bool, by: Optional[Frame] = None) -> None:
        nonlocal cur, pend, last_done
        h.ok = ok
        if not ok and by is not None:
            h.failed_by = by.name
            h.status = by.status if by.status else by.reason
        if ok:
            cur = h.dst
            last_done = h.t_keys or (by.ts if by is not None else 0.0)
        out.append(h)
        pend = None

    def start(dst: str, kind: str, t: float) -> Handoff:
        nonlocal pend
        if pend is not None and not pend.ok:
            close(pend, False)
            pend_prev = out[-1]
            pend_prev.failed_by = pend_prev.failed_by or "abandoned"
        pend = Handoff(sta, cur, dst, kind, t)
        return pend

    for f in frames:
        if f.ftype == T_DATA and f.protected:
            if f.addr2 == sta and out and out[-1].ok and out[-1].t_data is None \
                    and f.addr1 == out[-1].dst and pend is None:
                out[-1].t_data, out[-1].data_frame = f.ts, f
            continue
        if f.ftype == T_MGMT:
            if f.subtype in (4, 5, 8):
                continue
            from_sta, to_sta = f.addr2 == sta, f.addr1 == sta
            if not (from_sta or to_sta):
                continue
            peer = f.addr1 if from_sta else f.addr2
            if f.subtype == 13:
                if f.protected and peer == cur:
                    prot_actions.append(f)
                if f.name == "ft_request" and from_sta:
                    tgt = _ft_target(f)
                    if tgt:
                        start(tgt, "ft_ds", f.ts).frames.append(f)
                    continue
                if pend is not None and pend.kind == "ft_ds" and peer == cur:
                    pend.frames.append(f)
                    if f.name == "ft_response" and to_sta:
                        try:
                            st = parse_ft_action(f.body).status
                        except ActionError:
                            st = None
                        if st:
                            f.status = st
                            close(pend, False, f)
                continue
            if from_sta and f.subtype == 11:
                if pend is None or pend.dst != peer:
                    start(peer, "ft_air" if f.auth_alg == 2 else "full", f.ts)
                pend.frames.append(f)
                continue
            if from_sta and f.subtype in (0, 2):
                has_fte = ft.EID_FTE in f.ies
                if pend is None or pend.dst != peer:
                    if has_fte:
                        # FT over the DS behind PMF: the request went out as a
                        # protected Action frame to the current AP
                        pa = [a for a in prot_actions if a.ts > last_done and cur in (a.addr1, a.addr2)]
                        first = next((i for i, a in enumerate(pa) if a.addr2 == sta), None)
                        pa = pa[first:] if first is not None else []
                        h = start(peer, "ft_ds", pa[0].ts if pa else f.ts)
                        h.frames.extend(pa)
                    else:
                        start(peer, "full", f.ts)
                pend.frames.append(f)
                continue
            if pend is None or peer != pend.dst:
                continue
            pend.frames.append(f)
            if f.subtype == 11 and to_sta and f.status not in (0, None):
                close(pend, False, f)
            elif f.subtype in (1, 3) and to_sta:
                if f.status != 0:
                    close(pend, False, f)
                else:
                    pend.t_assoc = f.ts
                    if pend.kind in ("ft_air", "ft_ds"):
                        pend.t_keys = f.ts
                        close(pend, True, f)
            elif f.subtype in (10, 12):
                close(pend, False, f)
            continue
        if f.is_eapol and pend is not None and pend.dst in (f.addr1, f.addr2) and sta in (f.addr1, f.addr2):
            pend.frames.append(f)
            try:
                e = eapol.parse_eapol(f.payload)
                if e.ptype == eapol.EAPOL_KEY:
                    k = eapol.parse_key(e)
                    km = analyze.KeyMsg(f, e.raw, k, k.message())
                    pend.keys.append(km)
                    if km.label == "M4" and f.addr2 == sta and pend.t_assoc is not None:
                        pend.t_keys = f.ts
                        close(pend, True, f)
            except eapol.EapolError:
                pass
    if pend is not None:
        out.append(pend)
    return out


def roams(handoffs: List[Handoff]) -> List[Handoff]:
    """Transitions from one AP to another (not the initial association)."""
    return [h for h in handoffs if not h.initial]


# ------------------------------------------------------ key verification
@dataclass
class FtCheck:
    kind: str
    pmkr0name: Optional[bool] = None   # derived PMKR0Name == PMKID in the STA's RSNE
    pmkr1name: Optional[bool] = None   # derived PMKR1Name == PMKID in (Re)Assoc / M2 RSNE
    mic_req: Optional[bool] = None     # FTE MIC of the Reassociation Request (seq 5)
    mic_resp: Optional[bool] = None    # FTE MIC of the Reassociation Response (seq 6)
    eapol_mics: List[bool] = field(default_factory=list)   # initial association: M2/M3/M4
    data_decrypts: Optional[bool] = None                   # first data frame under derived TK
    probe_seen: Optional[bool] = None
    ds_action_decrypted: Optional[bool] = None             # protected FT Action frames
    keys: Optional[ft.FtKeys] = None

    @property
    def all_ok(self) -> bool:
        vals = [self.pmkr1name, self.data_decrypts]
        if self.kind == "initial":
            vals += [all(self.eapol_mics) and len(self.eapol_mics) == 3]
        else:
            vals += [self.pmkr0name, self.mic_req, self.mic_resp]
        if self.ds_action_decrypted is not None:
            vals.append(self.ds_action_decrypted)
        return all(v is True for v in vals)


def _check_data(h: Handoff, tk: bytes, chk: FtCheck) -> None:
    if h.data_frame is None:
        return
    pt = ccmp.decrypt(h.data_frame, tk)
    chk.data_decrypts = pt is not None
    chk.probe_seen = pt is not None and PROBE_PAYLOAD in pt


def _decrypted(f: Frame, tk: Optional[bytes]) -> Optional[Frame]:
    if not f.protected:
        return f
    if tk is None:
        return None
    pt = ccmp.decrypt(f, tk)
    if pt is None:
        return None
    g = dot11.parse_frame(f.hdr[:1] + bytes([f.hdr[1] & ~0x40 & 0xFF]) + f.hdr[2:] + pt, f.index, f.ts)
    return g


def verify_initial_ft(h: Handoff, xxkey: bytes, ssid: bytes) -> FtCheck:
    """Initial mobility-domain association: FT key hierarchy feeds the
    4-way handshake (MDE+FTE in the Association Response, PMKR1Name in M2)."""
    chk = FtCheck("initial")
    resp = next((f for f in h.frames if f.subtype in (1, 3) and f.addr1 == h.sta), None)
    m1 = next((k for k in h.keys if k.label == "M1"), None)
    m2 = next((k for k in h.keys if k.label == "M2"), None)
    if resp is None or m1 is None or m2 is None:
        return chk
    el = ft.frame_elements(resp)
    fte, mde = el.fte_parsed, el.mde_parsed
    if fte is None or mde is None:
        return chk
    keys = ft.derive(xxkey, ssid, mde.mdid, fte.r0kh_id, fte.r1kh_id, h.sta, h.dst,
                     m2.key.nonce, m1.key.nonce)
    chk.keys = keys
    m2_el = ft.elements_from(dot11.parse_ie_list(m2.key.key_data))
    chk.pmkr1name = m2_el.pmkid == keys.pmk_r1_name
    chk.eapol_mics = [ft.verify_eapol_mic(keys.kck, k.pdu, k.key) for k in h.keys
                      if k.label in ("M2", "M3", "M4")]
    _check_data(h, keys.tk, chk)
    return chk


def verify_ft(h: Handoff, xxkey: bytes, ssid: bytes, tk_prev: Optional[bytes] = None) -> FtCheck:
    """FT roam: PMKR0Name/PMKR1Name in the RSNEs, both FTE MICs, and the
    first data frame under the PTK derived from the captured nonces."""
    chk = FtCheck(h.kind)
    if h.kind == "ft_air":
        req = next((f for f in h.frames if f.subtype == 11 and f.addr2 == h.sta), None)
        resp = next((f for f in h.frames if f.subtype == 11 and f.addr1 == h.sta), None)
    else:
        acts = [_decrypted(f, tk_prev) for f in h.frames if f.subtype == 13]
        if any(f.protected for f in h.frames if f.subtype == 13):
            chk.ds_action_decrypted = all(a is not None for a in acts) and bool(acts)
        acts = [a for a in acts if a is not None]
        req = next((a for a in acts if a.name == "ft_request"), None)
        resp = next((a for a in acts if a.name == "ft_response"), None)
    rreq = next((f for f in h.frames if f.subtype in (0, 2) and f.addr2 == h.sta), None)
    rresp = next((f for f in h.frames if f.subtype in (1, 3) and f.addr1 == h.sta), None)
    if None in (req, resp, rreq, rresp):
        return chk
    el_req, el_resp = ft.frame_elements(req), ft.frame_elements(resp)
    el_rreq, el_rresp = ft.frame_elements(rreq), ft.frame_elements(rresp)
    fte = el_resp.fte_parsed
    mde = el_resp.mde_parsed
    keys = ft.derive(xxkey, ssid, mde.mdid, fte.r0kh_id, fte.r1kh_id, h.sta, h.dst,
                     fte.snonce, fte.anonce)
    chk.keys = keys
    chk.pmkr0name = el_req.pmkid == keys.pmk_r0_name
    chk.pmkr1name = el_rreq.pmkid == keys.pmk_r1_name
    chk.mic_req = ft.verify_fte_mic(keys.kck, h.sta, h.dst, ft.SEQ_REASSOC_REQ, el_rreq)
    chk.mic_resp = ft.verify_fte_mic(keys.kck, h.sta, h.dst, ft.SEQ_REASSOC_RESP, el_rresp)
    _check_data(h, keys.tk, chk)
    return chk


def verify_chain(handoffs: List[Handoff], xxkey: bytes, ssid: bytes) -> List[Optional[FtCheck]]:
    """Verify every successful FT handoff of a session in order, carrying
    the TK of the current association forward (needed to decrypt
    PMF-protected FT Action frames).  None for non-FT handoffs."""
    out: List[Optional[FtCheck]] = []
    tk: Optional[bytes] = None
    for h in handoffs:
        c: Optional[FtCheck] = None
        if h.ok and h.initial and any(ft.EID_MDE in f.ies for f in h.frames if f.subtype in (1, 3)):
            c = verify_initial_ft(h, xxkey, ssid)
        elif h.ok and h.kind in ("ft_air", "ft_ds"):
            c = verify_ft(h, xxkey, ssid, tk)
        tk = c.keys.tk if c is not None and c.keys is not None else None
        out.append(c)
    return out


XXKEY_RE = re.compile(r"FT: XXKey - hexdump\(len=32\): ([0-9a-f ]+)")


def xxkey_from_log(path) -> Optional[bytes]:
    """XXKey as logged by `wpa_supplicant -d -K` (lab runs only)."""
    try:
        txt = Path(path).read_text(errors="replace")
    except FileNotFoundError:
        return None
    m = XXKEY_RE.search(txt)
    return bytes.fromhex(m.group(1).replace(" ", "")) if m else None


def load(path, sta: str) -> List[Handoff]:
    return find_handoffs(dot11.load(path), sta)


def summary(handoffs: List[Handoff]) -> Dict:
    return {"handoffs": len(handoffs), "roams": len(roams(handoffs)),
            "ok": sum(h.ok for h in roams(handoffs)),
            "kinds": sorted({h.kind for h in roams(handoffs)})}
