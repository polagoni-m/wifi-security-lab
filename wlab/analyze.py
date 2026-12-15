"""Turn a list of 802.11 frames into handshake facts: EAPOL-Key message
sequence, SAE exchange, EAP conversation, timings and frame counts."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import dot11, eapol
from .dot11 import Frame


@dataclass
class KeyMsg:
    frame: Frame
    pdu: bytes
    key: eapol.EapolKey
    label: str

    @property
    def ts(self) -> float:
        return self.frame.ts


@dataclass
class EapMsg:
    frame: Frame
    eapol: eapol.Eapol
    eap: Optional[eapol.Eap]

    @property
    def ts(self) -> float:
        return self.frame.ts


@dataclass
class SaeMsg:
    frame: Frame
    sae: eapol.SaeAuth

    @property
    def ts(self) -> float:
        return self.frame.ts


@dataclass
class Capture:
    frames: List[Frame]
    ap: Optional[str] = None
    ssid: Optional[str] = None
    beacon_rsn: Optional[dot11.RSNInfo] = None
    keys: List[KeyMsg] = field(default_factory=list)
    eaps: List[EapMsg] = field(default_factory=list)
    saes: List[SaeMsg] = field(default_factory=list)
    auths: List[Frame] = field(default_factory=list)
    assoc: List[Frame] = field(default_factory=list)
    deauths: List[Frame] = field(default_factory=list)

    # ------------------------------------------------------------------
    def counts(self) -> Dict[str, int]:
        c: Counter = Counter()
        for f in self.frames:
            if f.ftype == dot11.T_DATA and f.protected:
                c["data_protected"] += 1
            elif f.name == "eapol":
                c["eapol"] += 1
            else:
                c[f.name] += 1
        c["eapol_key"] = len(self.keys)
        c["eap"] = sum(1 for e in self.eaps if e.eap is not None)
        c["total"] = len(self.frames)
        return dict(sorted(c.items()))

    def key_labels(self, sta: Optional[str] = None) -> List[str]:
        return [k.label for k in self.keys if sta is None or sta in (k.frame.addr1, k.frame.addr2)]

    def first(self, label: str) -> Optional[KeyMsg]:
        return next((k for k in self.keys if k.label == label), None)

    def last(self, label: str) -> Optional[KeyMsg]:
        return next((k for k in reversed(self.keys) if k.label == label), None)

    def eap_codes(self) -> List[str]:
        out = []
        for e in self.eaps:
            if e.eap is None:
                out.append(e.eapol.type_name)
            else:
                t = f"/{e.eap.type_name}" if e.eap.type_name else ""
                out.append(e.eap.code_name + t)
        return out

    def fourway_complete(self) -> bool:
        """M1, M2, M3, M4 appear as a contiguous subsequence."""
        labels = self.key_labels()
        for i in range(len(labels) - 3):
            if labels[i:i + 4] == ["M1", "M2", "M3", "M4"]:
                return True
        return False

    def timings_ms(self) -> Dict[str, Optional[float]]:
        """Handshake durations from capture timestamps (milliseconds)."""
        def ms(a, b):
            return None if a is None or b is None else round((b - a) * 1000.0, 3)

        t: Dict[str, Optional[float]] = {}
        m1 = self._last_complete_m1()
        m4 = None
        if m1 is not None:
            m4 = next((k for k in self.keys if k.label == "M4" and k.ts >= m1.ts), None)
        t["fourway_ms"] = ms(m1.ts if m1 else None, m4.ts if m4 else None)
        t["sae_ms"] = self._sae_ms()
        succ = next((e for e in self.eaps if e.eap and e.eap.code == 3), None)
        start = self.eaps[0] if self.eaps else None
        t["eap_ms"] = ms(start.ts if start else None, succ.ts if succ else None)
        first_auth = self.auths[0] if self.auths else None
        t["auth_to_m4_ms"] = ms(first_auth.ts if first_auth else None, m4.ts if m4 else None)
        return t

    def reject_ms(self) -> Optional[float]:
        """First Auth/SAE-commit -> first frame that ends the attempt:
        EAP-Failure, a non-zero-status SAE frame from the AP, or a deauth
        from the AP.  None if no such frame follows."""
        if not self.auths:
            return None
        t0 = self.auths[0].ts
        ends = [e.ts for e in self.eaps if e.eap and e.eap.code == 4]
        ends += [s.ts for s in self.saes if s.sae.status not in (0, 126) and s.frame.addr2 == self.ap]
        ends += [f.ts for f in self.deauths if f.addr2 == self.ap and f.ts > t0]
        ends = [t for t in ends if t >= t0]
        return round((min(ends) - t0) * 1000.0, 3) if ends else None

    def sae_exchange_ok(self) -> bool:
        return self._sae_ms() is not None

    def _sae_ms(self) -> Optional[float]:
        """First SAE commit -> the confirm that completes a successful
        exchange (both peers sent a status-0 confirm)."""
        if not self.saes:
            return None
        t0 = self.saes[0].ts
        senders = set()
        for s in self.saes:
            if s.sae.seq == 2 and s.sae.status == 0:
                senders.add(s.frame.addr2)
                if len(senders) == 2:
                    return round((s.ts - t0) * 1000.0, 3)
            elif s.sae.seq == 1:
                t0 = s.ts if not senders and s is self.saes[0] else t0
        return None

    def _last_complete_m1(self) -> Optional[KeyMsg]:
        labels = self.key_labels()
        for i in range(len(labels) - 3):
            if labels[i:i + 4] == ["M1", "M2", "M3", "M4"]:
                return self.keys[i]
        return None


def dedupe_retries(frames: List[Frame]) -> List[Frame]:
    """Drop MAC-layer retransmissions (Retry bit set and the same
    transmitter/sequence number already seen)."""
    seen = set()
    out = []
    for f in frames:
        key = (f.addr2, f.seq, f.ftype, f.subtype)
        if f.seq is not None and f.retry and key in seen:
            continue
        if f.seq is not None:
            seen.add(key)
        out.append(f)
    return out


def analyze(frames: List[Frame], ap: Optional[str] = None) -> Capture:
    frames = dedupe_retries(frames)
    cap = Capture(frames=frames, ap=ap)
    for f in frames:
        if f.name in ("beacon", "probe_resp"):
            if cap.ap is None:
                cap.ap = f.addr2
            if f.addr2 == cap.ap:
                cap.ssid = cap.ssid or f.ssid
                if f.name == "beacon" and f.rsn is not None and cap.beacon_rsn is None:
                    cap.beacon_rsn = f.rsn
    for f in frames:
        if f.ftype == dot11.T_MGMT:
            if f.subtype == 11:
                cap.auths.append(f)
                if f.auth_alg == 3:
                    try:
                        cap.saes.append(SaeMsg(f, eapol.parse_sae(f.body)))
                    except eapol.EapolError:
                        pass
            elif f.subtype in (0, 1, 2, 3):
                cap.assoc.append(f)
            elif f.subtype in (10, 12):
                cap.deauths.append(f)
        elif f.is_eapol:
            try:
                e = eapol.parse_eapol(f.payload)
            except eapol.EapolError:
                continue
            if e.ptype == eapol.EAPOL_KEY:
                try:
                    k = eapol.parse_key(e)
                except eapol.EapolError:
                    continue
                cap.keys.append(KeyMsg(f, e.raw, k, k.message()))
            elif e.ptype == eapol.EAPOL_EAP:
                try:
                    cap.eaps.append(EapMsg(f, e, eapol.parse_eap(e)))
                except eapol.EapolError:
                    pass
            else:
                cap.eaps.append(EapMsg(f, e, None))
    return cap


def load(path, ap: Optional[str] = None) -> Capture:
    return analyze(dot11.load(path), ap)
