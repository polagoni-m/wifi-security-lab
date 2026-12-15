"""EAPOL (802.1X-2004/2010), EAPOL-Key (802.11 RSN descriptor), EAP and
SAE authentication-body decoders."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

EAPOL_EAP, EAPOL_START, EAPOL_LOGOFF, EAPOL_KEY = 0, 1, 2, 3
EAPOL_TYPES = {0: "EAP-Packet", 1: "EAPOL-Start", 2: "EAPOL-Logoff", 3: "EAPOL-Key"}

# Key Information bits (IEEE 802.11-2020 12.7.2)
KI_VERSION_MASK = 0x0007
KI_PAIRWISE = 0x0008
KI_INSTALL = 0x0040
KI_ACK = 0x0080
KI_MIC = 0x0100
KI_SECURE = 0x0200
KI_ERROR = 0x0400
KI_REQUEST = 0x0800
KI_ENC_KEY_DATA = 0x1000

EAP_CODES = {1: "Request", 2: "Response", 3: "Success", 4: "Failure"}
EAP_TYPES = {1: "Identity", 3: "NAK", 4: "MD5", 13: "TLS", 21: "TTLS", 25: "PEAP", 26: "MSCHAPv2"}

TLS_FLAG_L, TLS_FLAG_M, TLS_FLAG_S = 0x80, 0x40, 0x20

ZERO32 = bytes(32)


class EapolError(ValueError):
    pass


@dataclass
class Eapol:
    version: int
    ptype: int
    length: int
    body: bytes
    raw: bytes                       # the whole EAPOL PDU (for MIC checks)

    @property
    def type_name(self) -> str:
        return EAPOL_TYPES.get(self.ptype, f"type{self.ptype}")


@dataclass
class EapolKey:
    descriptor: int
    key_info: int
    key_length: int
    replay_counter: int
    nonce: bytes
    iv: bytes
    rsc: bytes
    mic: bytes
    key_data: bytes
    mic_offset: int                  # offset of MIC inside the EAPOL PDU

    @property
    def version(self) -> int:
        return self.key_info & KI_VERSION_MASK

    def has(self, bit: int) -> bool:
        return bool(self.key_info & bit)

    @property
    def pairwise(self) -> bool:
        return self.has(KI_PAIRWISE)

    @property
    def mic_present(self) -> bool:
        """MIC bit set *and* a non-zero MIC field."""
        return self.has(KI_MIC) and any(self.mic)

    @property
    def nonce_zero(self) -> bool:
        return self.nonce == ZERO32

    def message(self) -> str:
        """Classify as M1..M4 of the 4-way handshake or G1/G2 of the group
        key handshake, from the Key Information bits alone."""
        ack, mic, sec, inst = (self.has(KI_ACK), self.has(KI_MIC),
                               self.has(KI_SECURE), self.has(KI_INSTALL))
        if self.pairwise:
            if ack and not mic:
                return "M1"
            if ack and mic and inst:
                return "M3"
            if not ack and mic and not sec:
                return "M2"
            if not ack and mic and sec:
                # M2 of a rekey has Secure set too; it carries a non-zero
                # SNonce and RSN IE, M4 carries neither.
                return "M2" if (not self.nonce_zero and self.key_data) else "M4"
            return "?"
        if ack and mic:
            return "G1"
        if not ack and mic:
            return "G2"
        return "?"


@dataclass
class Eap:
    code: int
    ident: int
    length: int
    etype: Optional[int]
    data: bytes

    @property
    def code_name(self) -> str:
        return EAP_CODES.get(self.code, f"code{self.code}")

    @property
    def type_name(self) -> Optional[str]:
        if self.etype is None:
            return None
        return EAP_TYPES.get(self.etype, f"type{self.etype}")

    @property
    def identity(self) -> Optional[str]:
        if self.etype == 1:
            return self.data.decode("utf-8", "replace")
        return None

    @property
    def tls_flags(self) -> Optional[int]:
        if self.etype == 13 and self.data:
            return self.data[0]
        return None

    @property
    def tls_payload_len(self) -> int:
        if self.etype != 13 or not self.data:
            return 0
        hdr = 1 + (4 if self.data[0] & TLS_FLAG_L else 0)
        return max(0, len(self.data) - hdr)


@dataclass
class SaeAuth:
    seq: int                      # 1 = commit, 2 = confirm
    status: int
    group: Optional[int] = None
    scalar: bytes = b""
    element: bytes = b""
    send_confirm: Optional[int] = None
    confirm: bytes = b""
    extra: bytes = b""


# ECC groups: prime length in bytes
SAE_GROUP_PRIME_LEN = {19: 32, 20: 48, 21: 66}


def parse_eapol(pdu: bytes) -> Eapol:
    if len(pdu) < 4:
        raise EapolError("short EAPOL header")
    ver, ptype, ln = struct.unpack_from(">BBH", pdu, 0)
    if 4 + ln > len(pdu):
        raise EapolError(f"EAPOL length {ln} beyond PDU ({len(pdu) - 4})")
    return Eapol(ver, ptype, ln, pdu[4:4 + ln], pdu[:4 + ln])


def parse_key(e: Eapol, mic_len: Optional[int] = None) -> EapolKey:
    """Decode an EAPOL-Key body.  The MIC length depends on the AKM
    (16 for PSK/SAE/802.1X, 24 for Suite-B-192); if not given it is
    inferred from the Key Data Length field being consistent."""
    if e.ptype != EAPOL_KEY:
        raise EapolError("not an EAPOL-Key frame")
    b = e.body
    if len(b) < 95:
        raise EapolError("short EAPOL-Key body")
    desc, ki, klen = struct.unpack_from(">BHH", b, 0)
    rc = struct.unpack_from(">Q", b, 5)[0]
    nonce = b[13:45]
    iv = b[45:61]
    rsc = b[61:69]
    # 69..77 reserved / Key ID
    cands = [mic_len] if mic_len is not None else [16, 24, 32]
    for ml in cands:
        if 77 + ml + 2 > len(b):
            continue
        (kdl,) = struct.unpack_from(">H", b, 77 + ml)
        if 77 + ml + 2 + kdl == len(b):
            return EapolKey(desc, ki, klen, rc, nonce, iv, rsc,
                            b[77:77 + ml], b[79 + ml:79 + ml + kdl], 4 + 77)
    raise EapolError("cannot determine MIC length / inconsistent key data length")


def parse_eap(e: Eapol) -> Eap:
    if e.ptype != EAPOL_EAP:
        raise EapolError("not an EAP packet")
    b = e.body
    if len(b) < 4:
        raise EapolError("short EAP header")
    code, ident, ln = struct.unpack_from(">BBH", b, 0)
    if ln > len(b) or ln < 4:
        raise EapolError("bad EAP length")
    etype = b[4] if code in (1, 2) and ln > 4 else None
    data = b[5:ln] if etype is not None else b[4:ln]
    return Eap(code, ident, ln, etype, data)


def parse_sae(body: bytes) -> SaeAuth:
    """Decode an 802.11 Authentication frame body with algorithm 3 (SAE).
    Commit: group | [anti-clogging token] | scalar | element
    Confirm: send-confirm | confirm (32 bytes for group 19)."""
    if len(body) < 6:
        raise EapolError("short auth body")
    alg, seq, status = struct.unpack_from("<HHH", body, 0)
    if alg != 3:
        raise EapolError("not SAE")
    s = SaeAuth(seq, status)
    rest = body[6:]
    if seq == 1:
        if status not in (0, 126) or len(rest) < 2:   # 126 = SAE hash-to-element
            if len(rest) >= 2:
                s.group = struct.unpack_from("<H", rest, 0)[0]
            return s
        (s.group,) = struct.unpack_from("<H", rest, 0)
        plen = SAE_GROUP_PRIME_LEN.get(s.group)
        if plen is None:
            return s
        need = plen * 3                       # scalar + element (x, y)
        fields = rest[2:]
        if len(fields) < need:
            return s
        # No anti-clogging token is expected on hwsim (no flooding), so the
        # scalar/element start right after the group; anything after them
        # (e.g. a Rejected Groups element with H2E) is kept as `extra`.
        s.scalar = fields[:plen]
        s.element = fields[plen:need]
        s.extra = fields[need:]
    elif seq == 2 and len(rest) >= 2:
        (s.send_confirm,) = struct.unpack_from("<H", rest, 0)
        s.confirm = rest[2:]
    return s
