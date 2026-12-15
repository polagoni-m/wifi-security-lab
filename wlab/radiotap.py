"""Radiotap header walker.

Radiotap fields are naturally aligned relative to the start of the
header, and the presence bitmap may be extended (bit 31).  Only the
fields up to RX flags are decoded; everything after is skipped using the
header length, which is always authoritative.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

# bit -> (size, alignment, name)
_FIELDS = {
    0: (8, 8, "tsft"),
    1: (1, 1, "flags"),
    2: (1, 1, "rate"),
    3: (4, 2, "channel"),
    4: (2, 1, "fhss"),
    5: (1, 1, "dbm_signal"),
    6: (1, 1, "dbm_noise"),
    7: (2, 2, "lock_quality"),
    8: (2, 2, "tx_attenuation"),
    9: (2, 2, "db_tx_attenuation"),
    10: (1, 1, "dbm_tx_power"),
    11: (1, 1, "antenna"),
    12: (1, 1, "db_signal"),
    13: (1, 1, "db_noise"),
    14: (2, 2, "rx_flags"),
}

F_FCS = 0x10       # frame includes FCS
F_BADFCS = 0x40


class RadiotapError(ValueError):
    pass


@dataclass
class Radiotap:
    length: int
    flags: int = 0
    freq_mhz: Optional[int] = None
    dbm_signal: Optional[int] = None
    rate_500k: Optional[int] = None

    @property
    def has_fcs(self) -> bool:
        return bool(self.flags & F_FCS)


def parse(buf: bytes) -> Radiotap:
    if len(buf) < 8:
        raise RadiotapError("short radiotap header")
    version, _pad, length = struct.unpack_from("<BBH", buf, 0)
    if version != 0:
        raise RadiotapError(f"radiotap version {version}")
    if length > len(buf):
        raise RadiotapError("radiotap length beyond buffer")
    presents = []
    off = 4
    while True:
        (p,) = struct.unpack_from("<I", buf, off)
        presents.append(p)
        off += 4
        if not p & 0x80000000:
            break
        if off + 4 > length:
            raise RadiotapError("runaway presence bitmap")
    rt = Radiotap(length=length)
    first = presents[0]
    for bit in range(15):
        if not first & (1 << bit):
            continue
        size, align, name = _FIELDS[bit]
        off = (off + align - 1) & ~(align - 1)
        if off + size > length:
            raise RadiotapError(f"field {name} overruns header")
        if name == "flags":
            rt.flags = buf[off]
        elif name == "rate":
            rt.rate_500k = buf[off]
        elif name == "channel":
            rt.freq_mhz = struct.unpack_from("<H", buf, off)[0]
        elif name == "dbm_signal":
            rt.dbm_signal = struct.unpack_from("<b", buf, off)[0]
        off += size
    return rt
