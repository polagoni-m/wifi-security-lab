"""Minimal classic-pcap reader/writer.

Only the classic libpcap format is handled (magic a1b2c3d4 / a1b23c4d in
either byte order).  That is what tcpdump -w produces, and it keeps the
fixture files small and easy to inspect with xxd.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator, List

LINKTYPE_IEEE802_11 = 105
LINKTYPE_IEEE802_11_RADIOTAP = 127

_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


class PcapError(ValueError):
    pass


@dataclass
class Record:
    ts: float          # seconds since epoch
    data: bytes        # captured bytes (may be truncated, see orig_len)
    orig_len: int


@dataclass
class Pcap:
    linktype: int
    snaplen: int
    records: List[Record]


def read(path_or_file) -> Pcap:
    if isinstance(path_or_file, (str, bytes)) or hasattr(path_or_file, "__fspath__"):
        with open(path_or_file, "rb") as f:
            return _read(f)
    return _read(path_or_file)


def _read(f: BinaryIO) -> Pcap:
    hdr = f.read(24)
    if len(hdr) < 24:
        raise PcapError("short global header")
    magic = hdr[:4]
    if magic not in _MAGICS:
        raise PcapError(f"bad magic {magic.hex()} (pcapng is not supported)")
    endian, tick = _MAGICS[magic]
    _vmaj, _vmin, _tz, _sig, snaplen, linktype = struct.unpack(endian + "HHiIII", hdr[4:])
    recs: List[Record] = []
    rh = struct.Struct(endian + "IIII")
    while True:
        h = f.read(16)
        if not h:
            break
        if len(h) < 16:
            raise PcapError("truncated record header")
        sec, frac, incl, orig = rh.unpack(h)
        data = f.read(incl)
        if len(data) < incl:
            raise PcapError("truncated record body")
        recs.append(Record(sec + frac * tick, data, orig))
    return Pcap(linktype & 0x0FFFFFFF, snaplen, recs)


def iter_records(path) -> Iterator[Record]:
    yield from read(path).records


def write(path, linktype: int, records: List[Record], snaplen: int = 65535) -> None:
    """Write a little-endian microsecond pcap (used to cut fixtures)."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
        for r in records:
            sec = int(r.ts)
            usec = int(round((r.ts - sec) * 1e6))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(r.data), r.orig_len))
            f.write(r.data)
