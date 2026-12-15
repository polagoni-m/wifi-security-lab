import io
import struct

import pytest

from wlab import pcap, radiotap

from .frames import radiotap as rt_hdr


def test_pcap_roundtrip(tmp_path):
    recs = [pcap.Record(1700000000.25, b"\x01\x02\x03", 3),
            pcap.Record(1700000001.000001, b"\xff" * 10, 20)]
    p = tmp_path / "x.pcap"
    pcap.write(p, pcap.LINKTYPE_IEEE802_11_RADIOTAP, recs)
    back = pcap.read(p)
    assert back.linktype == 127
    assert [r.data for r in back.records] == [r.data for r in recs]
    assert back.records[1].orig_len == 20
    assert back.records[0].ts == pytest.approx(1700000000.25, abs=1e-6)
    assert back.records[1].ts == pytest.approx(1700000001.000001, abs=1e-6)


def test_pcap_big_endian_nanosecond():
    hdr = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 105)
    rec = struct.pack(">IIII", 10, 500_000_000, 2, 2) + b"\xab\xcd"
    p = pcap.read(io.BytesIO(hdr + rec))
    assert p.linktype == 105
    assert p.records[0].ts == pytest.approx(10.5)
    assert p.records[0].data == b"\xab\xcd"


def test_pcap_rejects_pcapng_and_truncation():
    with pytest.raises(pcap.PcapError):
        pcap.read(io.BytesIO(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20))
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    with pytest.raises(pcap.PcapError):
        pcap.read(io.BytesIO(hdr + struct.pack("<IIII", 0, 0, 50, 50) + b"\x00" * 10))


def test_radiotap_alignment_and_flags():
    h = rt_hdr(flags=radiotap.F_FCS, freq=2437, tsft=True)
    r = radiotap.parse(h + b"payload")
    assert r.length == len(h)
    assert r.has_fcs
    assert r.freq_mhz == 2437


def test_radiotap_without_tsft_pads_channel():
    # flags (1 byte at offset 8) forces 1 pad byte before the 2-aligned channel
    h = rt_hdr(flags=0, freq=5180, tsft=False)
    r = radiotap.parse(h)
    assert r.freq_mhz == 5180 and not r.has_fcs


def test_radiotap_extended_bitmap():
    # two presence words; second word is skipped, flags still decoded
    present0 = (1 << 1) | (1 << 31)
    present1 = 0
    body = bytes([0x10])
    h = struct.pack("<BBHII", 0, 0, 12 + len(body), present0, present1) + body
    r = radiotap.parse(h)
    assert r.has_fcs and r.length == 13


def test_radiotap_errors():
    with pytest.raises(radiotap.RadiotapError):
        radiotap.parse(b"\x00\x00")
    with pytest.raises(radiotap.RadiotapError):
        radiotap.parse(struct.pack("<BBHI", 1, 0, 8, 0))
    with pytest.raises(radiotap.RadiotapError):
        radiotap.parse(struct.pack("<BBHI", 0, 0, 64, 0))
