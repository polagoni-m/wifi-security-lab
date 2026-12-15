#!/usr/bin/env python3
"""Cut small parser fixtures out of full hwsim captures.

Kept: the first two beacons of the AP, all authentication / (re)association
/ deauth / disassoc frames, and EAPOL frames.  Dropped: probes, ACKs,
encrypted data, and every EAP-TLS fragment that carries TLS records
(those contain the test certificates; certificates are never committed).

    python3 scripts/make_fixtures.py run/lab fixtures
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wlab import dot11, eapol, pcap, radiotap  # noqa: E402

CASES = ["wpa2_psk", "psk_wrong", "wpa3_sae", "wpa3_sae_h2e", "sae_wrong",
         "wpa2_ent_tls", "wpa3_ent_tls", "tls_revoked", "radius_down",
         "pmf_required_sta_no_pmf"]

DER_SEQ = b"\x30\x82"


def keep(rec: pcap.Record, beacons: list) -> bool:
    rt = radiotap.parse(rec.data)
    try:
        f = dot11.parse_frame(rec.data[rt.length:], has_fcs=rt.has_fcs)
    except dot11.Dot11Error:
        return False
    if f.name == "beacon":
        if len(beacons) < 2:
            beacons.append(f)
            return True
        return False
    if f.ftype == dot11.T_MGMT and f.subtype in (0, 1, 2, 3, 10, 11, 12):
        return True
    if f.is_eapol:
        e = eapol.parse_eapol(f.payload)
        if e.ptype == eapol.EAPOL_EAP:
            p = eapol.parse_eap(e)
            if p.etype == 13 and p.tls_payload_len > 0:
                return False
        if DER_SEQ in f.payload and e.ptype != eapol.EAPOL_KEY:
            raise SystemExit("refusing: possible DER object in kept EAP frame")
        return True
    return False


def main(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for c in CASES:
        p = src / c / "00" / "capture.pcap"
        cap = pcap.read(p)
        beacons: list = []
        recs = [r for r in cap.records if keep(r, beacons)]
        out = dst / f"{c}.pcap"
        pcap.write(out, cap.linktype, recs)
        print(f"{out}: {len(recs)} frames, {out.stat().st_size} bytes")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
