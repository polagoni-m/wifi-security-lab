#!/usr/bin/env python3
"""Cut small roaming fixtures out of full hwsim captures (session 00).

Kept, up to the end of the second roam: two beacons per AP, the STA's
authentication / (re)association / deauth / disassoc / Action frames,
EAPOL frames (minus every EAP-TLS fragment that carries TLS records, as
in make_fixtures.py), and for each handoff the first protected data frame
from the STA through the new AP (used to check the derived TK).

Also writes fixtures/roaming/keys.json: addresses, the XXKey of the FT-SAE
and FT-EAP sessions (throwaway lab keys, from `wpa_supplicant -K`), and a
known-answer set from hostapd's FT debug log.

    python3 scripts/make_roam_fixtures.py run/roam fixtures/roaming
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from wlab import dot11, eapol, pcap, radiotap, roam  # noqa: E402

CASES = ["ft_psk_air", "ft_psk_ds", "ft_sae_air", "ft_sae_ds", "ft_eap_air", "ft_eap_ds",
         "full_psk", "full_sae", "full_eap", "ft_psk_btm", "ft_md_mismatch",
         "ft_rrkey_mismatch", "ft_disabled_target"]
DER_SEQ = b"\x30\x82"
KAT_FIELDS = ["XXKey", "PMK-R0", "PMKR0Name", "R1KH-ID", "PMK-R1", "PMKR1Name", "SNonce", "ANonce",
              "PTK", "PTKName"]


def kat_from_hostapd_log(path: Path) -> dict:
    """First 'FT: Derive PMK-R0' block of the hostapd -K log."""
    txt = path.read_text(errors="replace")
    i = txt.index("FT: Derive PMK-R0 using KDF-SHA256")
    out = {}
    for line in txt[i:].splitlines():
        m = re.search(r"FT: ([A-Za-z0-9-]+) - hexdump\(len=\d+\): ([0-9a-f ]+)$", line)
        if m and m.group(1) in KAT_FIELDS and m.group(1) not in out:
            out[m.group(1)] = m.group(2).replace(" ", "")
        if "FT: PTKName" in line:
            break
    return out


def main(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    meta = {}
    for c in CASES:
        d = src / c / "00"
        res = json.loads((d / "result.json").read_text())
        sta = res["sta_mac"]
        cap = pcap.read(d / "capture.pcap")
        frames = dot11.frames_from_records(cap.records, cap.linktype)
        hs = roam.find_handoffs(frames, sta)
        end = hs[3].t_start if len(hs) > 3 else float("inf")
        data_ts = {h.data_frame.ts for h in hs if h.data_frame is not None}
        beacons: dict = {}
        keep = []
        for r in cap.records:
            if r.ts >= end:
                break
            try:
                rt = radiotap.parse(r.data)
                f = dot11.parse_frame(r.data[rt.length:], has_fcs=rt.has_fcs)
            except (radiotap.RadiotapError, dot11.Dot11Error):
                continue
            if f.name == "beacon":
                if beacons.get(f.addr2, 0) < 2:
                    beacons[f.addr2] = beacons.get(f.addr2, 0) + 1
                    keep.append(r)
                continue
            if sta not in (f.addr1, f.addr2):
                continue
            if f.ftype == dot11.T_MGMT and f.subtype in (0, 1, 2, 3, 10, 11, 12, 13):
                keep.append(r)
            elif f.is_eapol:
                e = eapol.parse_eapol(f.payload)
                if e.ptype == eapol.EAPOL_EAP:
                    p = eapol.parse_eap(e)
                    if p.etype == 13 and p.tls_payload_len > 0:
                        continue
                    if DER_SEQ in f.payload:
                        raise SystemExit("refusing: possible DER object in kept EAP frame")
                keep.append(r)
            elif f.ftype == dot11.T_DATA and f.protected and r.ts in data_ts and f.addr2 == sta:
                keep.append(r)
        out = dst / f"{c}.pcap"
        pcap.write(out, cap.linktype, keep)
        m = {"sta": sta, "ap1": res["ap1"], "ap2": res["ap2"]}
        if not c.startswith(("ft_psk", "full", "ft_md", "ft_rr", "ft_dis")):
            m["xxkey"] = roam.xxkey_from_log(d / "wpa_supplicant.log").hex()
        meta[c] = m
        print(f"{out}: {len(keep)} frames, {out.stat().st_size} bytes")
    meta["kat_ft_psk_air"] = kat_from_hostapd_log(src / "ft_psk_air" / "00" / "hostapd.log")
    (dst / "keys.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
