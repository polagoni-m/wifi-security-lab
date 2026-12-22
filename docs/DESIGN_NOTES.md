# Design notes

These notes summarise the lab pipeline, the key-derivation formulas the parser implements and where each headline
number comes from. The full per-case tables and the steps to rerun the lab are in the [README](../README.md).

## What it does

`wifi-security-lab` is a test bench for 802.11 security handshakes. It runs `hostapd`, `wpa_supplicant` and
FreeRADIUS on `mac80211_hwsim` virtual radios under WSL2, captures every frame from the hwsim monitor interface, and
checks each handshake, and each way it can fail, from the pcap with a small in-house 802.11/EAPOL parser and pytest.
It covers WPA2-PSK, WPA3-SAE (hunting-and-pecking and hash-to-element), WPA2- and WPA3-Enterprise EAP-TLS, PMF, and
seven rejection cases. The radios are simulated: there is no RF, no physical access point or client, and no testing
of any third-party network. It is a passive, conformance-style learning and test harness, not a security product.

## How it works

```mermaid
flowchart LR
    subgraph Lab["wlab/lab.py + scripts/run_lab.sh"]
        PKI[scripts/gen_certs.sh<br/>fresh CA + client certs, CRL]
        CFG[per-run configs<br/>hostapd, wpa_supplicant, radiusd]
        AP[hostapd on wlan0]
        STA[wpa_supplicant on wlan1]
        RAD[FreeRADIUS EAP-TLS<br/>127.0.0.1:18120]
        HW[mac80211_hwsim medium]
        MON[hwsim0 monitor<br/>tcpdump -w]
    end
    PKI --> CFG --> AP & STA & RAD
    AP <--> HW <--> STA
    AP <-->|RADIUS/UDP| RAD
    HW --> MON --> PCAP[capture.pcap]
    PCAP --> P[wlab/pcap.py] --> RT[wlab/radiotap.py] --> D[wlab/dot11.py<br/>MAC + RSN IE] --> E[wlab/eapol.py<br/>EAPOL-Key, EAP, SAE]
    E --> AN[wlab/analyze.py<br/>sequences, timings, counts]
    E --> CR[wlab/crypto.py<br/>PMK, PTK, MIC]
    AN & CR --> T[tests/lab/test_handshakes.py]
    T --> REP[wlab/report.py] --> RES[results/*.md<br/>summary.json]
```

Stages:

1. **Setup.** [`scripts/fetch_tools.sh`](../scripts/fetch_tools.sh) unpacks the Ubuntu 24.04 packages into
   `.toolchain/` without installing them; [`scripts/gen_certs.sh`](../scripts/gen_certs.sh) makes a throwaway ECDSA
   P-256 PKI (good, expired, revoked plus a CRL, and a rogue-CA client) on every run.
2. **Cases.** [`wlab/cases.py`](../wlab/cases.py) defines the 12 scenarios and their expected outcome.
3. **Run.** [`wlab/lab.py`](../wlab/lab.py) writes the configs, starts FreeRADIUS, hostapd, wpa_supplicant and
   `tcpdump` on `hwsim0`, waits for a terminal supplicant event (`STA_TERMINAL`) or the case timeout, and collects
   logs and the pcap. [`scripts/run_lab.sh`](../scripts/run_lab.sh) loads the module and runs every case
   `WLAB_REPEAT` times.
4. **Parse.** [`wlab/pcap.py`](../wlab/pcap.py) reads libpcap records, [`wlab/radiotap.py`](../wlab/radiotap.py)
   strips the radiotap header, [`wlab/dot11.py`](../wlab/dot11.py) parses MAC headers, information elements and the
   RSN IE, and [`wlab/eapol.py`](../wlab/eapol.py) parses EAPOL, EAPOL-Key, EAP and SAE authentication frames.
5. **Analyse.** [`wlab/analyze.py`](../wlab/analyze.py) removes MAC-layer retries, labels key messages, finds the
   M1 to M4 sequence and computes timings and frame counts; [`wlab/crypto.py`](../wlab/crypto.py) re-derives keys
   and verifies MICs.
6. **Assert and report.** [`tests/lab/test_handshakes.py`](../tests/lab/test_handshakes.py) applies every assertion
   to every run; [`wlab/report.py`](../wlab/report.py) writes the median (min-max) tables in
   [`results/`](../results/). [`tests/unit/`](../tests/unit/) tests the parser and crypto on synthetic frames and on
   the small pcaps in [`fixtures/`](../fixtures/), with no root needed.

## Key equations

All in [`wlab/crypto.py`](../wlab/crypto.py).

**PMK from a passphrase** (`pmk_from_passphrase`), WPA2-PSK:

$$\mathrm{PMK} = \mathrm{PBKDF2}\text{-}\mathrm{HMAC}\text{-}\mathrm{SHA1}(\text{passphrase},\ \text{SSID},\ 4096,\ 256\ \text{bits})$$

**PTK input** (`ptk_input`), with AA and SPA the authenticator and supplicant MAC addresses and ANonce, SNonce the
nonces from M1 and M2:

$$B = \min(AA, SPA)\,\|\,\max(AA, SPA)\,\|\,\min(AN, SN)\,\|\,\max(AN, SN)$$

**PRF for descriptor versions 1 and 2** (`prf_sha1`, IEEE 802.11 12.7.1.2), concatenated until 384 bits:

$$\mathrm{PTK} = \big\Vert_{i=0,1,\dots}\ \mathrm{HMAC}\text{-}\mathrm{SHA1}\big(\mathrm{PMK},\ \text{"Pairwise key expansion"}\,\|\,0\mathrm{x}00\,\|\,B\,\|\,i\big)$$

**KDF for descriptor version 3** (`kdf_sha256`, 12.7.1.7.2), with $i$ and the output length $L$ as little-endian
16-bit values:

$$\mathrm{PTK} = \big\Vert_{i=1,2,\dots}\ \mathrm{HMAC}\text{-}\mathrm{SHA256}\big(\mathrm{PMK},\ i\,\|\,\text{label}\,\|\,B\,\|\,L\big)$$

**Key split**: $\mathrm{KCK} = \mathrm{PTK}[0{:}16]$, $\mathrm{KEK} = \mathrm{PTK}[16{:}32]$,
$\mathrm{TK} = \mathrm{PTK}[32{:}48]$ (CCMP-128).

**EAPOL-Key MIC** (`compute_mic`, `verify_mic`), over the EAPOL PDU with the MIC bytes set to zero:

$$\mathrm{MIC} = \begin{cases} \mathrm{HMAC}\text{-}\mathrm{MD5}(\mathrm{KCK}, \mathrm{PDU}_0)[0{:}16] & v = 1 \\ \mathrm{HMAC}\text{-}\mathrm{SHA1}(\mathrm{KCK}, \mathrm{PDU}_0)[0{:}16] & v = 2 \\ \mathrm{AES}\text{-}128\text{-}\mathrm{CMAC}(\mathrm{KCK}, \mathrm{PDU}_0) & v = 3 \end{cases}$$

compared in constant time with `hmac.compare_digest`. Version 0 (AKM-defined, as in SAE) is not handled.

**Message labelling** ([`wlab/eapol.py`](../wlab/eapol.py), `EapolKey.message`), from the Key Information bits
alone: M1 = Ack without MIC; M3 = Ack, MIC and Install; M2 = MIC without Ack or Secure; with MIC and Secure and no
Ack, a non-zero nonce plus key data means M2 of a rekey, otherwise M4.

## Design choices

- **A stdlib-only parser over Scapy or tshark**, so every value the tests assert on is parsed in code that the unit
  tests cover, CI needs no extra tools, and the parser has no dependency on Wireshark.
- **Offline MIC verification over trusting the supplicant's "connected" event**: for WPA2-PSK the PTK is re-derived
  from the passphrase and every M2, M3 and M4 MIC is checked. For the wrong-PSK case the test requires one verdict per
  M2, so the check cannot pass on an empty list, and the M2 MIC must fail under the AP's PSK but verify under the
  STA's wrong one.
- **`mac80211_hwsim` in WSL2 over a QEMU guest**, because the WSL2 kernel already ships the module as
  `CONFIG_MAC80211_HWSIM=m`; a QEMU/Buildroot image was the fallback plan and was not needed.
- **Tools unpacked into `.toolchain/` over a system install**, so there is no dpkg state, no systemd unit and no
  running `freeradius.service`; the only system-level change is loading the hwsim module and toggling its
  interfaces.
- **A fresh PKI and a random RADIUS secret on every run over committed test certificates**, so no key or certificate
  is ever tracked; `.gitignore` excludes key and cert extensions and CI greps for PEM headers. The committed
  fixtures drop every EAP-TLS fragment that carries TLS records.
- **Every assertion on every repeat (`WLAB_REPEAT=5`) over one passing run**, and timings reported as median
  (min-max), because a simulated medium on a shared host has scheduling outliers.
- **Retry de-duplication by (transmitter, sequence number, type, subtype)** (`dedupe_retries`), so frame counts and
  sequence checks are not skewed by MAC-layer retransmissions.

## Limits and assumptions

- Simulated radios only: hwsim is a perfect medium with no RF, loss, interference, NIC drivers or firmware offloads,
  and no vendor interop. Timings measure host CPU and daemon scheduling, not airtime.
- One AP and one STA on 2.4 GHz channel 6; no roaming/FT, OWE, 6 GHz, MLO, WPA3-Enterprise 192-bit, PEAP or TTLS.
- PMF mismatch is shown from the client side only; the AP's status-31 rejection path is not exercised.
- Lab captures are MIC-verified offline only for WPA2-PSK (version 2). The version 3 path is checked by a unit test on
  a captured WPA2-PSK-SHA256 handshake and needs the optional `cryptography` package. 802.1X MICs (the MSK is not
  exported) and SAE's AKM-defined MIC are not re-derived.
- `radius_down` is judged by a 20 s observation window, not hostapd's full retry budget.
- No active attacks (deauth injection, KRACK replays, Dragonblood timing). Never run against any real network.

## Where the numbers come from

All lab results come from one `scripts/run_lab.sh` run with `WLAB_REPEAT=5`, written by
[`wlab/report.py`](../wlab/report.py).

| Result | Value | Produced by | Output file |
|---|---|---|---|
| Per-case outcome | 12 of 12 cases PASS, 5 runs each | `tests/lab/test_handshakes.py` | [`results/cases.md`](../results/cases.md) |
| Lab test count | 55 passed in 436.83 s | `pytest tests/lab` | [`results/lab_tests.txt`](../results/lab_tests.txt) |
| Unit test count | 51 passed | `pytest tests/unit` | [`results/unit_tests.txt`](../results/unit_tests.txt) |
| WPA2-PSK 4-way M1 to M4 | 1.280 ms median (0.782-15.494) | `wlab/analyze.py` | [`results/timings.md`](../results/timings.md) |
| SAE commit to confirm | 3.780 ms (H&P), 2.854 ms (H2E) median | `wlab/analyze.py` | [`results/timings.md`](../results/timings.md) |
| EAP start to Success | 13.800 ms (WPA2-Ent), 19.187 ms (WPA3-Ent) median | `wlab/analyze.py` | [`results/timings.md`](../results/timings.md) |
| Supplicant start to CONNECTED | about 4 s (4.016-4.126 s medians), dominated by the initial scan | `wlab/lab.py` | [`results/timings.md`](../results/timings.md) |
| Rejection evidence | OpenSSL errors 10 / 23 / 20, `SAE: Confirm mismatch`, `AP-STA-POSSIBLE-PSK-MISMATCH` | `wlab/lab.py`, `wlab/report.py` | [`results/failures.md`](../results/failures.md) |
| Frame counts per case | median per run, retries removed | `wlab/analyze.py` | [`results/frame_counts.md`](../results/frame_counts.md) |
| Tool versions | hostapd v2.10, wpa_supplicant v2.10, FreeRADIUS 3.2.5 | `wlab/report.py` (`environment`) | [`results/environment.md`](../results/environment.md) |
| Raw data | all runs | `wlab/report.py` | [`results/summary.json`](../results/summary.json) |
