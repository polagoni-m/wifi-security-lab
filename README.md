# wifi-security-lab

A test bench for 802.11 security handshakes. It runs real `hostapd`, `wpa_supplicant` and
FreeRADIUS on **`mac80211_hwsim` virtual radios** under WSL2, captures every frame from the
hwsim monitor interface, and checks each handshake (and each way it can fail) from the pcap
with a small in-house 802.11/EAPOL parser and pytest.

It covers:

* **WPA2-PSK**: 4-way handshake order, MIC presence, replay counters, and an offline PMK→PTK
  re-derivation that verifies the M2/M3/M4 MICs
* **WPA3-SAE**: hunting-and-pecking and hash-to-element, commit/confirm in both directions,
  PMF required
* **WPA2/WPA3-Enterprise 802.1X**: EAP-TLS against FreeRADIUS, EAP-Success and then the
  4-way handshake. WPA3-Enterprise uses AKM 802.1X-SHA256, PMF required, and an AES-CMAC
  key descriptor.
* **Failures**: wrong PSK, wrong SAE password, expired / revoked (CRL) / untrusted-CA client
  certificate, RADIUS server down, and an AP that requires PMF with a STA that has PMF off
* **Roaming (802.11r/k/v)** on three radios: FT over the air and over the DS for FT-PSK,
  FT-SAE and FT-EAP against full reassociations, an 802.11k/v BTM-steered roam, handoff
  timing, and an offline check of the FT key hierarchy and FTE MICs. See
  [Roaming (802.11r/k/v)](#roaming-80211rkv)

> Simulated radios only. There is no RF, no real access points or clients, and no testing of
> any third-party network. This is a learning and test harness, not a security product.

## Architecture

```
                 WSL2 kernel 6.18 (CONFIG_MAC80211_HWSIM=m)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │  wlan0 (AP)                 wireless medium (hwsim)            wlan1 (STA)│
 │  hostapd ── nl80211 ─┐   ┌──────────────────────────┐   ┌─ nl80211 ── wpa_supplicant
 │     │ RADIUS/UDP     └──►│  mac80211_hwsim          │◄──┘                │
 │     ▼ 127.0.0.1:18120    │  copies every TX frame ──┼──► hwsim0 (radiotap monitor)
 │  FreeRADIUS (EAP-TLS,    └──────────────────────────┘          │         │
 │   CRL check, user-mode)                                     tcpdump -w  │
 └────────────────────────────────────────────────────────────────┼─────────┘
                                                                  ▼
          capture.pcap ─► wlab.pcap ─► wlab.radiotap ─► wlab.dot11 ─► wlab.eapol
                                                                  │
                         wlab.analyze (sequences, timings, counts) + wlab.crypto (PTK/MIC)
                                                                  │
                         pytest tests/lab  ──►  results/*.md, results/summary.json
```

| piece | where | notes |
|---|---|---|
| radios | `mac80211_hwsim` | the first two hwsim `wlan*` interfaces; `hwsim0` is the monitor |
| AP / STA | `hostapd` 2.10, `wpa_supplicant` 2.10 | config written per run by `wlab/lab.py` |
| AAA | FreeRADIUS 3.2.5 | minimal generated `radiusd.conf`: one client, the `eap` module with TLS only, `check_crl = yes`, TLS 1.2 |
| PKI | `scripts/gen_certs.sh` | fresh ECDSA P-256 CA, server and client certs on every `run_lab.sh` invocation, into `run/pki/` (gitignored) |
| capture | `tcpdump --immediate-mode -U` on `hwsim0` | one pcap per scenario run |
| parser | `wlab/` (pure Python, stdlib only) | pcap, radiotap, 802.11 MAC + RSN IE, LLC/SNAP, EAPOL, EAPOL-Key, EAP, SAE |
| tests | `tests/unit` (no root), `tests/lab` (hwsim + sudo) | |

### Where it runs, and why WSL2 rather than QEMU

The WSL2 kernel on this machine (`6.18.58.1-microsoft-standard-WSL2`) ships
`CONFIG_MAC80211_HWSIM=m`, and `sudo modprobe mac80211_hwsim` creates the radios and `hwsim0`
directly. So the lab runs in WSL2 itself, and no QEMU/Buildroot image was needed. The
fallback plan was a small QEMU guest with hwsim, hostapd, wpa_supplicant and FreeRADIUS
built in.

The user-space tools are **not installed system-wide**. `scripts/fetch_tools.sh` downloads
the Ubuntu 24.04 packages (`apt-get download`) and unpacks them into `.toolchain/` with
`dpkg-deb -x`. This means no dpkg state, no systemd units and no running `freeradius.service`.
The only system-level change the lab makes is loading the hwsim kernel module; it also brings
the hwsim `wlan*` interfaces up and down. It never touches other network interfaces or the
system `wpa_supplicant` service (the lab starts its own instance, without a control socket).

## How each mode works (and what is asserted)

**WPA2-PSK.** PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 256). PTK = PRF-384(PMK,
"Pairwise key expansion", MACs‖nonces) = KCK‖KEK‖TK. The 4-way handshake proves that both
sides hold the PMK and installs the TK. The tests check:
* order M1→M2→M3→M4 and direction (M1/M3 from the AP)
* M1 carries no MIC, and M2–M4 carry a non-zero MIC
* M3 has Install and wrapped key data
* the STA echoes replay counters (M2=M1, M4=M3), and the AP's counters strictly increase
* fresh non-zero nonces that are never reused across runs
* the MICs **verify offline** under a PTK re-derived from the passphrase (`wlab/crypto.py`);
  for the wrong-PSK case there must be one MIC verdict per M2, so the check cannot pass empty

**WPA3-SAE.** The Dragonfly PAKE on group 19 (P-256) gives forward secrecy and no offline
dictionary attack. The tests check:
* two commits (group 19, 32-byte scalar, 64-byte element, different scalars) and two
  confirms (send-confirm and a 32-byte confirm), one of each from each side, all before
  Association Request
* status 0 for hunting-and-pecking and status 126 for hash-to-element
* the beacon RSN IE has AKM 8 (SAE) and MFPC = MFPR = 1

**802.1X / EAP-TLS.** hostapd relays EAP between the STA and FreeRADIUS. A mutual TLS 1.2
handshake runs inside EAP-TLS (fragmented, with empty acks). On success, RADIUS returns the
MSK and the AP derives the PMK from it for the 4-way handshake. The tests check:
* Request/Identity → Response/Identity → TLS exchange → **EAP-Success strictly before M1**
* the identity, and FreeRADIUS `Login OK`
* for WPA3-Enterprise: AKM 802.1X-SHA256, MFPR = 1, and EAPOL-Key descriptor version 3
  (AES-128-CMAC)

**PMF (802.11w).** The beacon advertises MFPC/MFPR. With MFPR = 1 and a STA that has
`ieee80211w=0`, the STA must not associate.

**Failure cases** (all must end without a completed 4-way handshake and without protected data):

| case | what is checked in the pcap / logs |
|---|---|
| `psk_wrong` | only M1/M2 pairs, M1 resent with strictly increasing replay counters, M2 MIC fails under the AP PSK but verifies under the STA's wrong PSK, then a deauth from the AP and `AP-STA-POSSIBLE-PSK-MISMATCH` |
| `sae_wrong` | commits exchanged, then the AP answers the bad confirm with a non-zero status (`SAE: Confirm mismatch`); no association, no EAPOL |
| `tls_expired` / `tls_revoked` / `tls_wrong_ca` | client cert sent, then EAP-Failure and no EAPOL-Key; FreeRADIUS reports OpenSSL error 10 / 23 / 20 |
| `radius_down` | Identity exchange only, no EAP method and no Success/Failure; hostapd logs `Connection refused` and RADIUS retransmits |
| `pmf_required_sta_no_pmf` | beacon MFPR = 1 and no Authentication or Association frame from the STA; supplicant logs `skip RSN IE - no mgmt frame protection enabled but AP requires it` |

## Results

These are the tables from `results/`, produced by `scripts/run_lab.sh`
(`WLAB_REPEAT=5`: every scenario ran 5 times, and every assertion is applied to every run).
They are copied verbatim. Raw data is in `results/summary.json`, and the pytest output is in
`results/lab_tests.txt`.

### Per-case pass/fail (`results/cases.md`)

| case | scenario | expected | observed outcome | runs | tests passed | result |
|---|---|---|---|---|---|---|
| `wpa2_psk` | WPA2-PSK, correct passphrase | connect | connected | 5 | 6/6 | PASS |
| `wpa3_sae` | WPA3-SAE (hunting-and-pecking), correct password | connect | connected | 5 | 7/7 | PASS |
| `wpa3_sae_h2e` | WPA3-SAE (hash-to-element), correct password | connect | connected | 5 | 7/7 | PASS |
| `wpa2_ent_tls` | WPA2-Enterprise EAP-TLS, valid client cert | connect | connected | 5 | 6/6 | PASS |
| `wpa3_ent_tls` | WPA3-Enterprise (802.1X-SHA256, PMF required) EAP-TLS | connect | connected | 5 | 8/8 | PASS |
| `psk_wrong` | WPA2-PSK, wrong passphrase | reject | wrong_key | 5 | 3/3 | PASS |
| `sae_wrong` | WPA3-SAE, wrong password | reject | auth_reject | 5 | 3/3 | PASS |
| `tls_expired` | EAP-TLS, expired client cert | reject | eap_failure | 5 | 3/3 | PASS |
| `tls_revoked` | EAP-TLS, revoked client cert (CRL) | reject | eap_failure | 5 | 3/3 | PASS |
| `tls_wrong_ca` | EAP-TLS, client cert from untrusted CA | reject | eap_failure | 5 | 3/3 | PASS |
| `radius_down` | 802.1X with RADIUS server down | reject | timeout | 5 | 3/3 | PASS |
| `pmf_required_sta_no_pmf` | AP requires PMF, STA has PMF disabled | reject | pmf_bss_skipped | 5 | 3/3 | PASS |

### Handshake timings (`results/timings.md`)

Median (min-max) over runs, from hwsim0 capture timestamps; ms unless noted.

| case | SAE commit->confirm | EAP start->Success | 4-way M1->M4 | first Auth->M4 | wall: supplicant start->CONNECTED (s) |
|---|---|---|---|---|---|
| `wpa2_psk` | - | - | 1.280 (0.782-15.494) | 44.261 (40.699-56.420) | 4.126 (4.069-4.294) |
| `wpa3_sae` | 3.780 (2.847-16.785) | - | 1.021 (0.844-3.612) | 65.834 (50.993-132.202) | 4.029 (3.978-4.142) |
| `wpa3_sae_h2e` | 2.854 (1.838-31.489) | - | 1.140 (0.925-4.435) | 77.637 (49.656-108.028) | 4.052 (3.968-4.210) |
| `wpa2_ent_tls` | - | 13.800 (11.943-44.450) | 0.823 (0.660-1.737) | 62.211 (60.343-170.198) | 4.016 (3.969-4.126) |
| `wpa3_ent_tls` | - | 19.187 (9.142-49.274) | 2.867 (1.221-7.552) | 87.219 (69.949-139.674) | 4.067 (4.028-4.160) |

The timings come from hwsim0 capture timestamps on a simulated medium, so they measure host
CPU and daemon scheduling, not airtime, and they move with host load (the max column shows
outliers from other work on the same machine). The wall-clock connect time (about 4 s) is
dominated by wpa_supplicant's initial scan, not by the handshakes.

### Rejection cases (`results/failures.md`)

Rejection cases: what the capture and logs show (evidence from run 0).

| case | observed outcome | first Auth -> rejecting frame (ms) | M1 sent | EAP frames | EAPOL-Key | evidence |
|---|---|---|---|---|---|---|
| `psk_wrong` | wrong_key | 4049.625 (4041.313-4054.916) | 4 | 0 | 8 | `AP-STA-POSSIBLE-PSK-MISMATCH 02:00:00:00:01:00`<br>`WPA: 4-Way Handshake failed - pre-shared key may be incorrect` |
| `sae_wrong` | auth_reject | 2.741 (2.552-3.386) | 0 | 0 | 0 | `SAE: Confirm mismatch`<br>`CTRL-EVENT-AUTH-REJECT 02:00:00:00:00:00 auth_type=3 auth_transaction=2 status_code=1` |
| `tls_expired` | eap_failure | 43.358 (35.472-53.641) | 0 | 9 | 0 | `OpenSSL says error 10 : certificate has expired`<br>`send TLS 1.2 Alert, fatal certificate_expired` |
| `tls_revoked` | eap_failure | 46.248 (35.743-51.994) | 0 | 9 | 0 | `OpenSSL says error 23 : certificate revoked`<br>`send TLS 1.2 Alert, fatal certificate_revoked` |
| `tls_wrong_ca` | eap_failure | 47.765 (38.282-50.549) | 0 | 9 | 0 | `OpenSSL says error 20 : unable to get local issuer certificate`<br>`send TLS 1.2 Alert, fatal unknown_ca` |
| `radius_down` | timeout | - | 0 | 2 | 0 | `recvmsg[RADIUS]: Connection refused`<br>`RADIUS: Resending RADIUS message (id=0)` |
| `pmf_required_sta_no_pmf` | pmf_bss_skipped | - | 0 | 0 | 0 | `skip RSN IE - no mgmt frame protection enabled but AP requires it` |

`radius_down` has no rejecting frame: the network never answers, and the run ends on the 20 s observation window. hostapd's RADIUS retransmits (after 3 s, then 6 s; the next one is scheduled 12 s later, after the window closes) are visible in `run/lab/radius_down/*/hostapd.log`. The supplicant reports no terminal event, and the test asserts that the outcome is this timeout and not another failure.

### Frame counts (`results/frame_counts.md`)

Median frame counts per run (hwsim0, retries de-duplicated).

| case | beacon | probe_req | probe_resp | auth | sae_commit | sae_confirm | assoc_req | assoc_resp | eap | eapol_key | deauth | data_protected | total |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `wpa2_psk` | 55 | 22 | 2 | 2 | 0 | 0 | 1 | 1 | 0 | 4 | 3 | 7 | 112 |
| `wpa3_sae` | 53 | 22 | 2 | 0 | 2 | 2 | 1 | 1 | 0 | 4 | 3 | 6 | 112 |
| `wpa3_sae_h2e` | 53 | 22 | 2 | 0 | 2 | 2 | 1 | 1 | 0 | 4 | 3 | 6 | 114 |
| `wpa2_ent_tls` | 53 | 22 | 2 | 2 | 0 | 0 | 1 | 1 | 11 | 4 | 3 | 6 | 130 |
| `wpa3_ent_tls` | 54 | 22 | 2 | 2 | 0 | 0 | 1 | 1 | 11 | 4 | 3 | 7 | 132 |
| `psk_wrong` | 85 | 38 | 4 | 2 | 0 | 0 | 1 | 1 | 0 | 8 | 3 | 0 | 159 |
| `sae_wrong` | 44 | 36 | 4 | 0 | 2 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 99 |
| `tls_expired` | 45 | 36 | 4 | 2 | 0 | 0 | 1 | 1 | 9 | 0 | 3 | 0 | 119 |
| `tls_revoked` | 45 | 36 | 4 | 2 | 0 | 0 | 1 | 1 | 9 | 0 | 3 | 0 | 119 |
| `tls_wrong_ca` | 45 | 36 | 4 | 2 | 0 | 0 | 1 | 1 | 9 | 0 | 3 | 0 | 119 |
| `radius_down` | 202 | 22 | 2 | 2 | 0 | 0 | 1 | 1 | 2 | 0 | 3 | 0 | 244 |
| `pmf_required_sta_no_pmf` | 69 | 22 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 97 |

### Environment (`results/environment.md`)

| item | value |
|---|---|
| date_utc | 2026-12-15T13:41:05Z |
| kernel | 6.18.58.1-microsoft-standard-WSL2 |
| python | 3.12.3 |
| hostapd | hostapd v2.10 |
| wpa_supplicant | wpa_supplicant v2.10 |
| freeradius | radiusd: FreeRADIUS Version 3.2.5 |
| radios | mac80211_hwsim (2 radios used + hwsim0 monitor) |

Tests: 85 unit tests (parser, crypto, FT/CCMP, fixtures; no root needed), 55 hwsim
end-to-end tests for the single-AP bench, and 61 for roaming (`results/roam_lab_tests.txt`).

## Roaming (802.11r/k/v)

A second bench, on **three** hwsim radios: two APs with the same SSID and mobility domain
(`a1b2`) on different channels, and one STA. Both APs run in **one hostapd process**
(`hostapd hostapd1.conf hostapd2.conf`), so the FT Remote Request Broker messages (PMK-R1
pull from the R0KH, FT-over-DS forwarding) are passed between the two BSSs inside hostapd.
No bridge or wired DS is needed.

```
   AP1  wlan0  ch 1   nas_identifier=ap1.wlab.test  (R0KH-ID)  r1_key_holder=<BSSID>
   STA  wlan1                                  wpa_supplicant, bssid_hint=AP1
   AP2  wlan2  ch 11  nas_identifier=ap2.wlab.test             r0kh/r1kh: the other AP, 256-bit key
   hwsim0  monitor  ─► tcpdump ─► wlab.roam (handoffs, timing) + wlab.ft (key hierarchy, FTE MIC)
                                  + wlab.ccmp (decrypt the first data frame with the derived TK)
```

### Method

* **Deterministic triggers.** hostapd and wpa_supplicant get a control interface in the run
  directory, owned by the invoking user's group. The lab talks to it as that user (no extra
  sudo). The triggers are:
  * `ROAM <bssid>` on the STA: FT over the air when the target is in the same mobility
    domain, a full reassociation otherwise.
  * `FT_DS <bssid>`: FT over the DS.
  * 802.11k/v: the STA sends `NEIGHBOR_REP_REQUEST`, then hostapd sends `BSS_TM_REQ` with
    the other AP as the only candidate (preference 255, Disassociation Imminent).
  * Varying the hwsim signal was not used. hwsim derives RSSI from the sender's TX power,
    and changing that needs `iw ... set txpower`, a privileged operation this lab does not do.
* **FT cases**: 2 sessions × 12 roams, alternating AP1→AP2→AP1. The first roam to AP2 in a
  session includes the PMK-R1 pull from AP1. **Full cases**: 24 sessions × 1 roam (AP1→AP2),
  so the target never holds a cached PMKSA and every sample is a complete SAE or EAP-TLS
  authentication. (The supplicant's `PMKSA_FLUSH` cannot be used for this: flushing the
  current PMKSA deauthenticates the STA.) **BTM**: 10 sessions × 1 roam.
* **Data probe.** During each roam the lab sends one UDP datagram per millisecond to
  `ff02::1` on the STA interface (an ordinary unprivileged socket). The first CCMP-protected
  data frame from the STA to the target therefore marks when the data path is back.
* **Timing** comes from hwsim0 capture timestamps.
  * Start: the STA's first frame of the transition. For FT over the air that is the FT
    Authentication request (auth algorithm 2). For FT over the DS it is the FT Action Request
    to the current AP. For a full roam it is the Open System or SAE Authentication.
  * "Keys installed": the Reassociation Response for FT (no 4-way handshake), and 4-way
    message 4 for a full roam.
  * "First data": the first protected data frame from the STA through the target that is
    in the capture. That is normally the probe, and sometimes an IPv6 MLD report from the
    STA's kernel that went out just before it. Because tcpdump can drop frames (see below),
    this is the first *captured* data frame, so it is an upper bound on when data resumed.
  * The time between the control command and the first frame (the supplicant's own
    scheduling) is **not** included.

### What is verified from the capture (`wlab/ft.py`, `wlab/roam.py`, `wlab/ccmp.py`)

* **FT frames**:
  * auth algorithm 2 (over the air), or FT Request/Response Action frames through the
    current AP (over the DS)
  * the Reassociation Request/Response with RSNE (PMKID list), MDE (MDID, FT-over-DS bit) and
    FTE (MIC control, MIC, ANonce, SNonce, R0KH-ID, R1KH-ID, GTK/IGTK subelements)
  * exactly 4 management frames per FT handoff, with no EAP, no SAE and no EAPOL-Key
* **FT key hierarchy**, re-derived offline per 802.11r: XXKey → PMK-R0/PMKR0Name →
  PMK-R1/PMKR1Name → PTK/PTKName. For every FT handoff:
  * PMKR0Name matches the PMKID in the STA's FT request, and PMKR1Name matches the one in its
    Reassociation Request.
  * Both FTE MICs (AES-128-CMAC, transaction sequence 5 and 6) verify.
  * The first data frame through the target **decrypts under the derived TK** (CCMP MIC
    verified) to an IPv6 frame. Usually that is the probe payload, and sometimes the kernel's
    MLD report.

  For the initial (mobility-domain) association, the M2/M3/M4 MICs verify under the FT PTK.
  FT-SAE uses key descriptor version 0 ("AKM-defined", AES-CMAC for AKM 9), and the MICs are
  checked here as well. With PMF (FT-SAE, FT-EAP) the FT Action frames are CCMP-protected, and
  they are decrypted with the TK of the previous association before they are checked. XXKey
  comes from the passphrase for FT-PSK. For FT-SAE and FT-EAP it is read from the lab's own
  `wpa_supplicant -K` debug log (throwaway keys, `run/` is gitignored). The derivation itself
  is cross-checked against hostapd's own FT debug output in a unit test.
* **Full roams**: SAE commit+confirm or EAP-TLS, then M1–M4. For WPA2-PSK the MICs verify
  under the passphrase.
* **802.11k/v**: the Neighbor Report response lists AP2, the BTM Request carries the
  candidate list (AP2) with the preferred-list and disassociation-imminent bits set, and the
  BTM Response is "accept" with target AP2. An FT roam to AP2 follows.

### Results (`results/roaming.md`, 2026-12-17 run)

Median (min-max), in ms, over every roam of the expected kind.

| case | security | transition | roams | first roam frame → keys installed | first roam frame → first protected data via target | mgmt+EAPOL frames | EAP frames | FT hierarchy verified |
|---|---|---|---|---|---|---|---|---|
| `ft_psk_air` | WPA2-PSK (FT-PSK) | FT over the air | 24 | 20.304 (4.136-32.228) | 22.250 (5.613-33.627) | 4 | 0 | 24/24 |
| `ft_psk_ds` | WPA2-PSK (FT-PSK) | FT over the DS | 24 | 119.891 (71.123-138.745) | 121.570 (73.087-140.675) | 4 | 0 | 24/24 |
| `full_psk` | WPA2-PSK | full reassociation | 24 | 28.961 (17.195-37.513) | 29.950 (18.120-39.526) | 8 | 0 | - |
| `ft_sae_air` | WPA3-SAE (FT-SAE) | FT over the air | 24 | 21.087 (4.303-37.987) | 22.755 (5.879-42.010) | 4 | 0 | 24/24 |
| `ft_sae_ds` | WPA3-SAE (FT-SAE) | FT over the DS | 24 | 123.499 (70.797-169.165) | 124.927 (72.039-171.217) | 4 | 0 | 24/24 |
| `full_sae` | WPA3-SAE | full SAE + 4-way | 24 | 56.860 (32.812-73.104) | 57.842 (34.035-73.327) | 10 | 0 | - |
| `ft_eap_air` | 802.1X (FT-EAP) | FT over the air | 24 | 21.913 (4.308-40.560) | 24.753 (6.185-44.804) | 4 | 0 | 24/24 |
| `ft_eap_ds` | 802.1X (FT-EAP) | FT over the DS | 24 | 117.151 (55.343-187.962) | 118.934 (57.622-189.830) | 4 | 0 | 24/24 |
| `full_eap` | 802.1X EAP-TLS | full EAP-TLS + 4-way | 24 | 60.780 (35.742-81.395) | 61.351 (36.732-82.494) | 19 | 11 | - |
| `ft_psk_btm` | FT-PSK, BTM-steered | FT over the air | 10 | 4.248 (4.029-4.386) | 144.356 (5.112-163.809) | 4 | 0 | 10/10 |

The initial FT association (4-way MICs under the FT PTK, PMKR1Name in M2, first data frame
under the TK) verified in every session of every FT case (2/2 per FT case, 10/10 BTM, and
5/5 in each failure case).

802.11k/v (`ft_psk_btm`):
* Neighbor Report request→response: 0.192 (0.175-0.792) ms
* BTM Request→Response: 0.301 (0.242-0.535) ms, status accept
* BTM Response→first FT Authentication: 53.034 (34.584-74.903) ms

**Reading the numbers**
* Over the air, FT needs 4 frames and no 4-way handshake. In this setup its median is close
  to a full PSK reassociation (8 frames), and about 2.7× faster than a full SAE or EAP-TLS
  roam in this run (2.2–2.8× across three full runs on the same day: FT over the air 20–26 ms
  median, full SAE 45–57 ms, full EAP-TLS 53–61 ms). Most of the spread comes from host scheduling: the minimum FT handoff is about 4 ms
  in every security mode.
* FT over the DS was the **slowest** here. In the supplicant log, most of the extra time
  falls between the FT Action Response and the Reassociation Request, inside the kernel's
  association call (`nl80211: Associate` → `Association request send successfully`, about
  50–60 ms). Over the air, the FT Authentication exchange has already brought the STA onto the
  target's channel. This is an observation about mac80211/hwsim in this setup, not a property
  of FT-over-DS.
* For `ft_psk_btm`, "first data" is much later than the key setup. The supplicant log of a
  later run shows why. With the transition, wpa_supplicant 2.10 also queues a scan
  ("Starting AP scan for wildcard SSID"). That scan starts about 60 ms after the connection
  completes, and the STA spends most of it off channel: the capture shows probe requests and
  then a QoS Null frame before data resumes. The BTM numbers in the table were recorded
  while the probe ran for only 250 ms after the connection. In one later run, one of 10
  sessions had no data frame through AP2 inside that window, so the BTM case now keeps the
  probe running for 2 s (`BTM_DATA_WINDOW` in `wlab/roam_lab.py`). Two BTM-only runs with
  that change passed 20 of 20 sessions. A few sessions showed about 1.1 s to first data, and
  those sessions had about 1,100 tcpdump drops each, so the value is an upper bound.
* tcpdump reported kernel drops during the 1 kHz probe bursts (for example 257 frames over the
  10 BTM sessions and 75 in `ft_eap_air`). None of them removed a handoff frame in this run:
  every roam in the table is complete in the capture. In an earlier run one M4 was lost this
  way. The tests accept at most one such gap per case, and only for a full roam that has M1–M3
  but no M4 in the capture, when tcpdump reported drops in that session and hostapd logged M4
  as received. That roam is left out of the sample count, and no other roam may be missing.

### Failure and fallback cases (5 sessions each)

| case | setup | what the capture shows |
|---|---|---|
| `ft_md_mismatch` | AP2 in mobility domain `c3d4` | wpa_supplicant 2.10 still tries FT over the air: 3 FT Authentication requests to AP2 (MDE `c3d4`, PMKR0Name from the `a1b2` domain), and AP2 never answers. The STA times out (`SME: Authentication timed out`), puts AP2 on its ignore list for 10 s, and makes a full (initial mobility domain) association with **AP1** (open auth + 4-way) |
| `ft_rrkey_mismatch` | AP2 holds a different R0KH/R1KH key | same pattern: AP2 has no PMK-R1 and sends a pull to AP1, AP1 logs `FT(RRB): Failed to decrypt`, AP2 never answers the 3 FT Authentication requests, and the STA falls back to a full association with AP1 |
| `ft_disabled_target` | AP2 is plain WPA-PSK (no MDE), STA allows FT-PSK and WPA-PSK | the roam to AP2 is a full one: open auth, Reassociation Request with AKM PSK and no FTE, 4-way. The MICs verify under the passphrase |

In neither failure case does the STA fall back to a non-FT association with the *target*.
It returns to the AP it came from.

### Roaming limitations

* **Simulated radios only.** mac80211_hwsim has no RF, no loss, no real channel switching or
  scan timing, and no driver or firmware offload. All latencies are software-path numbers
  (hostapd, wpa_supplicant, mac80211, hwsim on one host under load). They are **not
  representative of real hardware**.
* The BTM case enables HT on AP2 so that AP2 is the better candidate. wpa_supplicant 2.10
  keeps its current BSS when the candidate has equal signal and estimated throughput, and
  hwsim gives both APs the same signal. AP2 is disabled until the STA has joined AP1, and
  before the BTM Request the STA refreshes AP2's channel with a scan-only request
  (`SCAN TYPE=ONLY`). A normal scan lets the supplicant move to AP2 on its own.
* XXKey for FT-SAE and FT-EAP comes from the supplicant's debug log. Only the derivation and
  the checks after it are independent of the daemons. For FT-PSK the whole chain is derived
  from the passphrase.
* No FT resource requests (RIC), no FT-802.1X-SHA384, no OKC/PMKSA-caching comparison, no
  802.11k beacon reports. One STA and two APs only.

## Reproduce

Requirements: a Linux kernel with `CONFIG_MAC80211_HWSIM` (WSL2 6.x has it as a module),
passwordless `sudo`, Python ≥ 3.10 with pytest, `openssl`, and `apt-get` (Ubuntu 24.04) for
fetching the tools.

```bash
git clone <this repo> && cd wifi-security-lab
python3 -m pytest                    # unit tests only: parser + fixtures, no root
scripts/fetch_tools.sh               # hostapd/wpa_supplicant/iw/tcpdump/FreeRADIUS -> .toolchain/
scripts/run_lab.sh                   # loads hwsim if needed, makes a fresh PKI, runs all
                                     # scenarios x5, writes results/
WLAB_REPEAT=1 WLAB_CASES=wpa3_sae,sae_wrong python3 -m pytest tests/lab -v   # a subset
scripts/run_roam.sh                  # roaming: needs 3 radios (reloads hwsim with radios=3
                                     # if fewer), writes results/roaming.md + roaming.json
WLAB_ROAM_CASES=ft_psk_air,full_psk python3 -m pytest tests/lab/test_roaming.py -v
python3 scripts/make_roam_fixtures.py run/roam fixtures/roaming
```

Per-run artefacts (configs, daemon logs, pcaps) go to `run/lab/<case>/<nn>/`, which is
gitignored. Open the pcaps in Wireshark if you like. The parser has no dependency on it.

`fixtures/*.pcap` are small cuts of real lab captures made by `scripts/make_fixtures.py`.
They keep beacons, auth/assoc and EAPOL frames, and **drop every EAP-TLS fragment that
carries TLS records**, so no certificate bytes are committed. CI
(`.github/workflows/ci.yml`, `ubuntu-24.04`) runs the unit tests only, and fails if any
key/cert file or PEM block is tracked.

## Key material policy

No private keys or certificates are committed, not even test ones. `scripts/gen_certs.sh`
creates a throwaway CA, server and client certs (good, expired, revoked plus a CRL, and one
from a rogue CA) into `run/pki/` on every lab run. `.gitignore` excludes
`*.pem *.key *.crt *.csr *.crl *.p12`, and CI greps for PEM headers. The RADIUS shared
secret is random for each run.

The roaming fixtures (`fixtures/roaming/keys.json`) contain the XXKey of the FT-SAE and
FT-EAP sessions they were cut from, so that the unit tests can re-derive the FT keys. These
are lab session keys from a throwaway PKI and the lab passphrase, and they protect nothing
outside the hwsim bench. The R0KH/R1KH keys are random for each run and are not committed.

## Limitations

* **Simulated radios only.** mac80211_hwsim is a perfect medium. There is no RF, no loss,
  no interference, no real NIC drivers or firmware offloads, and no vendor interop.
  Timings are not representative of real hardware.
* The handshake bench uses one AP and one STA on 2.4 GHz channel 6. Roaming has its own
  two-AP bench (see its limitations above). No OWE, no 6 GHz, no Wi-Fi 7 MLO, no
  WPA3-Enterprise 192-bit, no PEAP/TTLS.
* PMF mismatch is shown from the client side only. The stock supplicant never sends the
  association, so the AP's status-31 rejection path is not exercised.
* Lab captures are MIC-verified offline only for WPA2-PSK (descriptor version 2, HMAC-SHA1).
  The version 3 path (SHA-256 KDF + AES-128-CMAC) is checked by a unit test on a captured
  WPA2-PSK-SHA256 handshake and needs the optional `cryptography` package. The 802.1X MICs
  are not re-derived (the MSK is not exported), and neither is SAE's AKM-defined MIC.
* `radius_down` is judged by a 20 s observation window. The test does not wait for hostapd's
  full RADIUS retry budget to run out.
* No active attacks (deauth injection, KRACK replays, Dragonblood timing). This is a passive,
  conformance-style bench.
* Not a security product. It has never been run against any real network.

## Layout

```
wlab/          parser (pcap, radiotap, dot11, eapol, action), crypto, ft (802.11r), ccmp,
               analyze, report, lab runner, cases; roam*, the roaming runner/analysis/report
tests/unit/    parser/crypto/FT unit tests + fixture-based tests (CI)
tests/lab/     hwsim end-to-end tests (need module + sudo): test_handshakes, test_roaming
scripts/       fetch_tools.sh, gen_certs.sh, run_lab.sh, run_roam.sh, make_fixtures.py,
               make_roam_fixtures.py
fixtures/      10 small pcaps (TLS records stripped); roaming/: 13 pcaps + keys.json
results/       tables + summary.json from the last full run; roaming.md/.json
```

## License

MIT
