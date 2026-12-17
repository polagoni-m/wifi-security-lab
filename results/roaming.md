# Roaming results (802.11r/k/v on mac80211_hwsim)

Simulated radios: no RF, no real channel or scan timing. Latencies are the software path (hostapd, wpa_supplicant, mac80211, hwsim) on one host, from hwsim0 capture timestamps, and are not representative of real hardware.

Median (min-max) over all roams of the expected kind.

| case | security | trigger | transition | samples (roams of the expected kind) | handoff: first roam frame -> keys installed (ms) | handoff: first roam frame -> first protected data via target (ms) | mgmt+EAPOL frames per handoff (median) | EAP frames per handoff (median) | FT key hierarchy verified |
|---|---|---|---|---|---|---|---|---|---|
| `ft_psk_air` | WPA2-PSK | ROAM | ft_air | 24/24 | 20.304 (4.136-32.228) | 22.250 (5.613-33.627) | 4 | 0 | 24/24 |
| `ft_psk_ds` | WPA2-PSK | FT_DS | ft_ds | 24/24 | 119.891 (71.123-138.745) | 121.570 (73.087-140.675) | 4 | 0 | 24/24 |
| `full_psk` | WPA2-PSK | ROAM | full | 24/24 | 28.961 (17.195-37.513) | 29.950 (18.120-39.526) | 8 | 0 | - |
| `ft_sae_air` | WPA3-SAE | ROAM | ft_air | 24/24 | 21.087 (4.303-37.987) | 22.755 (5.879-42.010) | 4 | 0 | 24/24 |
| `ft_sae_ds` | WPA3-SAE | FT_DS | ft_ds | 24/24 | 123.499 (70.797-169.165) | 124.927 (72.039-171.217) | 4 | 0 | 24/24 |
| `full_sae` | WPA3-SAE | ROAM | full | 24/24 | 56.860 (32.812-73.104) | 57.842 (34.035-73.327) | 10 | 0 | - |
| `ft_eap_air` | 802.1X EAP-TLS | ROAM | ft_air | 24/24 | 21.913 (4.308-40.560) | 24.753 (6.185-44.804) | 4 | 0 | 24/24 |
| `ft_eap_ds` | 802.1X EAP-TLS | FT_DS | ft_ds | 24/24 | 117.151 (55.343-187.962) | 118.934 (57.622-189.830) | 4 | 0 | 24/24 |
| `full_eap` | 802.1X EAP-TLS | ROAM | full | 24/24 | 60.780 (35.742-81.395) | 61.351 (36.732-82.494) | 19 | 11 | - |
| `ft_psk_btm` | WPA2-PSK | BSS_TM_REQ | ft_air | 10/10 | 4.248 (4.029-4.386) | 144.356 (5.112-163.809) | 4 | 0 | 10/10 |
| `ft_disabled_target` | WPA2-PSK | ROAM | full | 5/5 | 21.177 (16.855-28.945) | 23.261 (17.822-29.646) | 8 | 0 | - |

tcpdump reported frames dropped by the kernel in: `full_psk` (7), `ft_sae_air` (4), `ft_sae_ds` (12), `full_sae` (10), `ft_eap_air` (75), `ft_eap_ds` (16), `ft_psk_btm` (257), `ft_md_mismatch` (1). A roam whose key-setup frame is missing from the capture for that reason has no measured latency and is not in the sample count.

Initial association (FT AKMs): PMKR1Name in M2 and the M2/M3/M4 MICs re-derived from the FT key hierarchy, and the first data frame decrypted with the derived TK:

| case | sessions verified |
|---|---|
| `ft_psk_air` | 2/2 |
| `ft_psk_ds` | 2/2 |
| `ft_sae_air` | 2/2 |
| `ft_sae_ds` | 2/2 |
| `ft_eap_air` | 2/2 |
| `ft_eap_ds` | 2/2 |
| `ft_psk_btm` | 10/10 |
| `ft_md_mismatch` | 5/5 |
| `ft_rrkey_mismatch` | 5/5 |
| `ft_disabled_target` | 5/5 |

802.11k/v steering (`ft_psk_btm`): Neighbor Report request->response 0.192 (0.175-0.792) ms; BTM Request->Response 0.301 (0.242-0.535) ms (status accept); BTM Response->first FT Authentication 53.034 (34.584-74.903) ms.

## Failure and fallback cases

| case | sessions | attempt outcome | what the capture shows | evidence (logs, session 0) |
|---|---|---|---|---|
| `ft_md_mismatch` | 5 | connected_other | 3 FT Auth requests (alg 2, MDID c3d4) to the target, 0 answered; then a successful full association with the previous AP (auth alg [0], 4-way M1-M2-M3-M4) | `wlan1: SME: FT mobility domain c3d4`<br>`wlan1: SME: Trying to use FT over-the-air`<br>`wlan1: SME: Authentication timed out`<br>`Added BSSID 02:00:00:00:02:00 into ignore list, ignoring for 10 seconds`<br>`FT: No PMK-R1 available in local cache for the requested PMKR1Name` |
| `ft_rrkey_mismatch` | 5 | connected_other | 3 FT Auth requests (alg 2, MDID a1b2) to the target, 0 answered; then a successful full association with the previous AP (auth alg [0], 4-way M1-M2-M3-M4) | `wlan1: SME: FT mobility domain a1b2`<br>`wlan1: SME: Trying to use FT over-the-air`<br>`wlan1: SME: Authentication timed out`<br>`Added BSSID 02:00:00:00:02:00 into ignore list, ignoring for 10 seconds`<br>`FT(RRB): Failed to decrypt`<br>`FT: No PMK-R1 available in local cache for the requested PMKR1Name` |
| `ft_disabled_target` | 5 | connected | full roam to the target: auth alg [0], reassoc without FTE, 4-way M1-M2-M3-M4 | - |

## Environment

| item | value |
|---|---|
| date_utc | 2026-12-17T10:51:52Z |
| kernel | 6.18.58.1-microsoft-standard-WSL2 |
| python | 3.12.3 |
| hostapd | hostapd v2.10 |
| wpa_supplicant | wpa_supplicant v2.10 |
| freeradius | radiusd: FreeRADIUS Version 3.2.5 |
| radios | mac80211_hwsim radios=3 (AP1 ch 1, STA, AP2 ch 11) + hwsim0 monitor |
