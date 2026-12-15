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
