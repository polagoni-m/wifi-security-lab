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
