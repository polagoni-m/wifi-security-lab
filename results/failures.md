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
