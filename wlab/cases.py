"""Scenario catalogue.  Each case is one AP config + one STA config +
RADIUS state + the expected outcome."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

PSK = "lab-passphrase-0001"
SAE_PW = "lab-sae-password-0001"
WRONG = "not-the-right-one-42"


@dataclass(frozen=True)
class Case:
    name: str
    title: str
    mode: str                     # psk | sae | eap
    expect: str                   # connect | reject
    ap: Dict[str, str] = field(default_factory=dict)
    sta: Dict[str, str] = field(default_factory=dict)
    sta_global: Dict[str, str] = field(default_factory=dict)
    radius: Optional[str] = None  # None | "up" | "down"
    client: Optional[str] = None  # PKI basename for EAP-TLS client cert
    timeout: float = 15.0         # max seconds to wait for a terminal event
    settle: Optional[float] = None  # extra capture time after the event
    ssid: str = "wlab"


def _psk(ap_extra=None, sta_extra=None, **kw) -> Dict:
    ap = {"wpa": "2", "wpa_key_mgmt": "WPA-PSK", "rsn_pairwise": "CCMP",
          "wpa_passphrase": PSK, "ieee80211w": "0"}
    sta = {"key_mgmt": "WPA-PSK", "psk": f'"{PSK}"', "ieee80211w": "0"}
    ap.update(ap_extra or {})
    sta.update(sta_extra or {})
    return dict(ap=ap, sta=sta, mode="psk", **kw)


def _sae(ap_extra=None, sta_extra=None, **kw) -> Dict:
    ap = {"wpa": "2", "wpa_key_mgmt": "SAE", "rsn_pairwise": "CCMP",
          "sae_password": SAE_PW, "ieee80211w": "2", "sae_pwe": "0"}
    sta = {"key_mgmt": "SAE", "sae_password": f'"{SAE_PW}"', "ieee80211w": "2"}
    ap.update(ap_extra or {})
    sta.update(sta_extra or {})
    return dict(ap=ap, sta=sta, mode="sae", **kw)


def _eap(client, akm="WPA-EAP", pmf="1", radius="up", **kw) -> Dict:
    ap = {"wpa": "2", "wpa_key_mgmt": akm, "rsn_pairwise": "CCMP",
          "ieee80211w": pmf, "ieee8021x": "1", "eapol_version": "2"}
    sta = {"key_mgmt": akm, "ieee80211w": pmf, "eap": "TLS",
           "phase1": '"tls_disable_tlsv1_3=1"'}
    return dict(ap=ap, sta=sta, mode="eap", radius=radius, client=client, **kw)


CASES = [
    Case("wpa2_psk", "WPA2-PSK, correct passphrase", expect="connect", **_psk()),
    Case("wpa3_sae", "WPA3-SAE (hunting-and-pecking), correct password", expect="connect", **_sae()),
    Case("wpa3_sae_h2e", "WPA3-SAE (hash-to-element), correct password", expect="connect",
         sta_global={"sae_pwe": "1"}, **_sae(ap_extra={"sae_pwe": "1"})),
    Case("wpa2_ent_tls", "WPA2-Enterprise EAP-TLS, valid client cert", expect="connect",
         **_eap("client-good")),
    Case("wpa3_ent_tls", "WPA3-Enterprise (802.1X-SHA256, PMF required) EAP-TLS", expect="connect",
         **_eap("client-good", akm="WPA-EAP-SHA256", pmf="2")),
    Case("psk_wrong", "WPA2-PSK, wrong passphrase", expect="reject",
         **_psk(sta_extra={"psk": f'"{WRONG}"'})),
    Case("sae_wrong", "WPA3-SAE, wrong password", expect="reject",
         **_sae(sta_extra={"sae_password": f'"{WRONG}"'})),
    Case("tls_expired", "EAP-TLS, expired client cert", expect="reject", **_eap("client-expired")),
    Case("tls_revoked", "EAP-TLS, revoked client cert (CRL)", expect="reject", **_eap("client-revoked")),
    Case("tls_wrong_ca", "EAP-TLS, client cert from untrusted CA", expect="reject", **_eap("client-rogue")),
    Case("radius_down", "802.1X with RADIUS server down", expect="reject", timeout=20.0,
         **_eap("client-good", radius="down")),
    Case("pmf_required_sta_no_pmf", "AP requires PMF, STA has PMF disabled", expect="reject",
         timeout=10.0, settle=3.0, **_psk(ap_extra={"ieee80211w": "2", "wpa_key_mgmt": "WPA-PSK WPA-PSK-SHA256"},
                              sta_extra={"ieee80211w": "0"})),
]

BY_NAME = {c.name: c for c in CASES}
