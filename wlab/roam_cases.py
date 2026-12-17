"""Roaming scenario catalogue: two APs with the same SSID on different
hwsim radios (and channels), one STA, and a deterministic trigger.

    method   trigger
    ft_air   wpa_supplicant ROAM <bssid>   -> FT Authentication (alg 2) to the target
    ft_ds    wpa_supplicant FT_DS <bssid>  -> FT Action Request via the current AP
    full     wpa_supplicant ROAM <bssid>   on non-FT APs.  One roam (AP1 -> AP2) per
             session, so the target never holds a cached PMKSA for the STA and
             every sample is a full SAE / EAP-TLS authentication
    btm      802.11k Neighbor Report request from the STA, then an 802.11v
             BSS Transition Management Request (hostapd BSS_TM_REQ) from the AP

`expect` is the transition the capture must show: ft_air | ft_ds | full
(a full (re)authentication + 4-way handshake) | fail (the roam to the
target does not complete; the STA falls back to its previous AP).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

from .cases import PSK, SAE_PW

MDID = "a1b2"
OTHER_MDID = "c3d4"
CHANNELS = (1, 11)


@dataclass(frozen=True)
class RoamCase:
    name: str
    title: str
    mode: str                     # psk | sae | eap
    method: str                   # ft_air | ft_ds | full | btm
    expect: str                   # ft_air | ft_ds | full | fail
    ap: Dict[str, str] = field(default_factory=dict)     # both APs
    ap2: Dict[str, str] = field(default_factory=dict)    # overrides on the target AP2
    sta: Dict[str, str] = field(default_factory=dict)
    ft: bool = True                # configure 802.11r on the APs
    rrkey_mismatch: bool = False   # AP2 uses a different R0KH/R1KH key than AP1
    radius: Optional[str] = None
    client: Optional[str] = None
    roams: int = 12                # roams per session, alternating AP1 <-> AP2
    sessions: int = 2
    ssid: str = "wlab"
    timeout: float = 15.0          # initial connection
    roam_timeout: float = 10.0
    settle: Optional[float] = None

    @property
    def samples(self) -> int:
        return self.roams * self.sessions


def _psk(ft=True, sta_akm=None):
    akm = "FT-PSK" if ft else "WPA-PSK"
    return dict(mode="psk", ft=ft,
                ap={"wpa": "2", "wpa_key_mgmt": akm, "rsn_pairwise": "CCMP",
                    "wpa_passphrase": PSK, "ieee80211w": "0"},
                sta={"key_mgmt": sta_akm or akm, "psk": f'"{PSK}"', "ieee80211w": "0"})


def _sae(ft=True):
    akm = "FT-SAE" if ft else "SAE"
    return dict(mode="sae", ft=ft,
                ap={"wpa": "2", "wpa_key_mgmt": akm, "rsn_pairwise": "CCMP",
                    "sae_password": SAE_PW, "ieee80211w": "2", "sae_pwe": "0"},
                sta={"key_mgmt": akm, "sae_password": f'"{SAE_PW}"', "ieee80211w": "2"})


def _eap(ft=True):
    akm = "FT-EAP" if ft else "WPA-EAP"
    return dict(mode="eap", ft=ft, radius="up", client="client-good",
                ap={"wpa": "2", "wpa_key_mgmt": akm, "rsn_pairwise": "CCMP",
                    "ieee80211w": "1", "ieee8021x": "1", "eapol_version": "2"},
                sta={"key_mgmt": akm, "ieee80211w": "1", "eap": "TLS",
                     "phase1": '"tls_disable_tlsv1_3=1"'})


ROAM_CASES = [
    RoamCase("ft_psk_air", "FT-PSK, FT over the air", method="ft_air", expect="ft_air", **_psk()),
    RoamCase("ft_psk_ds", "FT-PSK, FT over the DS", method="ft_ds", expect="ft_ds", **_psk()),
    RoamCase("full_psk", "WPA2-PSK, full reassociation (open auth + 4-way)", method="full",
             expect="full", roams=1, sessions=24, **_psk(ft=False)),
    RoamCase("ft_sae_air", "FT-SAE, FT over the air", method="ft_air", expect="ft_air", **_sae()),
    RoamCase("ft_sae_ds", "FT-SAE, FT over the DS", method="ft_ds", expect="ft_ds", **_sae()),
    RoamCase("full_sae", "WPA3-SAE, full reassociation (SAE + 4-way)", method="full",
             expect="full", roams=1, sessions=24, **_sae(ft=False)),
    RoamCase("ft_eap_air", "FT-EAP (EAP-TLS), FT over the air", method="ft_air", expect="ft_air", **_eap()),
    RoamCase("ft_eap_ds", "FT-EAP (EAP-TLS), FT over the DS", method="ft_ds", expect="ft_ds", **_eap()),
    RoamCase("full_eap", "WPA2-Enterprise, full EAP-TLS + 4-way on every roam", method="full",
             expect="full", roams=1, sessions=24, **_eap(ft=False)),
    # BTM: wpa_supplicant 2.10 keeps its current BSS when the candidate is no
    # better (equal hwsim signal and throughput), so AP2 is made the better
    # candidate by enabling HT (higher estimated throughput); one AP1 -> AP2
    # roam per session
    RoamCase("ft_psk_btm", "FT-PSK, 802.11k neighbor report + 802.11v BTM-steered roam",
             method="btm", expect="ft_air", ap2={"ieee80211n": "1"}, roams=1, sessions=10, **_psk()),
    # failure / fallback cases: one roam per session, AP1 -> AP2
    RoamCase("ft_md_mismatch", "FT-PSK, target AP in another mobility domain", method="ft_air",
             expect="fail", ap2={"mobility_domain": OTHER_MDID}, roams=1, sessions=5, **_psk()),
    RoamCase("ft_rrkey_mismatch", "FT-PSK, mismatched R0KH/R1KH keys between the APs",
             method="ft_air", expect="fail", rrkey_mismatch=True, roams=1, sessions=5, **_psk()),
    RoamCase("ft_disabled_target", "FT-PSK STA, target AP without 802.11r (WPA-PSK only)",
             method="ft_air", expect="full", ap2={"wpa_key_mgmt": "WPA-PSK", "_no_ft": "1"},
             roams=1, sessions=5, **_psk(sta_akm="FT-PSK WPA-PSK")),
]

ROAM_BY_NAME = {c.name: c for c in ROAM_CASES}
