"""wifi-security-lab: hwsim-based 802.11 security test bench.

Sub-modules:
    pcap      - classic libpcap file reader/writer (no external deps)
    radiotap  - radiotap header walker (flags, channel, signal)
    dot11     - 802.11 MAC header + management body parser
    eapol     - EAPOL / EAPOL-Key / EAP / SAE field decoders
    crypto    - PMK/PTK derivation and EAPOL-Key MIC verification
    analyze   - handshake extraction, timings and frame counts
"""

__version__ = "0.1.0"
