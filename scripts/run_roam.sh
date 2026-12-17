#!/usr/bin/env bash
# Roaming lab run: 3 hwsim radios -> roaming scenarios -> pytest -> results/roaming.*
#
#   scripts/run_roam.sh
#   WLAB_ROAM_CASES=ft_psk_air,full_psk scripts/run_roam.sh     # a subset
#
# Needs what scripts/run_lab.sh needs, and three hwsim radios (AP1, STA, AP2).
set -euo pipefail
cd "$(dirname "$0")/.."

radios() {
    python3 -c 'from wlab import lab; print(len(lab.hwsim_ifaces()["wlan"]))' 2>/dev/null || echo 0
}
if [ ! -d /sys/class/net/hwsim0 ]; then
    echo "[roam] loading mac80211_hwsim (3 radios)"
    sudo -n modprobe mac80211_hwsim radios=3
elif [ "$(radios)" -lt 3 ]; then
    echo "[roam] reloading mac80211_hwsim with 3 radios"
    sudo -n modprobe -r mac80211_hwsim
    sudo -n modprobe mac80211_hwsim radios=3
fi
[ -x .toolchain/root/usr/sbin/hostapd ] || scripts/fetch_tools.sh
scripts/gen_certs.sh >/dev/null
echo "[roam] fresh throwaway PKI in run/pki (gitignored)"

mkdir -p results
echo "[roam] running roaming scenarios"
# the recorded pytest output uses a neutral checkout path
WLAB_WRITE_ROAM=1 python3 -m pytest tests/lab/test_roaming.py -v -p no:cacheprovider 2>&1 \
    | sed "s#$PWD#/work/wifi-security-lab#g" | tee results/roam_lab_tests.txt
echo "[roam] tables written to results/roaming.md and results/roaming.json"
