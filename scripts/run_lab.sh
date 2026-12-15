#!/usr/bin/env bash
# Full lab run: hwsim radios -> scenarios -> pytest -> results/.
#
#   scripts/run_lab.sh            # 5 repetitions per case (default)
#   WLAB_REPEAT=1 scripts/run_lab.sh
#
# Needs: a kernel with CONFIG_MAC80211_HWSIM, passwordless sudo (for
# interface control, hostapd, wpa_supplicant and tcpdump), python3+pytest.
set -euo pipefail
cd "$(dirname "$0")/.."

export WLAB_REPEAT="${WLAB_REPEAT:-5}"

if [ ! -d /sys/class/net/hwsim0 ]; then
    echo "[lab] loading mac80211_hwsim (2 radios)"
    sudo -n modprobe mac80211_hwsim radios=2
fi
[ -x .toolchain/root/usr/sbin/hostapd ] || scripts/fetch_tools.sh
scripts/gen_certs.sh >/dev/null
echo "[lab] fresh throwaway PKI in run/pki (gitignored)"

mkdir -p results
python3 -m pytest tests/unit -q 2>&1 | tee results/unit_tests.txt
echo "[lab] running scenarios x${WLAB_REPEAT}"
WLAB_WRITE_RESULTS=1 python3 -m pytest tests/lab -v -p no:cacheprovider 2>&1 \
    | tee results/lab_tests.txt
echo "[lab] tables written to results/"
