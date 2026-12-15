"""Drive hostapd, wpa_supplicant, FreeRADIUS and tcpdump on
mac80211_hwsim radios for one scenario run.

Privileged steps (interface control, hostapd, wpa_supplicant, tcpdump)
go through `sudo -n`; FreeRADIUS runs as the invoking user on an
unprivileged loopback port.  Every process started here is tracked and
terminated in `Run.stop()`.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .cases import Case

REPO = Path(__file__).resolve().parent.parent
TC = REPO / ".toolchain" / "root"
RADIUS_PORT = 18120


class LabError(RuntimeError):
    pass


def _tool(name: str) -> str:
    for d in ("usr/sbin", "usr/bin", "sbin"):
        p = TC / d / name
        if p.exists():
            return str(p)
    p = shutil.which(name)
    if not p:
        raise LabError(f"{name} not found; run scripts/fetch_tools.sh")
    return p


def radius_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = f"{TC}/usr/lib/x86_64-linux-gnu:{TC}/usr/lib/freeradius"
    return env


def sudo(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-n", *args], check=check, capture_output=True, text=True)


def hwsim_ifaces() -> Dict[str, object]:
    """Return {'wlan': [...], 'monitor': 'hwsim0'} for interfaces backed by
    mac80211_hwsim, or raise LabError if the module is not loaded."""
    wl, mon = [], None
    for n in sorted(os.listdir("/sys/class/net")):
        real = os.path.realpath(f"/sys/class/net/{n}")
        if "mac80211_hwsim" in real or "hwsim" in real:
            if os.path.exists(f"/sys/class/net/{n}/phy80211"):
                wl.append(n)
        if n == "hwsim0":
            mon = n
    if len(wl) < 2 or mon is None:
        raise LabError("need >=2 mac80211_hwsim radios and hwsim0 "
                       "(sudo modprobe mac80211_hwsim radios=2)")
    return {"wlan": wl, "monitor": mon}


def lab_available() -> Optional[str]:
    """None if the lab can run here, else a reason string (for skips)."""
    try:
        hwsim_ifaces()
    except LabError as e:
        return str(e)
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        return "passwordless sudo not available"
    try:
        for t in ("hostapd", "wpa_supplicant", "tcpdump", "freeradius"):
            _tool(t)
    except LabError as e:
        return str(e)
    if not (REPO / "run" / "pki" / "labca" / "ca.pem").exists():
        return "PKI missing; run scripts/gen_certs.sh"
    return None


@dataclass
class RunResult:
    case: str
    iteration: int
    expect: str
    connected: bool
    outcome: str                         # connected | <failure event> | timeout
    sta_events: List[str] = field(default_factory=list)
    ap_events: List[str] = field(default_factory=list)
    radius_log: List[str] = field(default_factory=list)
    wall_connect_s: Optional[float] = None
    pcap: str = ""
    dir: str = ""
    ap_mac: str = ""
    sta_mac: str = ""

    def to_json(self) -> Dict:
        return asdict(self)


STA_TERMINAL = [
    ("CTRL-EVENT-CONNECTED", "connected"),
    ("CTRL-EVENT-EAP-FAILURE", "eap_failure"),
    ("reason=WRONG_KEY", "wrong_key"),
    ("CTRL-EVENT-SSID-TEMP-DISABLED", "temp_disabled"),
    ("CTRL-EVENT-ASSOC-REJECT", "assoc_reject"),
    ("CTRL-EVENT-AUTH-REJECT", "auth_reject"),
    ("skip RSN IE - no mgmt frame protection enabled but AP requires it", "pmf_bss_skipped"),
]

EVENT_RE = re.compile(r"(CTRL-EVENT-[A-Z-]+[^\n]*|(?<![A-Z])AP-[A-Z-]+[^\n]*|WPA: 4-Way Handshake failed[^\n]*"
                      r"|SAE: [^\n]*(?:mismatch|fail|Fail|reject)[^\n]*"
                      r"|skip RSN IE - [^\n]*|PMF required[^\n]*|RADIUS: No response[^\n]*"
                      r"|RADIUS: Resending RADIUS message[^\n]*|recvmsg\[RADIUS\]: [^\n]*|PMKSA-CACHE-ADDED[^\n]*)")


class Run:
    def __init__(self, case: Case, iteration: int, base: Path):
        self.case = case
        self.it = iteration
        self.dir = base / case.name / f"{iteration:02d}"
        if self.dir.exists():
            shutil.rmtree(self.dir, ignore_errors=True)
            if self.dir.exists():
                sudo("rm", "-rf", str(self.dir))
        self.dir.mkdir(parents=True)
        self.procs: List[subprocess.Popen] = []
        self.ifs = hwsim_ifaces()
        self.ap_if, self.sta_if = self.ifs["wlan"][0], self.ifs["wlan"][1]
        self.mon = self.ifs["monitor"]
        self.secret = secrets.token_hex(12)
        self.pki = REPO / "run" / "pki"

    # -- config writers -------------------------------------------------
    def _write_hostapd(self) -> Path:
        c = self.case
        lines = [f"interface={self.ap_if}", "driver=nl80211", f"ssid={c.ssid}",
                 "hw_mode=g", "channel=6", "beacon_int=100", "logger_stdout=-1",
                 "logger_stdout_level=1"]
        lines += [f"{k}={v}" for k, v in c.ap.items()]
        if c.mode == "eap":
            lines += ["own_ip_addr=127.0.0.1", "nas_identifier=wlab-ap",
                      "auth_server_addr=127.0.0.1", f"auth_server_port={RADIUS_PORT}",
                      f"auth_server_shared_secret={self.secret}",
                      "radius_retry_primary_interval=5"]
        p = self.dir / "hostapd.conf"
        p.write_text("\n".join(lines) + "\n")
        return p

    def _write_wpas(self) -> Path:
        c = self.case
        g = [f"{k}={v}" for k, v in c.sta_global.items()]
        net = [f'\tssid="{c.ssid}"', "\tscan_ssid=1"] + [f"\t{k}={v}" for k, v in c.sta.items()]
        if c.mode == "eap":
            net += [f'\tidentity="{c.client.replace("client-", "sta-")}@lab.test"',
                    f'\tca_cert="{self.pki}/labca/ca.pem"',
                    f'\tclient_cert="{self.pki}/{c.client}.pem"',
                    f'\tprivate_key="{self.pki}/{c.client}.key"',
                    '\tdomain_match="radius.lab.test"']
        p = self.dir / "wpa_supplicant.conf"
        p.write_text("\n".join(g + ["network={"] + net + ["}"]) + "\n")
        return p

    def _write_radius(self) -> Path:
        d = self.dir / "raddb"
        d.mkdir()
        (d / "dictionary").write_text("")
        conf = f"""
prefix = {TC}/usr
raddbdir = {d}
confdir = ${{raddbdir}}
logdir = {self.dir}
run_dir = {self.dir}
db_dir = {self.dir}
libdir = {TC}/usr/lib/freeradius
pidfile = {self.dir}/radiusd.pid
name = radiusd
max_request_time = 30
cleanup_delay = 2
max_requests = 256
hostname_lookups = no
correct_escapes = true
log {{
    destination = files
    file = {self.dir}/radius.log
    auth = yes
    auth_badpass = no
    auth_goodpass = no
}}
security {{
    allow_core_dumps = no
    max_attributes = 200
    reject_delay = 0
    status_server = no
}}
thread pool {{
    start_servers = 1
    max_servers = 4
    min_spare_servers = 1
    max_spare_servers = 2
    max_requests_per_server = 0
}}
client lab {{
    ipaddr = 127.0.0.1
    secret = {self.secret}
    require_message_authenticator = yes
}}
modules {{
    eap {{
        default_eap_type = tls
        timer_expire = 60
        ignore_unknown_eap_types = no
        max_sessions = 64
        tls-config tls-common {{
            private_key_file = {self.pki}/server.key
            certificate_file = {self.pki}/server.pem
            ca_file = {self.pki}/labca/ca.pem
            ca_path = {self.pki}/cadir
            check_crl = yes
            cipher_list = "DEFAULT"
            ecdh_curve = "prime256v1"
            tls_min_version = "1.2"
            tls_max_version = "1.2"
            cache {{
                enable = no
            }}
        }}
        tls {{
            tls = tls-common
        }}
    }}
}}
server default {{
    listen {{
        type = auth
        ipaddr = 127.0.0.1
        port = {RADIUS_PORT}
    }}
    authorize {{
        eap {{
            ok = return
        }}
    }}
    authenticate {{
        eap
    }}
}}
"""
        (d / "radiusd.conf").write_text(conf)
        return d

    # -- process helpers -------------------------------------------------
    def _spawn(self, argv: List[str], log: Path, root: bool = True,
               env: Optional[Dict[str, str]] = None) -> subprocess.Popen:
        fh = open(log, "wb")
        cmd = (["sudo", "-n"] + argv) if root else argv
        p = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, env=env,
                             start_new_session=True)
        p._wlab_log = fh  # type: ignore[attr-defined]
        self.procs.append(p)
        return p

    @staticmethod
    def _wait_for(path: Path, needles, timeout: float) -> Optional[str]:
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                txt = path.read_text(errors="replace")
            except FileNotFoundError:
                txt = ""
            for n in needles:
                if n in txt:
                    return n
            time.sleep(0.05)
        return None

    def _reset_ifaces(self) -> None:
        for i in (self.ap_if, self.sta_if):
            sudo("ip", "link", "set", i, "down", check=False)
        sudo("ip", "link", "set", self.mon, "up")

    def _mac(self, ifname: str) -> str:
        return Path(f"/sys/class/net/{ifname}/address").read_text().strip()

    # -- main ------------------------------------------------------------
    def execute(self) -> RunResult:
        c = self.case
        res = RunResult(c.name, self.it, c.expect, False, "timeout",
                        dir=str(self.dir), pcap=str(self.dir / "capture.pcap"),
                        ap_mac=self._mac(self.ap_if), sta_mac=self._mac(self.sta_if))
        try:
            self._reset_ifaces()
            if c.mode == "eap" and c.radius == "up":
                d = self._write_radius()
                env = radius_env()
                self._spawn([_tool("freeradius"), "-f", "-d", str(d), "-D",
                             f"{TC}/usr/share/freeradius", "-l", str(self.dir / "radius.out"), "-xx"],
                            self.dir / "radius.stdout", root=False, env=env)
                if not self._wait_for(self.dir / "radius.out", ["Ready to process requests"], 10):
                    raise LabError("freeradius did not start: see " + str(self.dir / "radius.out"))
            pcap = self.dir / "capture.pcap"
            self._spawn([_tool("tcpdump"), "-i", self.mon, "--immediate-mode", "-U", "-s", "0", "-Z", getpass.getuser(),
                         "-w", str(pcap)], self.dir / "tcpdump.out")
            if not self._wait_for(self.dir / "tcpdump.out", ["listening on"], 5):
                raise LabError("tcpdump did not start")
            hp = self._write_hostapd()
            self._spawn([_tool("hostapd"), "-t", "-d", str(hp)], self.dir / "hostapd.log")
            if self._wait_for(self.dir / "hostapd.log", ["AP-ENABLED"], 10) is None:
                raise LabError("hostapd did not enable the AP")
            wp = self._write_wpas()
            t_start = time.time()
            self._spawn([_tool("wpa_supplicant"), "-t", "-d", "-D", "nl80211", "-i", self.sta_if,
                         "-c", str(wp)], self.dir / "wpa_supplicant.log")
            hit = self._wait_for(self.dir / "wpa_supplicant.log",
                                 [n for n, _ in STA_TERMINAL], c.timeout)
            if hit is not None:
                res.outcome = dict(STA_TERMINAL)[hit]
                res.connected = res.outcome == "connected"
                if res.connected:
                    res.wall_connect_s = round(time.time() - t_start, 3)
            # let the group-key handshake / retries / deauth land in the pcap
            time.sleep(c.settle if c.settle is not None else (1.0 if res.connected else 0.5))
        finally:
            self.stop()
        res.sta_events = _events(self.dir / "wpa_supplicant.log")
        res.ap_events = _events(self.dir / "hostapd.log")
        res.radius_log = _radius_lines(self.dir / "radius.out")
        (self.dir / "result.json").write_text(json.dumps(res.to_json(), indent=2))
        return res

    def stop(self) -> None:
        for p in reversed(self.procs):
            if p.poll() is None:
                try:
                    # sudo relays SIGTERM to its child
                    p.send_signal(signal.SIGTERM)
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    sudo("kill", "-9", "--", f"-{p.pid}", check=False)
                    p.kill()
                    p.wait(timeout=5)
            p._wlab_log.close()  # type: ignore[attr-defined]
        self.procs.clear()
        for i in (self.ap_if, self.sta_if):
            sudo("ip", "link", "set", i, "down", check=False)


def _events(path: Path) -> List[str]:
    try:
        txt = path.read_text(errors="replace")
    except FileNotFoundError:
        return []
    out = []
    for m in EVENT_RE.finditer(txt):
        s = m.group(0).strip()
        if not out or out[-1] != s:
            out.append(s)
    return out[:60]


RADIUS_RE = re.compile(r"(Login OK[^\n]*|Login incorrect[^\n]*|OpenSSL says error[^\n]*"
                       r"|send TLS 1\.\d Alert[^\n]*)")


def _radius_lines(path: Path) -> List[str]:
    try:
        txt = path.read_text(errors="replace")
    except FileNotFoundError:
        return []
    return [m.group(0).strip() for m in RADIUS_RE.finditer(txt)][:30]


def run_case(case: Case, iteration: int, base: Path) -> RunResult:
    return Run(case, iteration, base).execute()
