"""Roaming runs on mac80211_hwsim: two APs (one hostapd process, two
radios, same SSID and mobility domain) and one STA (wpa_supplicant).

Same privilege model as wlab.lab: hostapd, wpa_supplicant and tcpdump are
started with `sudo -n`, interfaces are brought up/down with `sudo -n ip
link`, and only hwsim interfaces are touched.  To trigger roams the
daemons get a control interface in the run directory, owned by the
invoking user's group, and the lab talks to it as that user (no sudo).

Both APs live in one hostapd process so that the FT Remote Request
Broker messages (PMK-R1 pull, FT-over-DS forwarding) are delivered
between the two BSSs inside hostapd; no bridge or wired DS is needed.
"""

from __future__ import annotations

import getpass
import grp
import json
import os
import re
import secrets
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import lab
from .lab import LabError, _tool
from .roam_cases import CHANNELS, MDID, RoamCase


class Ctrl:
    """Minimal hostapd / wpa_supplicant control-interface client."""

    _n = 0

    def __init__(self, path: Path, local_dir: Path):
        Ctrl._n += 1
        self.local = local_dir / f"cli{os.getpid()}_{Ctrl._n}"
        if self.local.exists():
            self.local.unlink()
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.s.bind(str(self.local))
        self.s.connect(str(path))
        self.s.settimeout(5)

    def request(self, cmd: str) -> str:
        self.s.send(cmd.encode())
        while True:
            r = self.s.recv(65536).decode(errors="replace")
            if not r.startswith("<"):        # skip unsolicited events
                return r

    def close(self) -> None:
        self.s.close()
        try:
            self.local.unlink()
        except FileNotFoundError:
            pass


class DataProbe:
    """Sends one small UDP datagram to ff02::1 on the STA interface every
    `interval` seconds (unprivileged socket), so the capture shows when the
    STA's protected data path through the new AP is up again."""

    def __init__(self, ifname: str, interval: float = 0.001):
        self.ifindex = socket.if_nametoindex(ifname)
        self.interval = interval
        self._stop = threading.Event()
        self._t: Optional[threading.Thread] = None
        self.sent = 0

    def _loop(self) -> None:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            while not self._stop.is_set():
                try:
                    s.sendto(b"wlab-roam-probe", ("ff02::1", 9, 0, self.ifindex))
                    self.sent += 1
                except OSError:
                    pass
                time.sleep(self.interval)
        finally:
            s.close()

    def start(self) -> None:
        self._stop.clear()
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def stop(self) -> None:
        self._stop.set()
        if self._t:
            self._t.join(timeout=2)


@dataclass
class RoamAttempt:
    index: int
    trigger: str                  # the control command that started it
    src: str
    dst: str
    t_cmd: float                  # wall clock (same clock as pcap timestamps)
    outcome: str = "timeout"      # connected | connected_other | <event> | timeout
    wall_ms: Optional[float] = None   # command -> CTRL-EVENT-CONNECTED (supplicant log)
    events: List[str] = field(default_factory=list)


@dataclass
class RoamRunResult:
    case: str
    session: int
    expect: str
    connected: bool               # initial connection
    ap1: str = ""
    ap2: str = ""
    sta_mac: str = ""
    first_bssid: str = ""
    attempts: List[Dict] = field(default_factory=list)
    sta_events: List[str] = field(default_factory=list)
    ap_events: List[str] = field(default_factory=list)
    radius_log: List[str] = field(default_factory=list)
    pcap: str = ""
    dir: str = ""
    nas_ids: Dict[str, str] = field(default_factory=dict)
    capture_drops: int = 0            # "packets dropped by kernel" reported by tcpdump

    def to_json(self) -> Dict:
        return asdict(self)


ROAM_FAIL_EVENTS = ["CTRL-EVENT-AUTH-REJECT", "CTRL-EVENT-ASSOC-REJECT", "CTRL-EVENT-DISCONNECTED"]


def roam_available() -> Optional[str]:
    r = lab.lab_available()
    if r:
        return r
    if len(lab.hwsim_ifaces()["wlan"]) < 3:
        return "need 3 mac80211_hwsim radios (sudo modprobe mac80211_hwsim radios=3)"
    return None


class RoamRun(lab.Run):
    def __init__(self, case: RoamCase, session: int, base: Path):
        super().__init__(case, session, base)   # type: ignore[arg-type]
        if len(self.ifs["wlan"]) < 3:
            raise LabError("need 3 mac80211_hwsim radios")
        # AP1 = first radio, STA = second (as in wlab.lab), AP2 = third
        self.ap2_if = self.ifs["wlan"][2]
        self.ctrl_dir = self.dir / "ctrl"
        self.rrkey = secrets.token_hex(32)
        self.rrkey_other = secrets.token_hex(32)
        self.group = grp.getgrgid(os.getgid()).gr_name

    # -- configs ---------------------------------------------------------
    def _ap_conf(self, idx: int, me: str, peer: str) -> Path:
        c: RoamCase = self.case          # type: ignore[assignment]
        iface = self.ap_if if idx == 1 else self.ap2_if
        sec = dict(c.ap)
        if idx == 2:
            sec.update(c.ap2)
        no_ft = sec.pop("_no_ft", None) is not None or not c.ft
        mdid = sec.pop("mobility_domain", MDID)
        lines = [f"interface={iface}", "driver=nl80211", f"ssid={c.ssid}", "hw_mode=g",
                 f"channel={CHANNELS[idx - 1]}", "beacon_int=100", "logger_stdout=-1",
                 "logger_stdout_level=1", f"ctrl_interface={self.ctrl_dir}",
                 f"ctrl_interface_group={self.group}",
                 "rrm_neighbor_report=1", "bss_transition=1"]
        lines += [f"{k}={v}" for k, v in sec.items()]
        nas = f"ap{idx}.wlab.test"
        lines.append(f"nas_identifier={nas}")
        if not no_ft:
            key_me = self.rrkey
            # AP2 holds a different key for the AP1 <-> AP2 pair when testing a mismatch
            key = self.rrkey_other if (c.rrkey_mismatch and idx == 2) else key_me
            peer_nas = f"ap{3 - idx}.wlab.test"
            lines += [f"mobility_domain={mdid}", f"r1_key_holder={me.replace(':', '')}",
                      f"ft_over_ds={1 if c.method == 'ft_ds' else 0}",
                      "ft_psk_generate_local=0", "pmk_r1_push=0", "reassociation_deadline=1000",
                      f"r0kh={peer} {peer_nas} {key}", f"r1kh={peer} {peer} {key}"]
        if c.mode == "eap":
            lines += ["own_ip_addr=127.0.0.1", "auth_server_addr=127.0.0.1",
                      f"auth_server_port={lab.RADIUS_PORT}",
                      f"auth_server_shared_secret={self.secret}",
                      "radius_retry_primary_interval=5"]
        p = self.dir / f"hostapd{idx}.conf"
        p.write_text("\n".join(lines) + "\n")
        return p

    def _sta_conf(self, hint: str) -> Path:
        c: RoamCase = self.case          # type: ignore[assignment]
        g = [f"ctrl_interface=DIR={self.ctrl_dir} GROUP={self.group}"]
        net = [f'\tssid="{c.ssid}"', "\tscan_ssid=1", f"\tbssid_hint={hint}"]
        net += [f"\t{k}={v}" for k, v in c.sta.items()]
        if c.mode == "eap":
            net += [f'\tidentity="{c.client.replace("client-", "sta-")}@lab.test"',
                    f'\tca_cert="{self.pki}/labca/ca.pem"',
                    f'\tclient_cert="{self.pki}/{c.client}.pem"',
                    f'\tprivate_key="{self.pki}/{c.client}.key"',
                    '\tdomain_match="radius.lab.test"']
        p = self.dir / "wpa_supplicant.conf"
        p.write_text("\n".join(g + ["network={"] + net + ["}"]) + "\n")
        return p

    def _reset_ifaces(self) -> None:
        for i in (self.ap_if, self.sta_if, self.ap2_if):
            lab.sudo("ip", "link", "set", i, "down", check=False)
        lab.sudo("ip", "link", "set", self.mon, "up")

    def stop(self) -> None:
        super().stop()
        lab.sudo("ip", "link", "set", self.ap2_if, "down", check=False)

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def _size(p: Path) -> int:
        try:
            return p.stat().st_size
        except FileNotFoundError:
            return 0

    @staticmethod
    def _wait_after(path: Path, offset: int, needles: List[str], timeout: float):
        """First needle found in the log after byte `offset`; returns
        (needle, line, wall time when seen) or (None, None, None)."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            with open(path, "rb") as fh:
                fh.seek(offset)
                txt = fh.read().decode(errors="replace")
            best = None
            for n in needles:
                i = txt.find(n)
                if i >= 0 and (best is None or i < best[0]):
                    best = (i, n)
            if best is not None:
                i, n = best
                line = txt[i:txt.find("\n", i) if "\n" in txt[i:] else len(txt)]
                return n, line, time.time()
            time.sleep(0.005)
        return None, None, None

    def _ll_ready(self, timeout: float = 5.0) -> bool:
        """Wait for a non-tentative IPv6 link-local address on the STA."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            for line in Path("/proc/net/if_inet6").read_text().splitlines():
                f = line.split()
                if f[-1] == self.sta_if and f[0].startswith("fe80") and not int(f[4], 16) & 0x40:
                    return True
            time.sleep(0.1)
        return False

    # -- main ------------------------------------------------------------
    def execute(self) -> RoamRunResult:
        c: RoamCase = self.case          # type: ignore[assignment]
        ap1, ap2, sta = self._mac(self.ap_if), self._mac(self.ap2_if), self._mac(self.sta_if)
        res = RoamRunResult(c.name, self.it, c.expect, False, ap1=ap1, ap2=ap2, sta_mac=sta,
                            dir=str(self.dir), pcap=str(self.dir / "capture.pcap"),
                            nas_ids={ap1: "ap1.wlab.test", ap2: "ap2.wlab.test"})
        clients: List[Ctrl] = []
        try:
            self._reset_ifaces()
            self.ctrl_dir.mkdir()
            if c.mode == "eap" and c.radius == "up":
                d = self._write_radius()
                self._spawn([_tool("freeradius"), "-f", "-d", str(d), "-D",
                             f"{lab.TC}/usr/share/freeradius", "-l", str(self.dir / "radius.out"), "-xx"],
                            self.dir / "radius.stdout", root=False, env=lab.radius_env())
                if not self._wait_for(self.dir / "radius.out", ["Ready to process requests"], 10):
                    raise LabError("freeradius did not start")
            self._spawn([_tool("tcpdump"), "-i", self.mon, "--immediate-mode", "-U", "-s", "0",
                         "-Z", getpass.getuser(), "-w", str(self.dir / "capture.pcap")],
                        self.dir / "tcpdump.out")
            if not self._wait_for(self.dir / "tcpdump.out", ["listening on"], 5):
                raise LabError("tcpdump did not start")
            h1, h2 = self._ap_conf(1, ap1, ap2), self._ap_conf(2, ap2, ap1)
            hlog = self.dir / "hostapd.log"
            # -K: include key material in the debug log (throwaway lab keys,
            # run/ is gitignored); used to check FT-SAE / FT-EAP offline
            self._spawn([_tool("hostapd"), "-t", "-d", "-K", str(h1), str(h2)], hlog)
            t0 = time.monotonic()
            while time.monotonic() - t0 < 10:
                txt = hlog.read_text(errors="replace") if hlog.exists() else ""
                if f"{self.ap_if}: AP-ENABLED" in txt and f"{self.ap2_if}: AP-ENABLED" in txt:
                    break
                time.sleep(0.05)
            else:
                raise LabError("hostapd did not enable both APs")
            if c.method == "btm":
                # AP2 is the better (HT) candidate: keep it off until the STA
                # has associated with AP1, so the steered roam is AP1 -> AP2
                h2c = Ctrl(self.ctrl_dir / self.ap2_if, self.ctrl_dir)
                r = h2c.request("DISABLE")
                h2c.close()
                if not r.startswith("OK"):
                    raise LabError(f"AP2 DISABLE failed: {r}")
            wlog = self.dir / "wpa_supplicant.log"
            self._spawn([_tool("wpa_supplicant"), "-t", "-d", "-K", "-D", "nl80211", "-i", self.sta_if,
                         "-c", str(self._sta_conf(ap1))], wlog)
            n, line, _ = self._wait_after(wlog, 0, ["CTRL-EVENT-CONNECTED"], c.timeout)
            if n is None:
                raise LabError("initial connection failed: see " + str(wlog))
            res.connected = True
            cur = line.split("Connection to ")[1].split()[0]
            res.first_bssid = cur
            if c.method == "btm":
                hoff = self._size(hlog)
                h2c = Ctrl(self.ctrl_dir / self.ap2_if, self.ctrl_dir)
                r = h2c.request("ENABLE")
                h2c.close()
                if not r.startswith("OK") or self._wait_after(
                        hlog, hoff, [f"{self.ap2_if}: AP-ENABLED"], 10)[0] is None:
                    raise LabError(f"AP2 ENABLE failed: {r}")
            time.sleep(1.0)
            if not self._ll_ready():
                raise LabError("no IPv6 link-local address on the STA")
            wcli = Ctrl(self.ctrl_dir / self.sta_if, self.ctrl_dir)
            clients.append(wcli)
            hcli = {ap1: Ctrl(self.ctrl_dir / self.ap_if, self.ctrl_dir),
                    ap2: Ctrl(self.ctrl_dir / self.ap2_if, self.ctrl_dir)}
            clients += list(hcli.values())
            if c.method == "btm":
                # each AP learns the other's own Neighbor Report entry
                own = {b: h.request("SHOW_NEIGHBOR").strip() for b, h in hcli.items()}
                for b, h in hcli.items():
                    other = own[ap2 if b == ap1 else ap1]
                    obssid, rest = other.split(" ", 1)
                    nr = rest.split("nr=")[1].split()[0]
                    r = h.request(f'SET_NEIGHBOR {obssid} ssid="{c.ssid}" nr={nr}')
                    if not r.startswith("OK"):
                        raise LabError(f"SET_NEIGHBOR failed: {r}")
                res.nas_ids["neighbor_nr"] = json.dumps(own)
            probe = DataProbe(self.sta_if)
            for i in range(c.roams):
                dst = ap2 if cur == ap1 else ap1
                off = self._size(wlog)
                probe.start()
                time.sleep(0.02)                       # data path via the current AP first
                att = RoamAttempt(i, "", cur, dst, 0.0)
                st = dict(l.split("=", 1) for l in wcli.request("STATUS").splitlines() if "=" in l)
                if st.get("bssid") != cur:
                    att = RoamAttempt(i, "", cur, dst, time.time(),
                                      outcome="precondition: STA on " + str(st.get("bssid")))
                    probe.stop()
                    res.attempts.append(asdict(att))
                    break
                if c.method == "btm":
                    # scan AP2's channel so the BSS table has the candidate.
                    # TYPE=ONLY: update scan results without network selection
                    # (a normal scan lets wpa_supplicant move to the better HT
                    # AP2 on its own, before any BTM Request)
                    wcli.request(f"SCAN TYPE=ONLY freq={2407 + 5 * CHANNELS[1]}")
                    self._wait_after(wlog, off, ["CTRL-EVENT-SCAN-RESULTS"], 10)
                    off = self._size(wlog)
                    rep = wcli.request("NEIGHBOR_REP_REQUEST")
                    nn, _, _ = self._wait_after(wlog, off, ["RRM-NEIGHBOR-REP-RECEIVED"], 3)
                    att.events.append(f"NEIGHBOR_REP_REQUEST -> {rep.strip()} / "
                                      f"{nn or 'no RRM-NEIGHBOR-REP-RECEIVED'}")
                    nr = json.loads(res.nas_ids["neighbor_nr"])[dst].split("nr=")[1].split()[0]
                    info, opc, ch, phy = nr[12:20], nr[20:22], nr[22:24], nr[24:26]
                    binfo = int.from_bytes(bytes.fromhex(info), "little")
                    # one candidate (the other AP) with BSS Transition Candidate
                    # Preference 255, and Disassociation Imminent: with equal
                    # hwsim signal the STA would otherwise keep its current BSS
                    cmd = (f"BSS_TM_REQ {sta} pref=1 abridged=1 disassoc_imminent=1 "
                           f"disassoc_timer=100 valid_int=255 "
                           f"neighbor={dst},0x{binfo:08x},{int(opc, 16)},{int(ch, 16)},{int(phy, 16)},0301ff")
                    att.trigger = cmd
                    att.t_cmd = time.time()
                    r = hcli[cur].request(cmd)
                else:
                    verb = "FT_DS" if c.method == "ft_ds" else "ROAM"
                    att.trigger = f"{verb} {dst}"
                    att.t_cmd = time.time()
                    r = wcli.request(att.trigger)
                if not r.startswith("OK"):
                    att.outcome = "command_failed:" + r.strip()
                    probe.stop()
                    res.attempts.append(asdict(att))
                    break
                needles = [f"CTRL-EVENT-CONNECTED - Connection to {dst}",
                           f"CTRL-EVENT-CONNECTED - Connection to {cur}"] + ROAM_FAIL_EVENTS
                n, line, seen = self._wait_after(wlog, off, needles, c.roam_timeout)
                if n is not None and n.startswith("CTRL-EVENT-CONNECTED"):
                    att.outcome = "connected" if dst in n else "connected_other"
                    att.wall_ms = round((seen - att.t_cmd) * 1000.0, 3)
                elif n is not None:
                    att.outcome = n.replace("CTRL-EVENT-", "").lower()
                    att.events.append(line.strip())
                    # let the STA settle (it may reconnect on its own)
                    n2, line2, _ = self._wait_after(wlog, off, ["CTRL-EVENT-CONNECTED"], c.roam_timeout)
                    if line2:
                        att.events.append(line2.strip())
                time.sleep(0.25)                       # data through the new AP
                probe.stop()
                res.attempts.append(asdict(att))
                if att.outcome == "connected":
                    cur = dst
                elif att.outcome != "connected_other":
                    break
                time.sleep(0.3)
            time.sleep(c.settle if c.settle is not None else 0.5)
        finally:
            for cl in clients:
                cl.close()
            self.stop()
        res.sta_events = lab._events(self.dir / "wpa_supplicant.log")
        res.ap_events = lab._events(self.dir / "hostapd.log")
        res.radius_log = lab._radius_lines(self.dir / "radius.out")
        res.capture_drops = tcpdump_drops(self.dir / "tcpdump.out")
        (self.dir / "result.json").write_text(json.dumps(res.to_json(), indent=2))
        return res


def tcpdump_drops(path: Path) -> int:
    try:
        m = re.search(r"(\d+) packets? dropped by kernel", path.read_text(errors="replace"))
    except FileNotFoundError:
        return 0
    return int(m.group(1)) if m else 0


def run_roam_case(case: RoamCase, session: int, base: Path) -> RoamRunResult:
    return RoamRun(case, session, base).execute()
