"""
=============================================================
  ARP Handling in SDN Networks - SDN Controller Simulation
=============================================================
  Features:
    - Intercept ARP packets (Request & Reply)
    - Generate ARP responses (Proxy ARP)
    - Enable Host Discovery
    - Validate Communication
=============================================================
"""

import time
import random
import threading
import struct
import socket
from collections import defaultdict
from datetime import datetime


# ─────────────────────────────────────────────
#  ANSI Colors for terminal output
# ─────────────────────────────────────────────
class Color:
    HEADER  = '\033[95m'
    BLUE    = '\033[94m'
    CYAN    = '\033[96m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    RED     = '\033[91m'
    BOLD    = '\033[1m'
    RESET   = '\033[0m'
    WHITE   = '\033[97m'
    MAGENTA = '\033[35m'

def ts():
    """Timestamp for log lines."""
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]

def log(tag, msg, color=Color.WHITE):
    print(f"{Color.BOLD}{color}[{ts()}] [{tag:^18}]{Color.RESET} {color}{msg}{Color.RESET}")

def separator(title="", char="═", width=66):
    if title:
        pad = (width - len(title) - 2) // 2
        print(f"\n{Color.BOLD}{Color.CYAN}{char * pad} {title} {char * (width - pad - len(title) - 2)}{Color.RESET}\n")
    else:
        print(f"{Color.CYAN}{char * width}{Color.RESET}")


# ─────────────────────────────────────────────
#  ARP Packet Structure
# ─────────────────────────────────────────────
ARP_REQUEST = 1
ARP_REPLY   = 2

class ARPPacket:
    def __init__(self, op, sender_mac, sender_ip, target_mac, target_ip, in_port=None, dpid=None):
        self.op          = op
        self.sender_mac  = sender_mac
        self.sender_ip   = sender_ip
        self.target_mac  = target_mac
        self.target_ip   = target_ip
        self.in_port     = in_port
        self.dpid        = dpid
        self.timestamp   = time.time()

    def op_str(self):
        return "REQUEST" if self.op == ARP_REQUEST else "REPLY"

    def __str__(self):
        return (f"ARP {self.op_str()} | "
                f"{self.sender_ip} ({self.sender_mac}) → "
                f"{self.target_ip} ({self.target_mac}) | "
                f"Port:{self.in_port} DPID:{self.dpid}")


# ─────────────────────────────────────────────
#  SDN Network Topology
# ─────────────────────────────────────────────
class SDNNetwork:
    """
    Simulated SDN network:
      Switch DPID 1  ─── ports 1,2,3
        ├─ Port 1 → Host H1  10.0.0.1  aa:bb:cc:dd:00:01
        ├─ Port 2 → Host H2  10.0.0.2  aa:bb:cc:dd:00:02
        └─ Port 3 → Host H3  10.0.0.3  aa:bb:cc:dd:00:03
    """
    HOSTS = {
        "10.0.0.1": {"mac": "aa:bb:cc:dd:00:01", "name": "H1", "port": 1},
        "10.0.0.2": {"mac": "aa:bb:cc:dd:00:02", "name": "H2", "port": 2},
        "10.0.0.3": {"mac": "aa:bb:cc:dd:00:03", "name": "H3", "port": 3},
    }
    SWITCH_DPID = 1
    BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


# ─────────────────────────────────────────────
#  SDN ARP Controller (Ryu-style logic)
# ─────────────────────────────────────────────
class SDNARPController:
    def __init__(self):
        # ARP Table: ip → (mac, port, last_seen)
        self.arp_table      = {}
        # Host discovery log
        self.discovered     = {}
        # Packet stats
        self.stats          = defaultdict(int)
        # Pending ARP requests
        self.pending        = {}
        # Lock for thread safety
        self.lock           = threading.Lock()

        separator("SDN ARP CONTROLLER STARTING")
        log("CONTROLLER", "Ryu-style SDN ARP Controller initialised", Color.GREEN)
        log("CONTROLLER", f"Managing Switch DPID: {SDNNetwork.SWITCH_DPID}", Color.GREEN)
        log("CONTROLLER", "Modes: Proxy ARP | Host Discovery | Flood Control", Color.GREEN)
        separator()

    # ── Core: Packet-In handler ──────────────────
    def packet_in(self, pkt: ARPPacket):
        """
        Called when switch sends ARP packet to controller.
        Mirrors Ryu's @set_ev_cls(ofp_event.EventOFPPacketIn) handler.
        """
        self.stats['total_in'] += 1
        log("PACKET-IN", f"Switch DPID:{pkt.dpid} Port:{pkt.in_port} → {pkt}", Color.YELLOW)

        # Step 1 – Intercept
        self._intercept(pkt)

        # Step 2 – Learn sender
        self._learn_host(pkt.sender_ip, pkt.sender_mac, pkt.in_port, pkt.dpid)

        # Step 3 – Handle by type
        if pkt.op == ARP_REQUEST:
            self._handle_request(pkt)
        elif pkt.op == ARP_REPLY:
            self._handle_reply(pkt)

    # ── Step 1: Intercept ────────────────────────
    def _intercept(self, pkt: ARPPacket):
        self.stats[f'arp_{pkt.op_str().lower()}'] += 1
        log("INTERCEPT", f"✔ ARP {pkt.op_str()} captured from {pkt.sender_ip}", Color.CYAN)
        log("INTERCEPT", f"  Src MAC: {pkt.sender_mac}  Target IP: {pkt.target_ip}", Color.CYAN)

    # ── Step 2: Host Discovery ───────────────────
    def _learn_host(self, ip, mac, port, dpid):
        with self.lock:
            is_new = ip not in self.discovered
            self.discovered[ip] = {
                "mac": mac, "port": port, "dpid": dpid,
                "first_seen": self.discovered.get(ip, {}).get("first_seen", ts()),
                "last_seen": ts()
            }
            self.arp_table[ip] = (mac, port)

        if is_new:
            self.stats['hosts_discovered'] += 1
            log("HOST DISCOVERY", f"★ NEW HOST → {ip}  MAC:{mac}  Port:{port}", Color.GREEN)
            log("HOST DISCOVERY", f"  Total hosts discovered: {len(self.discovered)}", Color.GREEN)
        else:
            log("HOST DISCOVERY", f"↻ Known host refreshed → {ip}  MAC:{mac}", Color.MAGENTA)

    # ── Step 3a: Handle ARP Request ─────────────
    def _handle_request(self, pkt: ARPPacket):
        target_ip = pkt.target_ip
        separator(f"ARP REQUEST  {pkt.sender_ip} → Who has {target_ip}?", "─")

        if target_ip in self.arp_table:
            # Proxy ARP — controller answers directly
            known_mac, known_port = self.arp_table[target_ip]
            log("PROXY ARP", f"Target {target_ip} known! Generating ARP reply…", Color.GREEN)
            self._send_arp_reply(
                dpid=pkt.dpid,
                out_port=pkt.in_port,
                sender_mac=known_mac,
                sender_ip=target_ip,
                target_mac=pkt.sender_mac,
                target_ip=pkt.sender_ip,
            )
            self.stats['proxy_replies'] += 1
        else:
            # Flood — target unknown
            log("FLOOD", f"Target {target_ip} unknown → flooding all ports", Color.YELLOW)
            self._flood(pkt)
            self.pending[target_ip] = pkt
            self.stats['flooded'] += 1

    # ── Step 3b: Handle ARP Reply ────────────────
    def _handle_reply(self, pkt: ARPPacket):
        separator(f"ARP REPLY  {pkt.sender_ip} → {pkt.target_ip}", "─")
        log("ARP REPLY", f"{pkt.sender_ip} is at {pkt.sender_mac}", Color.GREEN)

        # Forward reply to original requester
        if pkt.target_ip in self.arp_table:
            _, out_port = self.arp_table[pkt.target_ip]
            log("FORWARD", f"Forwarding reply to {pkt.target_ip} via Port:{out_port}", Color.CYAN)
            self.stats['replies_forwarded'] += 1
        else:
            log("FORWARD", "Requester not in ARP table — flooding reply", Color.YELLOW)
            self._flood(pkt)

        # Resolve any pending request
        if pkt.sender_ip in self.pending:
            log("RESOLVE", f"✔ Pending request for {pkt.sender_ip} resolved!", Color.GREEN)
            del self.pending[pkt.sender_ip]

    # ── Generate & Send ARP Reply ────────────────
    def _send_arp_reply(self, dpid, out_port, sender_mac, sender_ip, target_mac, target_ip):
        reply = ARPPacket(
            op=ARP_REPLY,
            sender_mac=sender_mac,
            sender_ip=sender_ip,
            target_mac=target_mac,
            target_ip=target_ip,
            in_port=out_port,
            dpid=dpid,
        )
        log("GENERATE", f"Crafting ARP reply packet…", Color.BLUE)
        log("GENERATE", f"  Ether: src={sender_mac}  dst={target_mac}", Color.BLUE)
        log("GENERATE", f"  ARP:   op=REPLY  spa={sender_ip}  tpa={target_ip}", Color.BLUE)
        log("GENERATE", f"  sha={sender_mac}  tha={target_mac}", Color.BLUE)
        log("SEND", f"▶ Packet-Out → Switch DPID:{dpid}  Port:{out_port}", Color.GREEN)

    # ── Flood to all ports ───────────────────────
    def _flood(self, pkt: ARPPacket):
        all_ports = [h["port"] for h in SDNNetwork.HOSTS.values()
                     if h["port"] != pkt.in_port]
        log("FLOOD", f"Sending to ports: {all_ports}", Color.YELLOW)

    # ── Communication Validation ─────────────────
    def validate_communication(self, ip_a, ip_b):
        separator(f"VALIDATE  {ip_a}  ↔  {ip_b}", "─")
        ok_a = ip_a in self.arp_table
        ok_b = ip_b in self.arp_table

        if ok_a:
            mac_a, port_a = self.arp_table[ip_a]
            log("VALIDATE", f"✔ {ip_a} reachable → MAC:{mac_a}  Port:{port_a}", Color.GREEN)
        else:
            log("VALIDATE", f"✘ {ip_a} NOT in ARP table", Color.RED)

        if ok_b:
            mac_b, port_b = self.arp_table[ip_b]
            log("VALIDATE", f"✔ {ip_b} reachable → MAC:{mac_b}  Port:{port_b}", Color.GREEN)
        else:
            log("VALIDATE", f"✘ {ip_b} NOT in ARP table", Color.RED)

        if ok_a and ok_b:
            log("VALIDATE", f"✔✔ Communication VALIDATED between {ip_a} ↔ {ip_b}", Color.GREEN)
        else:
            log("VALIDATE", "✘ Communication FAILED — host(s) unreachable", Color.RED)

        return ok_a and ok_b

    # ── Print ARP Table ──────────────────────────
    def print_arp_table(self):
        separator("ARP TABLE (Controller Cache)")
        print(f"  {'IP Address':<16} {'MAC Address':<20} {'Port':<6} {'First Seen':<14} {'Last Seen'}")
        print(f"  {'─'*16} {'─'*20} {'─'*6} {'─'*14} {'─'*14}")
        with self.lock:
            for ip, info in self.discovered.items():
                print(f"  {ip:<16} {info['mac']:<20} {info['port']:<6} "
                      f"{info['first_seen']:<14} {info['last_seen']}")
        separator()

    # ── Print Stats ──────────────────────────────
    def print_stats(self):
        separator("CONTROLLER STATISTICS")
        for k, v in self.stats.items():
            print(f"  {Color.CYAN}{k:<25}{Color.RESET} : {Color.BOLD}{Color.WHITE}{v}{Color.RESET}")
        print(f"  {'pending_requests':<25} : {Color.BOLD}{Color.YELLOW}{len(self.pending)}{Color.RESET}")
        separator()


# ─────────────────────────────────────────────
#  Simulation Runner
# ─────────────────────────────────────────────
def run_simulation():
    ctrl = SDNARPController()
    net  = SDNNetwork()

    def pause(sec=1.0):
        time.sleep(sec)

    # ── Scenario 1: H1 → H2 (ARP Request, unknown target) ──
    separator("SCENARIO 1 — H1 asks: Who has 10.0.0.2?")
    pkt1 = ARPPacket(
        op=ARP_REQUEST,
        sender_mac="aa:bb:cc:dd:00:01",
        sender_ip="10.0.0.1",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="10.0.0.2",
        in_port=1,
        dpid=1,
    )
    ctrl.packet_in(pkt1)
    pause()

    # ── Scenario 2: H2 replies ──────────────────────────────
    separator("SCENARIO 2 — H2 replies: 10.0.0.2 is at aa:bb:cc:dd:00:02")
    pkt2 = ARPPacket(
        op=ARP_REPLY,
        sender_mac="aa:bb:cc:dd:00:02",
        sender_ip="10.0.0.2",
        target_mac="aa:bb:cc:dd:00:01",
        target_ip="10.0.0.1",
        in_port=2,
        dpid=1,
    )
    ctrl.packet_in(pkt2)
    pause()

    # ── Scenario 3: H3 → H1 (Proxy ARP, H1 already known) ──
    separator("SCENARIO 3 — H3 asks: Who has 10.0.0.1? (Proxy ARP)")
    pkt3 = ARPPacket(
        op=ARP_REQUEST,
        sender_mac="aa:bb:cc:dd:00:03",
        sender_ip="10.0.0.3",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="10.0.0.1",
        in_port=3,
        dpid=1,
    )
    ctrl.packet_in(pkt3)
    pause()

    # ── Scenario 4: H2 → H3 (Proxy ARP, H3 now known) ──────
    separator("SCENARIO 4 — H2 asks: Who has 10.0.0.3? (Proxy ARP)")
    pkt4 = ARPPacket(
        op=ARP_REQUEST,
        sender_mac="aa:bb:cc:dd:00:02",
        sender_ip="10.0.0.2",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="10.0.0.3",
        in_port=2,
        dpid=1,
    )
    ctrl.packet_in(pkt4)
    pause()

    # ── Show ARP Table ──────────────────────────────────────
    ctrl.print_arp_table()
    pause(0.5)

    # ── Validate Communication ──────────────────────────────
    separator("COMMUNICATION VALIDATION")
    ctrl.validate_communication("10.0.0.1", "10.0.0.2")
    pause(0.3)
    ctrl.validate_communication("10.0.0.2", "10.0.0.3")
    pause(0.3)
    ctrl.validate_communication("10.0.0.1", "10.0.0.4")  # unknown host

    # ── Final Stats ─────────────────────────────────────────
    ctrl.print_stats()

    separator("SIMULATION COMPLETE", "═")
    log("CONTROLLER", "All ARP scenarios demonstrated successfully ✔", Color.GREEN)
    separator()


if __name__ == "__main__":
    run_simulation()
