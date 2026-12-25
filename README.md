# sdn-arp-handler

**ARP Handling in SDN Networks**  
Author: Aarti Panchal | SRN: PES2UG24AM005  
Course:   CN Mini Project — PES University

---

## 📌 Overview

In traditional networks, ARP (Address Resolution Protocol) resolves IP addresses to MAC addresses by **broadcasting** requests across the entire network. This causes unnecessary traffic, especially at scale.

This project implements **intelligent ARP handling** using an SDN controller (Ryu) with Mininet:

- The controller **intercepts ARP requests** before they flood the network
- It maintains an **IP → MAC mapping table** (ARP table)
- It sends **proxy ARP replies** directly — no flooding needed
- It installs **flow rules** on switches so future traffic bypasses the controller

---

## The story

**Why I built it.** My computer networks mini project. Normally a computer finds another by shouting to the whole network. Here a central controller already knows the answer and replies directly.

**What I learned**

- The split between the control plane, which decides, and the data plane, which moves packets
- How flow rules let switches work without asking the controller each time

**With more time**

- Add automatic tests that measure how much broadcast traffic is saved
- Expire old entries, and reject replies that lie about an address

**Where it stands.** Finished. There's no screenshot because it needs Linux with Mininet and Ryu, and I haven't rerun it since April 2026.

## 🗂️ Project Structure

```
sdn-arp-handler/
├── arp_handler.py          # Ryu SDN Controller — core ARP logic
├── topology.py             # Mininet topology (2 switches, 4 hosts)
├── test_arp.py             # Test guide & verification steps
└── README.md
```

---

## 🖧 Topology

```
h1 (10.0.0.1) ─┐
                s1 ──────── s2 ─┬─ h3 (10.0.0.3)
h2 (10.0.0.2) ─┘                └─ h4 (10.0.0.4)

Controller: Ryu @ 127.0.0.1:6633
```

---

## ⚙️ Setup & Installation

### Prerequisites
- Ubuntu 20.04 / 22.04 (or a VM with Mininet pre-installed)
- Python 3.x
- Mininet
- Ryu SDN Framework

### Install dependencies
```bash
pip install ryu
# Mininet is usually pre-installed; if not:
sudo apt-get install mininet
```

---

## 🚀 How to Run

### Step 1 — Start the Ryu Controller
Open **Terminal 1**:
```bash
ryu-manager arp_handler.py --verbose
```

### Step 2 — Start the Mininet Topology
Open **Terminal 2**:
```bash
sudo python3 topology.py
```

### Step 3 — Test
Inside the Mininet CLI:
```
mininet> pingall
mininet> h1 ping -c 3 h3
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
```

---

## 🔬 How It Works

| Step | What happens |
|------|-------------|
| 1 | Host h1 wants to reach h3 — sends ARP broadcast |
| 2 | Switch s1 forwards ARP packet to Ryu controller (table-miss) |
| 3 | Controller checks its ARP table for 10.0.0.3 |
| 4a | **If known** → Controller sends a proxy ARP reply directly to h1 |
| 4b | **If unknown** → Controller floods the ARP request, waits to learn |
| 5 | h1 gets the MAC, sends IP packets — controller installs flow rules |
| 6 | All future packets handled at switch level (no controller involvement) |

---

## 📊 Key Features

- ✅ **Proxy ARP** — no broadcast flooding
- ✅ **Dynamic learning** — IP→MAC table built from live traffic
- ✅ **Multi-switch support** — works across s1 and s2
- ✅ **Flow rule installation** — offloads forwarding to switches after first packet
- ✅ **OpenFlow 1.3** compliant

---

## 🧪 Test Scenarios

See `test_arp.py` for the full test guide, including:
- Basic ping test
- Cross-switch ARP resolution
- tcpdump verification (no ARP flooding)
- Flow table inspection

---

## 📚 References

- [Ryu SDN Framework Documentation](https://ryu.readthedocs.io/)
- [OpenFlow 1.3 Specification](https://opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.3.5.pdf)
- [Mininet Documentation](http://mininet.org/walkthrough/)
