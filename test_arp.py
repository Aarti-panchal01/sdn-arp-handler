"""
ARP Handling Test Script
Author: Aarti Panchal | SRN: PES2UG24AM005

Run INSIDE the Mininet CLI:
    mininet> py exec(open('/home/ubuntu/sdn-arp-handler/tests/test_arp.py').read())

Or run individual Mininet CLI commands as shown below.
"""

# -----------------------------------------------------------------------
# This file documents the test steps.
# All commands are meant to be typed in the Mininet CLI or terminal.
# -----------------------------------------------------------------------

TEST_STEPS = """
========================================================
  ARP HANDLING IN SDN NETWORKS — TEST GUIDE
  Author: Aarti Panchal | PES2UG24AM005
========================================================

TERMINAL 1 — Start Ryu Controller
----------------------------------
  ryu-manager controller/arp_handler.py --verbose

TERMINAL 2 — Start Mininet Topology
-------------------------------------
  sudo python3 topology/topology.py

------------------------------------------------------------
TEST 1: Basic Ping (triggers ARP)
------------------------------------------------------------
  mininet> h1 ping -c 3 h2

  Expected:
  - No ARP flood seen on s1 (controller replies directly)
  - Ping succeeds with 0% packet loss

------------------------------------------------------------
TEST 2: Full Mesh Ping
------------------------------------------------------------
  mininet> pingall

  Expected:
  - All hosts reachable
  - ARP table at controller fills up after first round

------------------------------------------------------------
TEST 3: Verify ARP table is learned (no re-flooding)
------------------------------------------------------------
  mininet> h1 ping -c 1 h3   # cross-switch ping
  mininet> h1 ping -c 1 h3   # second ping — no ARP flood expected

  Watch Ryu logs:
  - First ping: "Unknown target — flooding ARP request"
  - Second ping: "Proxy ARP reply: 10.0.0.3 is at 00:00:00:00:00:03"

------------------------------------------------------------
TEST 4: Check ARP cache on hosts
------------------------------------------------------------
  mininet> h1 arp -n
  mininet> h2 arp -n

  Expected: Entries for all pinged hosts

------------------------------------------------------------
TEST 5: Dump flow tables (verify flow rules installed)
------------------------------------------------------------
  mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
  mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s2

------------------------------------------------------------
TEST 6: tcpdump — confirm no ARP broadcast flooding
------------------------------------------------------------
  mininet> h2 tcpdump -i h2-eth0 arp &
  mininet> h1 ping -c 2 h3

  Expected: h2 should NOT see h1's ARP request (proxy handled by controller)

========================================================
"""

if __name__ == '__main__':
    print(TEST_STEPS)
