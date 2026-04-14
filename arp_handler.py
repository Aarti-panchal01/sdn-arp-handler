"""
ARP Handling in SDN Networks
Controller: Ryu SDN Framework
Author: Aarti Panchal | SRN: PES2UG24AM005

Description:
  - Intercepts ARP requests at the controller (no flooding)
  - Maintains an IP → MAC mapping table
  - Generates proxy ARP replies directly from the controller
  - Installs flow rules so subsequent traffic is handled at switch level
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4
from ryu.lib.packet import ether_types
import logging

LOG = logging.getLogger('arp_handler')
LOG.setLevel(logging.DEBUG)


class ARPHandler(app_manager.RyuApp):
    """
    Ryu application that handles ARP intelligently:
    1. Learns IP-MAC mappings from all incoming packets.
    2. Replies to ARP requests directly (proxy ARP) — no flooding.
    3. Installs unicast flow rules for known hosts.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ARPHandler, self).__init__(*args, **kwargs)

        # ARP Table: { dpid: { ip: (mac, port) } }
        self.arp_table = {}

        # MAC Table: { dpid: { mac: port } }
        self.mac_to_port = {}

    # ------------------------------------------------------------------ #
    #  Switch handshake — install a table-miss flow entry                 #
    # ------------------------------------------------------------------ #
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Table-miss: send all unmatched packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, 0, match, actions)
        LOG.info("[Switch %s] Connected — table-miss flow installed.", datapath.id)

    # ------------------------------------------------------------------ #
    #  Main packet-in handler                                             #
    # ------------------------------------------------------------------ #
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        dpid = datapath.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        # Ignore LLDP
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src_mac = eth.src
        dst_mac = eth.dst

        # Init tables for this switch
        self.mac_to_port.setdefault(dpid, {})
        self.arp_table.setdefault(dpid, {})

        # Learn MAC → port mapping
        self.mac_to_port[dpid][src_mac] = in_port

        # ---- Handle ARP ------------------------------------------------
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            self._handle_arp(datapath, in_port, eth, arp_pkt)
            return

        # ---- Handle IPv4 -----------------------------------------------
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            # Learn IP → MAC from IPv4 packets
            src_ip = ip_pkt.src
            self.arp_table[dpid][src_ip] = (src_mac, in_port)

        # Forward normal packets
        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
            # Install a flow rule for future packets
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst_mac)
            actions = [parser.OFPActionOutput(out_port)]
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self._add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            self._add_flow(datapath, 1, match, actions)
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )
        datapath.send_msg(out)

    # ------------------------------------------------------------------ #
    #  ARP Logic                                                           #
    # ------------------------------------------------------------------ #
    def _handle_arp(self, datapath, in_port, eth_pkt, arp_pkt):
        dpid = datapath.id

        src_ip = arp_pkt.src_ip
        src_mac = arp_pkt.src_mac
        dst_ip = arp_pkt.dst_ip

        # Always learn the sender
        self.arp_table[dpid][src_ip] = (src_mac, in_port)
        self.mac_to_port[dpid][src_mac] = in_port

        LOG.info("[Switch %s] ARP %s  src=%s(%s) dst_ip=%s",
                 dpid,
                 "REQUEST" if arp_pkt.opcode == arp.ARP_REQUEST else "REPLY",
                 src_ip, src_mac, dst_ip)

        if arp_pkt.opcode == arp.ARP_REQUEST:
            # Do we know the target?
            if dst_ip in self.arp_table[dpid]:
                target_mac, _ = self.arp_table[dpid][dst_ip]
                LOG.info("[Switch %s] Proxy ARP reply: %s is at %s",
                         dpid, dst_ip, target_mac)
                self._send_arp_reply(datapath, in_port,
                                     src_mac, src_ip,
                                     target_mac, dst_ip)
            else:
                # Unknown target — flood the ARP request
                LOG.info("[Switch %s] Unknown target %s — flooding ARP request.",
                         dpid, dst_ip)
                self._flood_packet(datapath, in_port, eth_pkt, arp_pkt)

        elif arp_pkt.opcode == arp.ARP_REPLY:
            # Deliver the reply to the requester if we know the port
            if src_mac in self.mac_to_port[dpid]:
                # Already learned; the reply came to us — forward it
                if eth_pkt.dst in self.mac_to_port[dpid]:
                    out_port = self.mac_to_port[dpid][eth_pkt.dst]
                    self._forward_packet(datapath, in_port, out_port,
                                         eth_pkt, arp_pkt)

    def _send_arp_reply(self, datapath, out_port,
                        dst_mac, dst_ip,
                        src_mac, src_ip):
        """Craft and send a proxy ARP reply from the controller."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Build the ARP reply packet
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst=dst_mac,
            src=src_mac
        ))
        pkt.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY,
            src_mac=src_mac,
            src_ip=src_ip,
            dst_mac=dst_mac,
            dst_ip=dst_ip
        ))
        pkt.serialize()

        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=pkt.data
        )
        datapath.send_msg(out)

    def _flood_packet(self, datapath, in_port, eth_pkt, arp_pkt):
        """Flood an ARP packet out all ports except the incoming one."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst=eth_pkt.dst,
            src=eth_pkt.src
        ))
        pkt.add_protocol(arp.arp(
            opcode=arp_pkt.opcode,
            src_mac=arp_pkt.src_mac,
            src_ip=arp_pkt.src_ip,
            dst_mac=arp_pkt.dst_mac,
            dst_ip=arp_pkt.dst_ip
        ))
        pkt.serialize()

        actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=pkt.data
        )
        datapath.send_msg(out)

    def _forward_packet(self, datapath, in_port, out_port, eth_pkt, arp_pkt):
        """Forward an ARP reply unicast to the destination port."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst=eth_pkt.dst,
            src=eth_pkt.src
        ))
        pkt.add_protocol(arp.arp(
            opcode=arp_pkt.opcode,
            src_mac=arp_pkt.src_mac,
            src_ip=arp_pkt.src_ip,
            dst_mac=arp_pkt.dst_mac,
            dst_ip=arp_pkt.dst_ip
        ))
        pkt.serialize()

        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=pkt.data
        )
        datapath.send_msg(out)

    # ------------------------------------------------------------------ #
    #  Helper — add a flow entry to a switch                              #
    # ------------------------------------------------------------------ #
    def _add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions)]

        kwargs = dict(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=30,
            hard_timeout=0
        )
        if buffer_id and buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs['buffer_id'] = buffer_id

        mod = parser.OFPFlowMod(**kwargs)
        datapath.send_msg(mod)
