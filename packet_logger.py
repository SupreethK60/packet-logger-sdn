from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import ipv4
from ryu.lib.packet import arp


class PacketLogger(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PacketLogger, self).__init__(*args, **kwargs)

        # MAC learning table
        self.mac_to_port = {}

        # Example blocked host scenario (Test Scenario 2)
        # self.blocked_ip = "10.0.0.3"


    # Default rule: send unknown packets to controller
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        self.add_flow(datapath, 0, match, actions)


    # Function to install flow rules
    def add_flow(self, datapath, priority, match, actions,
                 idle_timeout=30, hard_timeout=60):

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        flow = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout
        )

        datapath.send_msg(flow)


    # Handle incoming packets
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_logger(self, ev):

        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid = datapath.id

        self.mac_to_port.setdefault(dpid, {})

        pkt = packet.Packet(msg.data)

        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        src = eth.src
        dst = eth.dst

        in_port = msg.match['in_port']

        print("\n===== Packet Captured =====")
        print("Source MAC:", src)
        print("Destination MAC:", dst)


        # Extract IP details
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if ip_pkt:

            print("Source IP:", ip_pkt.src)
            print("Destination IP:", ip_pkt.dst)

            # Scenario 2: Block traffic from specific host
           # if ip_pkt.src == self.blocked_ip:

            #    print("Blocked traffic from:", self.blocked_ip)

             #   return


            # Detect protocol type
            if ip_pkt.proto == 6:
                print("Protocol: TCP")

            elif ip_pkt.proto == 17:
                print("Protocol: UDP")

            elif ip_pkt.proto == 1:
                print("Protocol: ICMP")


        # Detect ARP packets
        arp_pkt = pkt.get_protocol(arp.arp)

        if arp_pkt:
            print("Protocol: ARP")


        # Learn MAC address
        self.mac_to_port[dpid][src] = in_port


        # Forward packet if destination known
        if dst in self.mac_to_port[dpid]:

            out_port = self.mac_to_port[dpid][dst]

        else:

            out_port = ofproto.OFPP_FLOOD


        actions = [parser.OFPActionOutput(out_port)]


        # Install flow rule
        match = parser.OFPMatch(
            in_port=in_port,
            eth_src=src,
            eth_dst=dst
        )


        self.add_flow(
            datapath,
            priority=1,
            match=match,
            actions=actions
        )


        data = None

        if msg.buffer_id == ofproto.OFP_NO_BUFFER:

            data = msg.data


        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )


        datapath.send_msg(out)
