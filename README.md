# Packet Logger using SDN Controller (Mininet + Ryu)

## Objective

Implement an SDN-based packet logger using Mininet topology and Ryu controller to demonstrate controller-switch interaction and OpenFlow match-action rule installation.

## Tools Used

- Ubuntu 20.04
- Mininet
- Ryu Controller
- OpenFlow Protocol
- Python

## Topology

Single-switch topology:

h1 ---|
h2 ---|--- s1 --- Controller
h3 ---|

## Execution Steps

Start controller:

ryu-manager packet_logger.py

Start Mininet:

sudo mn --topo single,3 --controller remote

Test connectivity:

pingall

Check flow rules:

sudo ovs-ofctl -O OpenFlow13 dump-flows s1

Run throughput test:

iperf h1 h2

## Features

- PacketIn event handling
- Match-action rule installation
- Learning switch behavior
- Protocol detection (ARP, ICMP)
- Flow-table monitoring
- Throughput testing using iperf

## Result

Packets were successfully captured using controller events. Flow rules were installed dynamically and protocol types were identified correctly.
