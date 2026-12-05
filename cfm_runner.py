# cfm_runner.py
# Purpose: run the "cicflowmeter" package on an interface or a .pcap file and write one
# CSV line per finished flow. live_capture.py starts this as a separate process.
#
# Why not the "cicflowmeter" command itself? In version 0.5.0 it passes its arguments
# in the wrong order and crashes, so we call the package's Python code directly.

import argparse
import time

from cicflowmeter import flow_session
from cicflowmeter.features.flow_bytes import FlowBytes
from cicflowmeter.features.packet_length import PacketLength


def payload_length(packet):
    """Bytes after the TCP/UDP header (including any Ethernet padding)."""
    for layer in ("TCP", "UDP"):
        if layer in packet:
            return len(packet[layer].payload)
    return 0


def transport_header_length(self, packet):
    if "TCP" in packet:
        offset = packet["TCP"].dataofs
        return offset * 4 if offset else len(packet["TCP"]) - len(packet["TCP"].payload)
    return 8 if "UDP" in packet else 0


def use_cic_definitions():
    """cicflowmeter counts WHOLE frames as packet length (an empty ACK = 54 bytes) and
    IP headers as header length. The CIC-IDS2017 files count payload bytes (an empty
    ACK = 0) and TCP/UDP headers. We swap in functions that follow the dataset."""
    def lengths(self, packet_direction=None):
        return [payload_length(p) for p, d in self.flow.packets
                if packet_direction is None or d == packet_direction]

    PacketLength.get_packet_length = lengths
    FlowBytes.get_bytes = lambda self: sum(payload_length(p) for p, _ in self.flow.packets)
    FlowBytes._header_size = transport_header_length


def run_pcap(path, output):
    """Read a capture file packet by packet. (No background timer here: the library's
    timer uses today's clock, which would cut up flows from an older file.)"""
    from scapy.utils import PcapReader
    session = flow_session.FlowSession(output_mode="csv", output=output)
    with PcapReader(path) as packets:
        for packet in packets:
            if "IP" in packet:                       # IPv4 only
                session.process(packet)
    session.flush_flows()                            # write the flows still open


def run_live(interface, output):
    from cicflowmeter.sniffer import create_sniffer
    sniffer, session = create_sniffer(input_file=None, input_interface=interface,
                                      output_mode="csv", output=output)
    sniffer.start()
    try:
        while sniffer.thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        session._gc_stop.set()
        session._gc_thread.join(timeout=2)
        if sniffer.running:
            sniffer.stop()
    if getattr(sniffer, "exception", None):
        raise SystemExit(f"Capture failed: {sniffer.exception} "
                         "(live capture needs administrator/root rights)")
    session.flush_flows()


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--iface", help="network interface to capture from")
    group.add_argument("--pcap", help="capture file to read")
    parser.add_argument("--out", required=True, help="CSV file to write")
    parser.add_argument("--idle-timeout", type=float, default=30,
                        help="a flow is finished after this many quiet seconds")
    parser.add_argument("--raw", action="store_true",
                        help="keep cicflowmeter's own length definitions")
    args = parser.parse_args()

    # The package waits 240 quiet seconds before writing a flow: far too slow for alerts
    flow_session.EXPIRED_UPDATE = args.idle_timeout
    if not args.raw:
        use_cic_definitions()

    if args.pcap:
        run_pcap(args.pcap, args.out)
    else:
        run_live(args.iface, args.out)


if __name__ == "__main__":
    main()
