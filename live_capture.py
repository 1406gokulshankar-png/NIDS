# live_capture.py
# Purpose: watch real traffic (or a .pcap file), check every finished flow with the
# CIC-IDS2017 models, and save alerts in the database. It runs separately from Flask
# and only talks to the database.
#
#     python live_capture.py --source live --iface eth0      (needs admin/root rights)
#     python live_capture.py --source pcap --pcap lab.pcap
#     python live_capture.py --check-columns                 (no capture)
#
# ONLY capture on networks you own or have written permission to monitor.

import argparse
import csv
import logging
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

from flow_mapping import to_model_row, report_missing
from preprocess import load_cic_preprocessor

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
PROTOCOLS = {"6": "TCP", "17": "UDP"}
log = logging.getLogger("nids")


def cicflowmeter_fields():
    """The field names the installed cicflowmeter really produces (from a fake packet)."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from cicflowmeter.features.context import PacketDirection
    from cicflowmeter.flow import Flow
    frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packet = Ether(bytes(frame / IP(src="192.0.2.1", dst="192.0.2.2") / TCP()))
    packet.time = 0
    return list(Flow(packet, PacketDirection.FORWARD).get_data())


def flow_time(flow):
    """cicflowmeter writes local time as text. Return UTC (without time zone)."""
    try:
        local = datetime.strptime(flow["timestamp"], "%Y-%m-%d %H:%M:%S")
        return local.astimezone(timezone.utc).replace(tzinfo=None)
    except (KeyError, ValueError):
        return datetime.now(timezone.utc).replace(tzinfo=None)


def tail_csv(path, is_running, pause=0.5):
    """Yield each new CSV line as a dictionary, until the writer has stopped."""
    header, buffer, handle = None, "", None
    try:
        while True:
            running = is_running()                # ask BEFORE reading, so nothing is missed
            if handle is None and os.path.exists(path):
                handle = open(path, newline="")
            chunk = handle.read() if handle else ""
            buffer += chunk
            *lines, buffer = buffer.split("\n")   # the last piece may be half a line
            for values in csv.reader(line.rstrip("\r") for line in lines):
                if not values:
                    continue
                if header is None:
                    header = values
                else:
                    yield dict(zip(header, values))
            if not chunk:
                if not running:
                    return
                time.sleep(pause)
    finally:
        if handle:
            handle.close()


class FlowChecker:
    """Checks flows with the two-layer detector and saves alerts."""

    def __init__(self, save=True):
        from detector import Detector, model_paths
        missing = [p for p in model_paths("cic_") if not os.path.exists(p)]
        if missing:
            raise FileNotFoundError(f"Missing {missing}. Run python train_cic.py first.")
        self.app = None                       # None = do not touch the database
        if save:
            from app import app
            self.app = app
        self.bundle = load_cic_preprocessor()
        self.detector = Detector(self.bundle["reference"], prefix="cic_")
        self.flows = self.alerts = self.repeats = 0

    def check(self, flow):
        """Returns the detector's answer: (attack_type, score) or None."""
        row, values = to_model_row(flow, self.bundle)
        result = self.detector.check_row(row)
        self.flows += 1
        if result is None or self.app is None:
            return result
        from dedup import record_alert
        attack_type, score = result
        protocol = PROTOCOLS.get(str(flow.get("protocol")), str(flow.get("protocol")))
        with self.app.app_context():
            alert, is_new = record_alert(
                src_ip=flow["src_ip"], dst_ip=flow["dst_ip"], attack_type=str(attack_type),
                score=float(score), when=flow_time(flow),
                source_info=f"{protocol} / port {flow.get('dst_port')}", features=values)
            if is_new:
                self.alerts += 1
                print(f"ALERT #{alert.id:<4} {alert.attack_type:<8} {alert.severity:<9} "
                      f"score={score:.3f}  {alert.src_ip} -> {alert.dst_ip}")
            else:
                self.repeats += 1
        return result


def run(source, iface=None, pcap=None, idle_timeout=30, raw=False, on_flow=None, save=True):
    """Start cicflowmeter as a separate process and check its flows as they appear.
    on_flow(flow, result) is called for every flow (used by eval_pcap.py).
    save=False checks flows without writing alerts to the database."""
    checker = FlowChecker(save)
    report_missing(checker.bundle["feature_order"], cicflowmeter_fields())

    with tempfile.TemporaryDirectory() as folder:
        output = os.path.join(folder, "flows.csv")
        command = [sys.executable, os.path.join(BASE_DIR, "cfm_runner.py"),
                   "--out", output, "--idle-timeout", str(idle_timeout)]
        command += ["--iface", iface] if source == "live" else ["--pcap", pcap]
        if raw:
            command.append("--raw")
        process = subprocess.Popen(command)

        def handle():
            for flow in tail_csv(output, lambda: process.poll() is None):
                result = checker.check(flow)
                if on_flow:
                    on_flow(flow, result)

        try:
            handle()
        except KeyboardInterrupt:
            print("\nStopping capture...")
        finally:
            if process.poll() is None:
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()

        if source == "pcap" and process.returncode != 0:
            raise RuntimeError(f"cicflowmeter failed (exit code {process.returncode}).")
        if source == "live" and process.returncode not in (0, None, -2):
            raise RuntimeError(f"Capture stopped with exit code {process.returncode}.")

    print(f"\nFlows checked: {checker.flows}"
          + (f" | New alerts: {checker.alerts} | Repeats merged: {checker.repeats}"
             if save else " (nothing saved to the database)"))
    return checker


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", choices=["live", "pcap"], default="live")
    parser.add_argument("--iface", help="interface for --source live")
    parser.add_argument("--pcap", help="file for --source pcap")
    parser.add_argument("--idle-timeout", type=float, default=30)
    parser.add_argument("--raw", action="store_true",
                        help="keep cicflowmeter's own length definitions")
    parser.add_argument("--check-columns", action="store_true",
                        help="only list training features cicflowmeter cannot produce")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    if args.check_columns:
        order = load_cic_preprocessor()["feature_order"]
        missing = report_missing(order, cicflowmeter_fields())
        print(f"Training features: {len(order)} | not produced by cicflowmeter: {len(missing)}")
        return
    if args.source == "live" and not args.iface:
        parser.error("--source live needs --iface")
    if args.source == "pcap" and not (args.pcap and os.path.isfile(args.pcap)):
        parser.error("--source pcap needs --pcap pointing to an existing file")
    try:
        run(args.source, args.iface, args.pcap, args.idle_timeout, args.raw)
    except (RuntimeError, FileNotFoundError) as error:
        sys.exit(f"{error} See the messages above. Live capture needs a correct interface "
                 "name and administrator/root rights.")


if __name__ == "__main__":
    main()
