# eval_pcap.py
# Purpose: measure detection on YOUR OWN lab capture. You say when each attack ran,
# and this reports which of those time windows raised alerts.
#
#     python eval_pcap.py --pcap lab.pcap --labels lab_labels.csv
#
# Labels file (CSV), one row per time window:
#     start,end,label,attacker_ip
#     2026-12-06T14:00:00+05:30,2026-12-06T14:05:00+05:30,benign,
#     2026-12-06T14:06:00+05:30,2026-12-06T14:08:00+05:30,nmap,192.168.56.20
#   label: benign, DoS, Probe, R2L, U2R, a tool (nmap, hping3, slowloris, hydra)
#          or a CIC-IDS2017 label.
#   attacker_ip is optional. If given, only flows to or from it count for that window,
#   so an alert on unrelated background traffic is not counted as a detection.
#   Times without "+05:30" style offsets are read as THIS computer's local time.
#
# Nothing is written to the alert database.

import argparse
import csv
from datetime import datetime, timedelta, timezone

from attack_mapping import CATEGORIES, cic_category
from dedup import WINDOW_SECONDS

TOOL_CATEGORY = {"nmap": "Probe", "hping3": "DoS", "slowloris": "DoS", "hydra": "R2L"}


def to_category(label):
    text = str(label).strip().lower()
    if text in ("benign", "normal"):
        return "Normal"
    for category in CATEGORIES:
        if text == category.lower():
            return category
    category = TOOL_CATEGORY.get(text) or cic_category(label)
    if category is None:
        raise ValueError(f"Unknown label '{label}'. Use benign, DoS, Probe, R2L, U2R, "
                         f"{', '.join(TOOL_CATEGORY)} or a CIC-IDS2017 label.")
    return category


def parse_time(text):
    """Return UTC without time zone (the same form as flow times)."""
    moment = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    return moment.astimezone(timezone.utc).replace(tzinfo=None)


def load_windows(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        lines = [line for line in handle if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(lines)
    if not {"start", "end", "label"} <= set(reader.fieldnames or []):
        raise ValueError("The labels file needs the columns: start,end,label")
    windows = []
    for row in reader:
        window = {"start": parse_time(row["start"]), "end": parse_time(row["end"]),
                  "label": row["label"].strip(), "category": to_category(row["label"]),
                  "attacker": (row.get("attacker_ip") or "").strip()}
        if window["end"] <= window["start"]:
            raise ValueError(f"A window ends before it starts: {row}")
        windows.append(window)
    if not windows:
        raise ValueError("The labels file has no rows.")
    return windows


def overlaps(flow, window):
    return flow["start"] <= window["end"] and flow["end"] >= window["start"]


def involves(flow, window):
    return not window["attacker"] or window["attacker"] in (flow["src"], flow["dst"])


def count_alerts(flows):
    """How many alerts the dashboard would show after the 30-second merging."""
    started, total = {}, 0
    for flow in sorted((f for f in flows if f["type"]), key=lambda f: f["start"]):
        key = (flow["src"], flow["type"])
        first = started.get(key)
        if first is None or flow["start"] - first >= timedelta(seconds=WINDOW_SECONDS):
            started[key] = flow["start"]
            total += 1
    return total


def summarize(flows, windows):
    """flows: list of {"start", "end", "src", "dst", "type" (None = no alert)}.
    A flow belongs to a window if their times overlap. A flow that overlaps an attack
    window is never counted as benign traffic."""
    attacks = [w for w in windows if w["category"] != "Normal"]
    benign = [w for w in windows if w["category"] == "Normal"]
    rows = []
    for window in windows:
        inside = [f for f in flows if overlaps(f, window)]
        if window["category"] == "Normal":
            inside = [f for f in inside
                      if not any(overlaps(f, a) and involves(f, a) for a in attacks)]
        else:
            inside = [f for f in inside if involves(f, window)]
        flagged = [f for f in inside if f["type"]]
        types = {}
        for flow in flagged:
            types[flow["type"]] = types.get(flow["type"], 0) + 1
        delay = None
        if flagged:
            first = min(f["start"] for f in flagged)
            delay = max((first - window["start"]).total_seconds(), 0.0)
        rows.append(dict(window, flows=len(inside), flagged=len(flagged),
                         alerts=count_alerts(inside), types=types, delay=delay,
                         right_type=window["category"] in types))

    attack_rows = [r for r in rows if r["category"] != "Normal" and r["flows"]]
    benign_flows = [f for f in flows
                    if any(overlaps(f, b) for b in benign)
                    and not any(overlaps(f, a) and involves(f, a) for a in attacks)]
    outside = [f for f in flows if not any(overlaps(f, w) for w in windows)]
    totals = {
        "attack_windows": len(attack_rows),
        "detected": sum(1 for r in attack_rows if r["flagged"]),
        "right_type": sum(1 for r in attack_rows if r["right_type"]),
        "empty_windows": sum(1 for r in rows if not r["flows"]),
        "benign_flows": len(benign_flows),
        "false_flows": sum(1 for f in benign_flows if f["type"]),
        "false_alerts": count_alerts(benign_flows),
        "outside_flows": len(outside),
        "outside_flagged": sum(1 for f in outside if f["type"]),
    }
    return rows, totals


def ratio(part, whole):
    return f"{part} of {whole} ({part / whole * 100:.1f}%)" if whole else "n/a (nothing to count)"


def result_of(row):
    if not row["flows"]:
        return "NO TRAFFIC (check times, attacker_ip and capture)"
    if row["category"] == "Normal":
        return "FALSE ALARMS" if row["flagged"] else "quiet"
    if not row["flagged"]:
        return "MISSED"
    return "DETECTED, right type" if row["right_type"] else "DETECTED, other type"


def print_report(rows, totals):
    print("\n" + "=" * 70)
    print("RESULT PER LABELED WINDOW (times in UTC)")
    print("=" * 70)
    for number, row in enumerate(rows, 1):
        types = ", ".join(f"{name} x{n}" for name, n in sorted(row["types"].items())) or "none"
        print(f"{number}. {row['start']:%H:%M:%S}-{row['end']:%H:%M:%S}  {row['label']} "
              f"(expected {row['category']})")
        print(f"   {result_of(row)}")
        print(f"   flows {row['flows']} | flagged {row['flagged']} | alerts {row['alerts']} "
              f"| types: {types}")
        if row["delay"] is not None and row["category"] != "Normal":
            print(f"   first flagged flow started {row['delay']:.0f} s into the window")

    print("\n" + "=" * 70)
    print("TOTALS")
    print("=" * 70)
    print("Attack windows detected      :", ratio(totals["detected"], totals["attack_windows"]))
    print("  ...with the expected type  :", ratio(totals["right_type"], totals["attack_windows"]))
    print("Benign flows flagged         :", ratio(totals["false_flows"], totals["benign_flows"]))
    print("False alerts (after merging) :", totals["false_alerts"])
    print("Flows outside all windows    :", f"{totals['outside_flows']} "
          f"({totals['outside_flagged']} flagged, not counted above)")
    if totals["empty_windows"]:
        print(f"WARNING: {totals['empty_windows']} window(s) had no traffic and are not in the "
              "detection rate.")
    if not totals["benign_flows"]:
        print("WARNING: no benign traffic was labeled, so false alarms were not measured.")


def save_report(rows, path):
    with open(path, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["start_utc", "end_utc", "label", "expected", "result", "flows",
                         "flagged_flows", "alerts", "types"])
        for r in rows:
            writer.writerow([r["start"], r["end"], r["label"], r["category"], result_of(r),
                             r["flows"], r["flagged"], r["alerts"],
                             "; ".join(f"{k} x{v}" for k, v in r["types"].items())])


def collect_flows(pcap, idle_timeout=30, raw=False):
    """Run the pcap through the same capture and detection code as live_capture.py."""
    from live_capture import run, flow_time
    flows = []

    def remember(flow, result):
        start = flow_time(flow)
        flows.append({"start": start,
                      "end": start + timedelta(seconds=float(flow.get("flow_duration") or 0)),
                      "src": flow["src_ip"], "dst": flow["dst_ip"],
                      "type": str(result[0]) if result else None})

    run("pcap", pcap=pcap, idle_timeout=idle_timeout, raw=raw, on_flow=remember, save=False)
    return flows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--labels", required=True, help="CSV with start,end,label[,attacker_ip]")
    parser.add_argument("--out", help="also save the per-window table as CSV")
    parser.add_argument("--idle-timeout", type=float, default=30)
    parser.add_argument("--raw", action="store_true")
    args = parser.parse_args()

    try:
        windows = load_windows(args.labels)          # check the labels BEFORE the slow part
        flows = collect_flows(args.pcap, args.idle_timeout, args.raw)
    except (ValueError, OSError, RuntimeError) as error:
        raise SystemExit(f"Error: {error}")
    rows, totals = summarize(flows, windows)
    print_report(rows, totals)
    if args.out:
        save_report(rows, args.out)
        print("Saved", args.out)


if __name__ == "__main__":
    main()
