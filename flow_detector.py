#!/usr/bin/env python3
"""
Project 5: Read the Traffic
Student: Yamini

This program builds a per-host traffic baseline from baseline_flows.csv
and compares one live traffic window against that baseline.

Run:
python flow_detector.py baseline_flows.csv window_flows.csv --show-baseline
"""

import argparse
import csv
import statistics
from collections import defaultdict
from datetime import datetime


ADMIN_PORTS = {22, 445, 3389, 5985, 5986}


def read_flows(file_path):
    flows = []

    with open(file_path, newline="", encoding="utf-8") as file:
        rows = csv.DictReader(row for row in file if row.strip() and not row.startswith("#"))

        for row in rows:
            flows.append({
                "ts": datetime.fromisoformat(row["ts"].replace("Z", "+00:00")),
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "dst_port": int(row["dst_port"]),
                "proto": row["proto"],
                "bytes_out": int(row["bytes_out"]),
                "bytes_in": int(row["bytes_in"]),
                "note": row.get("note", "")
            })

    return flows


def p95(values):
    values = sorted(values)

    if len(values) == 0:
        return 0

    if len(values) < 3:
        return max(values)

    position = 0.95 * (len(values) - 1)
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    weight = position - lower

    return values[lower] + (values[upper] - values[lower]) * weight


def build_host_baseline(baseline_rows):
    host_bytes = defaultdict(list)
    host_destinations = defaultdict(set)
    host_ports = defaultdict(set)

    for flow in baseline_rows:
        src = flow["src_ip"]
        host_bytes[src].append(flow["bytes_out"])
        host_destinations[src].add(flow["dst_ip"])
        host_ports[src].add(flow["dst_port"])

    baseline = {}

    for host in host_bytes:
        baseline[host] = {
            "p95_bytes_out": p95(host_bytes[host]),
            "normal_destinations": host_destinations[host],
            "normal_ports": host_ports[host],
            "sample_count": len(host_bytes[host])
        }

    return baseline


def find_exfiltration(window_rows, baseline, multiplier=10, minimum_bytes=1_000_000):
    alerts = []

    for flow in window_rows:
        src = flow["src_ip"]
        profile = baseline.get(src)

        if profile:
            host_p95 = profile["p95_bytes_out"]
            normal_dest = flow["dst_ip"] in profile["normal_destinations"]
            normal_port = flow["dst_port"] in profile["normal_ports"]
        else:
            host_p95 = 10000
            normal_dest = False
            normal_port = False

        threshold = max(host_p95 * multiplier, minimum_bytes)

        if flow["bytes_out"] > threshold:
            alerts.append({
                "type": "EXFIL",
                "host": src,
                "destination": f'{flow["dst_ip"]}:{flow["dst_port"]}',
                "severity": "High",
                "evidence": (
                    f'{src} sent {flow["bytes_out"]:,} bytes out. '
                    f'This is above the host p95 baseline of {host_p95:,.0f} bytes '
                    f'by {flow["bytes_out"] / max(host_p95, 1):,.1f}x. '
                    f'Destination normally seen: {normal_dest}. Port normally seen: {normal_port}.'
                ),
                "recommendation": (
                    "Escalate immediately and confirm business ownership before blocking, "
                    "because this may affect a production service."
                )
            })

    return alerts


def find_port_scan(window_rows, baseline, minimum_hosts=4):
    admin_activity = defaultdict(list)

    for flow in window_rows:
        if flow["dst_port"] in ADMIN_PORTS:
            admin_activity[flow["src_ip"]].append(flow)

    alerts = []

    for src, flows in admin_activity.items():
        unique_destinations = sorted({flow["dst_ip"] for flow in flows})
        used_ports = sorted({flow["dst_port"] for flow in flows})

        profile = baseline.get(src)
        normal_ports = profile["normal_ports"] if profile else set()
        unusual_ports = sorted(set(used_ports) - normal_ports)

        if len(unique_destinations) >= minimum_hosts:
            first_time = min(flow["ts"] for flow in flows)
            last_time = max(flow["ts"] for flow in flows)
            seconds = (last_time - first_time).total_seconds()

            alerts.append({
                "type": "PORT_SCAN",
                "host": src,
                "destination": f"{len(unique_destinations)} internal hosts",
                "severity": "High",
                "evidence": (
                    f"{src} contacted {len(unique_destinations)} hosts on admin ports "
                    f"{used_ports} within {seconds:.0f} seconds. "
                    f"Normal baseline ports for this host are {sorted(normal_ports)}. "
                    f"Unusual admin ports were {unusual_ports}."
                ),
                "recommendation": (
                    "Confirm whether this was an approved admin scan. If not approved, "
                    "isolate the host and review authentication logs."
                )
            })

    return alerts


def get_intervals(flows):
    ordered = sorted(flows, key=lambda x: x["ts"])
    intervals = []

    for index in range(1, len(ordered)):
        seconds = (ordered[index]["ts"] - ordered[index - 1]["ts"]).total_seconds()
        intervals.append(seconds)

    return intervals


def find_beaconing(window_rows, baseline, minimum_hits=4, max_interval_jitter=2, max_byte_stdev=50):
    grouped = defaultdict(list)

    for flow in window_rows:
        key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"])
        grouped[key].append(flow)

    alerts = []

    for (src, dst, port), flows in grouped.items():
        if len(flows) < minimum_hits:
            continue

        intervals = get_intervals(flows)
        interval_jitter = statistics.pstdev(intervals) if len(intervals) > 1 else 0
        avg_interval = statistics.mean(intervals) if intervals else 0

        byte_values = [flow["bytes_out"] for flow in flows]
        byte_stdev = statistics.pstdev(byte_values) if len(byte_values) > 1 else 0

        profile = baseline.get(src)
        normal_dest = dst in profile["normal_destinations"] if profile else False
        normal_port = port in profile["normal_ports"] if profile else False

        if interval_jitter <= max_interval_jitter and byte_stdev <= max_byte_stdev:
            alerts.append({
                "type": "BEACONING",
                "host": src,
                "destination": f"{dst}:{port}",
                "severity": "Medium",
                "evidence": (
                    f"{src} contacted {dst}:{port} {len(flows)} times with intervals "
                    f"{intervals}. Average interval was {avg_interval:.0f} seconds, "
                    f"interval jitter was {interval_jitter:.1f} seconds, and bytes_out "
                    f"standard deviation was {byte_stdev:.1f}. "
                    f"Destination normally seen: {normal_dest}. Port normally seen: {normal_port}."
                ),
                "recommendation": (
                    "Investigate the running process and destination reputation before blocking."
                )
            })

    return alerts


def show_baseline(baseline):
    print("\nHOST BASELINE SUMMARY")
    print("-" * 80)

    for host in sorted(baseline):
        profile = baseline[host]
        print(f"Host: {host}")
        print(f"  p95 bytes_out: {profile['p95_bytes_out']:,.0f}")
        print(f"  Normal destinations: {sorted(profile['normal_destinations'])}")
        print(f"  Normal ports: {sorted(profile['normal_ports'])}")
        print(f"  Samples: {profile['sample_count']}")


def show_alerts(alerts):
    print("\nDETECTOR RESULTS")
    print("-" * 80)

    if not alerts:
        print("No alerts were produced. Manual review is still recommended.")
        return

    for number, alert in enumerate(alerts, 1):
        print(f"{number}. [{alert['type']}] {alert['host']} -> {alert['destination']}")
        print(f"   Severity: {alert['severity']}")
        print(f"   Evidence: {alert['evidence']}")
        print(f"   Recommendation: {alert['recommendation']}")

    print(f"\nTotal candidate findings: {len(alerts)}")
    print("Each finding requires human confirmation before disruptive action.")


def main():
    parser = argparse.ArgumentParser(description="Per-host NetFlow baseline detector")
    parser.add_argument("baseline_csv")
    parser.add_argument("window_csv")
    parser.add_argument("--show-baseline", action="store_true")

    args = parser.parse_args()

    baseline_rows = read_flows(args.baseline_csv)
    window_rows = read_flows(args.window_csv)

    baseline = build_host_baseline(baseline_rows)

    if args.show_baseline:
        show_baseline(baseline)

    alerts = []
    alerts.extend(find_exfiltration(window_rows, baseline))
    alerts.extend(find_port_scan(window_rows, baseline))
    alerts.extend(find_beaconing(window_rows, baseline))

    show_alerts(alerts)


if __name__ == "__main__":
    main()