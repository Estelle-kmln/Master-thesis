#!/usr/bin/env python
"""
Download-speed-only companion to plot_timing_breakdown.py.

Reuses plot_timing_breakdown.collect_records_for_actual_protocol() as-is
for data collection -- same "real" dual-stack definition (at least one
countable IPv4-only resource AND at least one countable IPv6-only
resource for that domain, status_v4Sess == 200 xor status_v6Sess == 200,
checked per actual protocol) -- but only ever looks at the "dual_stack"
mode's records; the ipv4_only/ipv6_only files are still read (because the
shared collector reads them) but their records are simply not used here.

Instead of the 5-phase stacked timing/pace breakdown, this produces a
single metric per record: download speed, i.e.

    speed_kBps = (size_bytes / 1024) / (download_time / 1000)

(kB/s -- higher is faster; this is the inverse of the "pace" metric
in plot_timing_breakdown.py, and analogous to the speed metric in
plot_speed_vs_size.py). Only records with BOTH a resolvable size_bytes
and a positive download_time are included -- this is a stricter filter
than plot_timing_breakdown.py's timing (ms) figures (which keep every
resource that has the phase field, size or no size), because a speed
value is meaningless without a size.

One figure per protocol (HTTP1, HTTP2, QUIC):
    download_speed_dualstack_{protocol}.png
  2 bars -- IPv4 vs IPv6 -- both drawn only from real dual-stack domains
  under that protocol, showing median download speed with the sample
  count and IQR (25th-75th percentile) as an error bar.

Also written per protocol:
    download_speed_dualstack_{protocol}.csv
  One row per IP version: median/25th/75th percentile speed_kBps and n.

Usage matches plot_timing_breakdown.py:
    python plot_download_speed_dualstack.py \
        --input-dir DIR --output-dir DIR [--chunk-size N] [--progress]
"""

import argparse
import csv
import os
import sys

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
matplotlib.rcParams.update({"font.size": 13})

from timing_sanity import TimingIssueTracker
from plot_timing_breakdown import (
    ACTUAL_PROTOCOLS,
    IP_VERSIONS,
    IP_VERSION_LABELS,
    collect_records_for_actual_protocol,
    report_false_dual_stack,
)

IP_VERSION_COLORS = {"ipv6": "#4C72B0", "ipv4": "#DD8452"}  # blue / orange


def _download_speed_kBps(record):
    """
    size_bytes / download_time as kB/s, or None if either is missing/zero.
    Both are required -- unlike plot_timing_breakdown.py's timing (ms)
    figures, a speed value with no size or no elapsed time isn't
    meaningful, so (unlike that script) this DOES filter the population.
    """
    size_bytes = record["size_bytes"]
    download_time = record["download_time"]
    if size_bytes is None or download_time is None or download_time <= 0:
        return None
    return (size_bytes / 1024.0) / (download_time / 1000.0)


def build_speed_groups(records_by_mode):
    """
    Real dual-stack records only (mode == 'dual_stack', already filtered
    to real dual-stack by the shared collector), split by IP version.
    Returns {ip_version: [speed_kBps, ...]}.
    """
    dual_stack = records_by_mode.get("dual_stack", [])
    groups = {v: [] for v in IP_VERSIONS}
    for r in dual_stack:
        speed = _download_speed_kBps(r)
        if speed is None:
            continue
        groups[r["ip_version"]].append(speed)
    return groups


def write_speed_csv(groups, csv_path):
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP Version", "Median kB/s", "P25 kB/s", "P75 kB/s", "N"])
        for v in IP_VERSIONS:
            values = groups[v]
            if values:
                median = float(np.median(values))
                p25 = float(np.percentile(values, 25))
                p75 = float(np.percentile(values, 75))
                n = len(values)
            else:
                median = p25 = p75 = 0.0
                n = 0
            writer.writerow([IP_VERSION_LABELS[v], f"{median:.6f}", f"{p25:.6f}", f"{p75:.6f}", n])
    print(f"CSV written to {csv_path}", file=sys.stderr)


def plot_download_speed(groups, output_path, protocol):
    """
    2 bars -- IPv4 vs IPv6, real dual-stack domains only -- median
    download speed (kB/s) with an IQR error bar and n annotated.
    """
    categories = [v for v in IP_VERSIONS if groups[v]]
    if not categories:
        return None

    medians, err_low, err_high, counts = [], [], [], []
    for v in categories:
        values = groups[v]
        median = float(np.median(values))
        p25 = float(np.percentile(values, 25))
        p75 = float(np.percentile(values, 75))
        medians.append(median)
        err_low.append(max(median - p25, 0))
        err_high.append(max(p75 - median, 0))
        counts.append(len(values))

    fig, ax = plt.subplots(figsize=(max(4, len(categories) * 2.2), 6))
    x = np.arange(len(categories))
    colors = [IP_VERSION_COLORS[v] for v in categories]
    ax.bar(
        x, medians, width=0.5, color=colors,
        yerr=[err_low, err_high], capsize=8,
        error_kw={"elinewidth": 1.5, "ecolor": "#333333"},
    )
    for i, (m, n) in enumerate(zip(medians, counts)):
        ax.annotate(
            f"{m:.1f} kB/s\n(n={n})",
            xy=(x[i], m), xytext=(0, 10), textcoords="offset points",
            ha="center", va="bottom", fontsize=10, fontweight="bold",
        )

    ax.set_xticks(x)
    ax.set_xticklabels([IP_VERSION_LABELS[v] for v in categories])
    ax.set_ylabel("Median download speed (kB/s, higher = faster)")
    ax.set_ylim(top=max(m + e for m, e in zip(medians, err_high)) * 1.25)
    ax.grid(True, axis="y", linestyle="-", linewidth=0.4, alpha=0.4)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return output_path


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir", required=True,
        help="Directory containing the *_dual_stack_*.json files "
        "(*_ipv4_only_*.json / *_ipv6_only_*.json are also read by the "
        "shared collector but unused here)",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size", type=int, default=20000,
        help="Resources/domains scanned between progress prints (default 20000)",
    )
    ap.add_argument("--progress", action="store_true", help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    print("Collecting real dual-stack records across all protocol variants ...", file=sys.stderr)
    tracker = TimingIssueTracker("download_speed_dualstack")
    all_data, false_dual_stack_domains, real_dual_stack_domains = collect_records_for_actual_protocol(
        args.input_dir, args.chunk_size, args.progress, tracker
    )
    report_false_dual_stack(false_dual_stack_domains, real_dual_stack_domains, args.output_dir)
    tracker.write_report(args.output_dir)

    any_output = False
    for protocol in ACTUAL_PROTOCOLS:
        records_by_mode = all_data[protocol]
        groups = build_speed_groups(records_by_mode)
        if not any(groups.values()):
            print(f"No usable dual-stack download-speed data for {protocol}, skipping.", file=sys.stderr)
            continue

        csv_path = os.path.join(args.output_dir, f"download_speed_dualstack_{protocol.lower()}.csv")
        write_speed_csv(groups, csv_path)

        out_path = os.path.join(args.output_dir, f"download_speed_dualstack_{protocol}.png")
        result = plot_download_speed(groups, out_path, protocol)
        if result:
            any_output = True
            print(f"Download-speed plot saved to {result}", file=sys.stderr)

    if not any_output:
        print("No usable records for any protocol, nothing was plotted.", file=sys.stderr)


if __name__ == "__main__":
    main()