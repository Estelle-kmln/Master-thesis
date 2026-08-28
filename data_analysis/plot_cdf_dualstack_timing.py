#!/usr/bin/env python
"""
Complementary to plot_timing_breakdown.py: instead of median stacked
phases, this shows the full distribution of TCP_time, SSL_time, TTFB and
download_time as CDFs, restricted to "real" dual-stack domains and split
by which IP version actually served the resource (Happy-Eyeballs racing
outcome).

Single data source per protocol, read directly from the matching
*_dual_stack_*.json file (no cross-file merging, no ipv4_only/ipv6_only
files involved at all): a domain's resources for a given actual protocol
are kept only if that domain has, *specifically within that protocol*,
at least one countable IPv4-only resource AND at least one countable
IPv6-only resource (status_v4Sess == 200 xor status_v6Sess == 200) --
i.e. eligibility is decided per (domain, actual_protocol) pair, not once
per domain across all protocols pooled together. This is the same "real
dual-stack" definition as build_dual_stack_rank_records() /
compute_percentages_dual_stack() in plot_deg_dual.py, and as
plot_timing_breakdown.py. A domain can therefore be "real dual-stack"
for HTTP/1 while not qualifying for QUIC, if its QUIC resources all
happened to go out over a single IP version.

One figure per protocol, 8 curves total: 4 timing phases (TCP / SSL /
TTFB / Download) x 2 IP versions (IPv4 / IPv6), all from the resources of
those real dual-stack domains. Color encodes IP version (IPv4 orange,
IPv6 blue -- same convention as IP_VERSION_COLORS in
plot_speed_vs_size.py), linestyle encodes the timing phase (solid /
dashed / dotted / dash-dot) so the 8 curves stay distinguishable even in
black & white.

Each resource contributes to a phase's CDF only if that phase's raw field
is present (e.g. ssl_time is absent for non-TLS or reused connections) --
same "only where available" convention as aggregate_phase_stats() in
plot_timing_breakdown.py. Sample size therefore varies phase to phase;
see the CSV for exact counts.

Outputs per protocol:
  - cdf_timing_dualstack_{protocol}.csv   (full-resolution records)
  - cdf_timing_dualstack_{protocol}.png   (8-curve CDF figure)
All 4 protocol figures share an identical, data-driven x-axis range (see
compute_global_x_max) so they're directly comparable. The range is
clipped to the --xlim-percentile percentile (default 99) of pooled values
so a handful of extreme outliers don't stretch the axis and flatten every
other curve.
"""

import argparse
import csv
import glob
import os
import sys

import ijson
import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt
matplotlib.rcParams.update({"font.size": 13})

from timing_sanity import TimingIssueTracker

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

IP_VERSIONS = ["ipv4", "ipv6"]
IP_VERSION_LABELS = {"ipv4": "IPv4", "ipv6": "IPv6"}
# Same convention as IP_VERSION_COLORS in plot_speed_vs_size.py.
IP_VERSION_COLORS = {
    "ipv4": "#DD8452",  # orange
    "ipv6": "#4C72B0",  # blue
}

# The 4 phases plotted, in legend order, and the linestyle used to tell
# them apart (color is already spoken for by IP version here).
METRICS = [
    ("dns_time",      "DNS",      ":"),
    ("tcp_time",      "TCP",      "-"),
    ("ssl_time",      "SSL",      "--"),
    ("ttfb",          "TTFB",     (0, (1, 5))),  # dotted
    ("download_time", "Download", "-."),
]

# A phase/IP-version curve needs at least this many samples before it's
# drawn at all, so a handful of stray resources don't produce a
# meaningless "CDF" of 2 points.
MIN_CURVE_SAMPLES = 5


def classify_actual_protocol(resource):
    """
    Classify a resource by the actual network protocol it used.
    Precedence: QUIC > HTTP2 > HTTP1.
    Returns 'QUIC', 'HTTP2', 'HTTP1', or None if unknown.
    """
    if resource.get("using_quic") or resource.get("http_version") == "h3":
        return "QUIC"
    if resource.get("http2_used") or resource.get("http_version") == "h2":
        return "HTTP2"
    if resource.get("http1_used") or resource.get("http_version") in ("h1", "http/1.1", "http/1.0"):
        return "HTTP1"
    return None


def find_all_dual_stack_files(input_dir):
    """Find ALL dual_stack JSON files across all four collection-mode variants."""
    return sorted(glob.glob(os.path.join(input_dir, "*_dual_stack_*.json")))



def _resolve_ip_version(resource):
    """
    Return 'ipv4', 'ipv6', or None. Only unambiguous cases count: exactly
    one of the two protocols returned a 200. Resources where both or
    neither succeeded are not attributable to a single protocol and are
    skipped (same "countable" convention as plot_timing_breakdown.py and
    plot_speed_vs_size.py).
    """
    v4_ok = resource.get("status_v4Sess") == 200
    v6_ok = resource.get("status_v6Sess") == 200
    if v4_ok and not v6_ok:
        return "ipv4"
    if v6_ok and not v4_ok:
        return "ipv6"
    return None


def _countable_v4_v6_per_protocol(info):
    """
    Given a domain's info dict, return {actual_protocol: (v4_count, v6_count)}:
    the number of its resources reachable via IPv4 only vs IPv6 only,
    tallied separately for each actual protocol the domain used. Same
    per-protocol eligibility definition as compute_percentages_dual_stack()
    / build_dual_stack_rank_records() in plot_deg_dual.py, and as
    collect_records_for_actual_protocol() in plot_timing_breakdown.py.
    """
    counts = {proto: [0, 0] for proto in ACTUAL_PROTOCOLS}
    for resource in info.get("resources") or []:
        ip_version = _resolve_ip_version(resource)
        if ip_version is None:
            continue
        actual_proto = classify_actual_protocol(resource)
        if actual_proto is None:
            continue
        idx = 0 if ip_version == "ipv4" else 1
        counts[actual_proto][idx] += 1
    return counts


def collect_records_by_actual_protocol(input_dir, chunk_size, progress, tracker):
    """
    Read ALL *_dual_stack_*.json files, classify each resource by its actual
    protocol, deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: [per-resource record dicts]}
    A domain's resources for a given actual protocol are kept only if that
    domain is "real dual-stack" *for that protocol specifically* -- i.e. it
    has at least one countable IPv4-only AND one countable IPv6-only
    resource within that protocol (see _countable_v4_v6_per_protocol()).
    This is decided independently per protocol, so a domain can qualify for
    HTTP/1 while being excluded from QUIC. Cached/prefetched resources are
    excluded. Resources with a corrupted timing sub-record (see
    timing_sanity.py) have all 5 timing fields nulled out here -- tracked
    via `tracker` -- so they can't leak into a CDF as bogus (often negative)
    points.
    """
    all_files = find_all_dual_stack_files(input_dir)
    results = {proto: [] for proto in ACTUAL_PROTOCOLS}
    seen = set()  # (domain, url, actual_protocol)

    n_domains = 0
    n_kept_by_proto = {proto: 0 for proto in ACTUAL_PROTOCOLS}
    n_seen_resources = 0
    n_kept_resources = 0
    n_duplicates = 0
    n_unknown_proto = 0

    for filepath in all_files:
        print(f"Reading {filepath} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                n_domains += 1
                if progress and n_domains % chunk_size == 0:
                    print(f"  ...scanned {n_domains} domains so far", file=sys.stderr)

                per_proto_counts = _countable_v4_v6_per_protocol(info)
                eligible_protos = {
                    proto for proto, (v4, v6) in per_proto_counts.items()
                    if v4 > 0 and v6 > 0
                }
                if not eligible_protos:
                    continue
                for proto in eligible_protos:
                    n_kept_by_proto[proto] += 1

                for resource in info.get("resources") or []:
                    n_seen_resources += 1

                    if resource.get("from_cache") or resource.get("from_service_worker") \
                            or resource.get("from_prefetch_cache"):
                        continue

                    ip_version = _resolve_ip_version(resource)
                    if ip_version is None:
                        continue

                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None:
                        n_unknown_proto += 1
                        continue
                    if actual_proto not in eligible_protos:
                        continue  # domain isn't real dual-stack for this protocol

                    url = resource.get("url") or ""
                    key = (domain, url, actual_proto)
                    if key in seen:
                        n_duplicates += 1
                        continue
                    seen.add(key)

                    clean = tracker.clean(
                        resource, domain=domain, url=url, media_type=resource.get("type"),
                        protocol=actual_proto, ip_version=ip_version,
                    )
                    if clean is None:
                        continue
                    results[actual_proto].append({
                        "domain": domain,
                        "protocol_mode": actual_proto,
                        "ip_version": ip_version,
                        "dns_time": clean["dns_time"],
                        "tcp_time": clean["tcp_time"],
                        "ssl_time": clean["ssl_time"],
                        "ttfb": clean["ttfb"],
                        "download_time": clean["download_time"],
                    })
                    n_kept_resources += 1

    for proto in ACTUAL_PROTOCOLS:
        print(
            f"  {proto}: {n_kept_by_proto[proto]}/{n_domains} domain(s) kept as "
            "'real' dual-stack for that protocol",
            file=sys.stderr,
        )
    print(
        f"  kept {n_kept_resources}/{n_seen_resources} resources "
        f"({n_duplicates} duplicate(s) excluded, {n_unknown_proto} unknown protocol)",
        file=sys.stderr,
    )
    return results


def _fmt_ms(val):
    """Format an optional millisecond timing value, or '' if missing."""
    return f"{val:.6f}" if val is not None else ""


def write_cdf_csv(records, csv_path):
    """Write every kept record (one protocol, dual-stack only) to one CSV."""
    fieldnames = [
        "Domain", "Protocol Mode", "IP Version",
        "DNS Time ms", "TCP Time ms", "SSL Time ms", "TTFB ms", "Download Time ms",
    ]
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(fieldnames)
        for r in records:
            writer.writerow([
                r["domain"], r["protocol_mode"], r["ip_version"], _fmt_ms(r["dns_time"]),
                _fmt_ms(r["tcp_time"]), _fmt_ms(r["ssl_time"]),
                _fmt_ms(r["ttfb"]), _fmt_ms(r["download_time"]),
            ])
    print(f"CSV written to {csv_path}", file=sys.stderr)


def _values_for(records, ip_version, field):
    """All non-missing values of one phase, for one IP version."""
    return [
        r[field] for r in records
        if r["ip_version"] == ip_version and r[field] is not None
    ]


def _ecdf(values):
    """Sorted x's and their empirical CDF y's (steps-post friendly)."""
    xs = np.sort(np.asarray(values, dtype=float))
    ys = np.arange(1, len(xs) + 1) / len(xs)
    return xs, ys


def compute_global_x_max(results_by_protocol, percentile):
    """
    Pool every kept value across all 4 protocols, both IP versions and all
    4 phases, and return the given percentile -- used as a shared x-axis
    upper bound so the 4 protocol figures are directly comparable and
    aren't stretched flat by a handful of extreme outliers.
    """
    pooled = []
    for records in results_by_protocol.values():
        for field, _, _ in METRICS:
            pooled.extend(v for v in (r[field] for r in records) if v is not None)
    if not pooled:
        return None
    return float(np.percentile(pooled, percentile))


def plot_cdf(records, output_path, protocol, x_max=None):
    """
    Single figure, 8 curves: 4 phases (linestyle) x 2 IP versions (color),
    all drawn from the real-dual-stack resources of one protocol.
    """
    fig, ax = plt.subplots(figsize=(8, 6))

    any_data = False
    for field, label, linestyle in METRICS:
        for ip_version in IP_VERSIONS:
            values = _values_for(records, ip_version, field)
            if len(values) < MIN_CURVE_SAMPLES:
                continue
            xs, ys = _ecdf(values)
            any_data = True
            line, = ax.plot(
                xs, ys,
                drawstyle="steps-post",
                linestyle=linestyle if isinstance(linestyle, str) else "-",
                linewidth=1.6,
                color=IP_VERSION_COLORS[ip_version],
                label=f"{label} ({IP_VERSION_LABELS[ip_version]}, n={len(values)})",
            )

            if isinstance(linestyle, tuple):
                offset, dashes = linestyle
                line.set_dashes(dashes)

    if not any_data:
        plt.close(fig)
        return None

    if x_max is not None and x_max > 0:
        ax.set_xlim(0, x_max)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("Time (ms)")
    ax.set_ylabel("CDF (fraction of resources)")
    # fig.suptitle(f"Timing-phase CDFs, real dual-stack domains ({protocol})", y=1.0)
    # ax.set_title(
    #     "Solid = TCP, dashed = SSL, dotted = TTFB, dash-dot = Download; "
    #     "orange = IPv4, blue = IPv6",
    #     fontsize=10, color="#555555", pad=10,
    # )
    ax.grid(True, which="major", linestyle="-", linewidth=0.4, alpha=0.4)
    ax.legend(loc="lower right", frameon=False, fontsize=10)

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
        help="Directory containing the *_dual_stack_*.json files for all 4 protocol "
        "variants (ipv4_only/ipv6_only files are not used by this script)",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size", type=int, default=20000,
        help="Resources/domains scanned between progress prints (default 20000)",
    )
    ap.add_argument(
        "--xlim-percentile", type=float, default=99,
        help="Percentile (pooled across all protocols/phases/IP versions) used as the "
        "shared x-axis upper bound, so outliers don't flatten the curves (default 99)",
    )
    ap.add_argument("--progress", action="store_true", help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    tracker = TimingIssueTracker("cdf_dualstack_timing")
    results_by_protocol = collect_records_by_actual_protocol(
        args.input_dir, args.chunk_size, args.progress, tracker
    )
    tracker.write_report(args.output_dir)

    # Write per-protocol CSVs
    for protocol in ACTUAL_PROTOCOLS:
        records = results_by_protocol[protocol]
        if not records:
            print(f"No usable records for {protocol}, skipping.", file=sys.stderr)
            continue
        csv_path = os.path.join(args.output_dir,
                                f"cdf_timing_dualstack_{protocol.lower()}.csv")
        write_cdf_csv(records, csv_path)

    if not any(results_by_protocol.values()):
        print("No usable records for any protocol, nothing to plot.", file=sys.stderr)
        return

    # Shared x-axis upper bound across all 3 protocol figures
    x_max = compute_global_x_max(results_by_protocol, args.xlim_percentile)
    print(f"\nGlobal x-axis max ({args.xlim_percentile}th percentile): {x_max} ms",
          file=sys.stderr)

    for protocol in ACTUAL_PROTOCOLS:
        records = results_by_protocol[protocol]
        if not records:
            continue
        out_path = os.path.join(args.output_dir,
                                f"cdf_timing_dualstack_{protocol.lower()}.png")
        result = plot_cdf(records, out_path, protocol, x_max)
        if result:
            print(f"CDF plot saved to {result}", file=sys.stderr)
        else:
            print(f"No usable data for {protocol}, skipping CDF plot.", file=sys.stderr)


if __name__ == "__main__":
    main()