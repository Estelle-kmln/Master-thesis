#!/usr/bin/env python
"""
Complementary to plot_speed_vs_size.py: instead of speed vs. resource
size, this breaks each resource load down into its network-timing phases
-- DNS, TCP, SSL, TTFB, Download -- and shows them as a stacked bar per
category, for the 4 protocol modes ((no_)http2, (no_)quic).

Same 3 data sources as plot_speed_vs_size.py, read directly from the
matching JSON files (no cross-file merging):
  - "dual_stack": from the *_dual_stack_*.json file only, restricted to
    "real" dual-stack domains -- at least one countable IPv4-only resource
    AND at least one countable IPv6-only resource for that domain
    (status_v4Sess == 200 xor status_v6Sess == 200). Same definition as
    build_dual_stack_rank_records() in plot_deg_dual.py and as
    plot_speed_vs_size.py.
  - "ipv4_only" / "ipv6_only": from their respective files, as-is.

Two families of figures per protocol:

  1. timing_by_mode_{protocol}.png / pace_by_mode_{protocol}.png
     3 stacked bars: IPv4-only, IPv6-only, Dual-stack (both protocols
     pooled together, real dual-stack domains only).

  2. timing_by_ipversion_dualstack_{protocol}.png / pace_by_ipversion_dualstack_{protocol}.png
     2 stacked bars: IPv4 vs IPv6, both drawn only from real dual-stack
     domains -- i.e. Happy-Eyeballs racing outcomes, same population as
     speed_vs_size_by_ipversion_{protocol}.png.

Each bar is split into 5 segments -- DNS / TCP / SSL / TTFB / Download --
using the median of that phase's raw timing field across whichever
resources in that group actually have it (sample size varies by phase;
see the CSVs for exact counts). These fields are already close-to-additive
phase durations in this dataset (Chrome-DevTools-style dns/connect/ssl/
wait/receive breakdown), so stacking them gives a height close to, but not
exactly, the median total_time -- some discrepancy is expected from
overlapping phases (e.g. connection reuse, H2 multiplexing) and is not a
bug.

The "pace" figures are the same breakdown but with each phase's time
divided by the resource's size, per your definition (ms per KB -- lower
is faster, i.e. it's a "pace", the inverse of the throughput/speed used in
plot_speed_vs_size.py). Only the pace figures need a resolvable size, so
size_bytes is looked up per-resource but is NOT used to filter the
resource population: every resource that has the phase field itself is
kept for the timing (ms) figures, exactly like
plot_cdf_dualstack_timing.py / plot_timing_by_media_type.py. A resource
missing size_bytes just contributes to the timing figures and not the
pace ones -- requiring a resolvable size to appear in the timing charts
at all was previously introducing a large, systematic selection bias
(resources without a resolvable size, mostly opaque cross-origin
responses, are far more common on the IPv4 side than the IPv6 side in
this dataset, which was enough to flip the IPv4-vs-IPv6 comparison for
some protocols). Each phase is therefore aggregated over a population
that can differ between the "time" and "pace" metrics for the same bar;
see aggregate_phase_stats().

Outputs per protocol:
  - timing_size_{protocol}.csv                          (full-resolution records)
  - timing_breakdown_by_mode_{protocol}.csv              (aggregated: phase medians + n)
  - timing_breakdown_by_ipversion_dualstack_{protocol}.csv
  - timing_by_mode_{protocol}.png / pace_by_mode_{protocol}.png
  - timing_by_ipversion_dualstack_{protocol}.png / pace_by_ipversion_dualstack_{protocol}.png
Each figure's y-axis is scaled to its own data independently -- there is
no shared/fixed y-axis range across the 3 protocols.

Additionally, once per run (not per protocol):
  - false_dual_stack_domains.csv -- every domain from the dual_stack
    file(s) that was dropped for a given actual protocol because all of
    its countable resources under that protocol went out over a single
    IP version (i.e. not "real" dual-stack there). Counts and domain
    names are also printed to stderr (see report_false_dual_stack()).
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
from collections import defaultdict
matplotlib.rcParams.update({"font.size": 13})

from timing_sanity import TimingIssueTracker

ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

MODES = ["ipv4_only", "ipv6_only", "dual_stack"]
MODE_LABELS = {
    "ipv4_only": "IPv4-only",
    "ipv6_only": "IPv6-only",
    "dual_stack": "Dual-stack (real)",
}

IP_VERSIONS = ["ipv4", "ipv6"]
IP_VERSION_LABELS = {"ipv4": "IPv4", "ipv6": "IPv6"}

# The 5 stacked phases, in stacking order (bottom to top), and the raw
# JSON field each comes from.
PHASES = [
    ("dns_time", "DNS"),
    ("tcp_time", "TCP"),
    ("ssl_time", "SSL"),
    ("ttfb", "TTFB"),
    ("download_time", "Download"),
]

# Deliberately distinct from MODE_COLORS/IP_VERSION_COLORS used elsewhere
# (green/orange/blue for modes and IP versions), since here color encodes
# timing phase instead -- reusing those colors in a different role on an
# adjacent chart would be confusing.
PHASE_COLORS = {
    "dns_time": "#8172B2",       # purple
    "tcp_time": "#64B5CD",       # light blue
    "ssl_time": "#CCB974",       # khaki
    "ttfb": "#C44E52",           # red
    "download_time": "#55A868",  # green
}

# Minimum samples a phase needs (per bar) before it's trusted enough to
# annotate without a low-sample warning marker.
MIN_PHASE_SAMPLES = 5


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


def find_all_files_by_mode(input_dir, mode):
    """Find ALL files for a given mode across all four collection-mode variants."""
    return sorted(glob.glob(os.path.join(input_dir, f"*_{mode}_*.json")))


def _resolve_ip_version(resource):
    """
    Return 'ipv4', 'ipv6', or None. Only unambiguous cases count: exactly
    one of the two protocols returned a 200. Resources where both or
    neither succeeded are not attributable to a single protocol and are
    skipped (same "countable" convention as plot_media_type_ip_proto.py
    and plot_speed_vs_size.py).
    """
    v4_ok = resource.get("status_v4Sess") == 200
    v6_ok = resource.get("status_v6Sess") == 200
    if v4_ok and not v6_ok:
        return "ipv4"
    if v6_ok and not v4_ok:
        return "ipv6"
    return None


def _resolve_size_bytes(resource):
    """
    Bytes actually transferred for this resource. Prefers encoded_body_size
    (post-compression), falls back to transfer_size (usually identical),
    then to content_length_header_size for the resources missing both
    (mostly cross-origin/opaque responses).
    """
    for key in ("encoded_body_size", "transfer_size", "content_length_header_size"):
        val = resource.get(key)
        if val is not None and val > 0:
            return val
    return None


def collect_records_for_actual_protocol(input_dir, chunk_size, progress, tracker):
    """
    Build timing records for all 3 modes, classified by actual protocol.
    Returns (results, false_dual_stack_domains, real_dual_stack_domains):
      - results: {actual_protocol: {mode: [records]}}
      - false_dual_stack_domains: {actual_protocol: [domain, ...]} -- domains
        from the dual_stack file(s) that DO have countable resources under
        that actual protocol, but all via a single IP version (i.e. not
        "real" dual-stack for that protocol, so excluded from it).
      - real_dual_stack_domains: {actual_protocol: [domain, ...]} -- the
        domains that passed the eligibility check for that protocol.
    A domain that doesn't use a given protocol at all (0 countable
    resources under it, in either IP version) is not counted in either
    list for that protocol -- it's simply not applicable, not "removed".
    Dual_stack domains are filtered to real dual-stack per actual_proto.
    size_bytes is recorded per record but NOT used to filter the
    population -- it may be None, and is only consulted by the "pace"
    metric later (see aggregate_phase_stats()).
    """
    seen = {mode: set() for mode in MODES}  # mode -> set of (domain, url, actual_proto)
    n_duplicates = {mode: 0 for mode in MODES}  # mode -> duplicate/fallback resources excluded
    results = {proto: {mode: [] for mode in MODES} for proto in ACTUAL_PROTOCOLS}
    false_dual_stack_domains = {proto: [] for proto in ACTUAL_PROTOCOLS}
    real_dual_stack_domains = {proto: [] for proto in ACTUAL_PROTOCOLS}

    def _process_file(filepath, mode, is_dual_stack):
        print(f"Reading {filepath} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                if is_dual_stack:
                    # Per-actual-protocol dual-stack eligibility check
                    proto_v4 = defaultdict(int)
                    proto_v6 = defaultdict(int)
                    for resource in info.get("resources") or []:
                        ap = classify_actual_protocol(resource)
                        if ap is None:
                            continue
                        ip_ver = _resolve_ip_version(resource)
                        if ip_ver == "ipv4":
                            proto_v4[ap] += 1
                        elif ip_ver == "ipv6":
                            proto_v6[ap] += 1
                    eligible_protos = {
                        ap for ap in ACTUAL_PROTOCOLS
                        if proto_v4[ap] > 0 and proto_v6[ap] > 0
                    }
                    # Record false/real dual-stack status per protocol,
                    # only for protocols this domain actually uses.
                    for ap in ACTUAL_PROTOCOLS:
                        used_ap = proto_v4[ap] > 0 or proto_v6[ap] > 0
                        if not used_ap:
                            continue
                        if ap in eligible_protos:
                            real_dual_stack_domains[ap].append(domain)
                        else:
                            false_dual_stack_domains[ap].append(domain)
                    if not eligible_protos:
                        continue
                else:
                    eligible_protos = set(ACTUAL_PROTOCOLS)

                for resource in info.get("resources") or []:
                    if resource.get("from_cache") or resource.get("from_service_worker") \
                            or resource.get("from_prefetch_cache"):
                        continue

                    ip_version = _resolve_ip_version(resource)
                    if ip_version is None:
                        continue

                    # NOT a population filter: size_bytes may be None here.
                    # It's only consulted later, for the "pace" metric --
                    # see aggregate_phase_stats()/_phase_value(). Keeping a
                    # resource in the timing population regardless of
                    # whether its size is resolvable matches
                    # plot_cdf_dualstack_timing.py / plot_timing_by_media_type.py.
                    size_bytes = _resolve_size_bytes(resource)

                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None or actual_proto not in eligible_protos:
                        continue

                    url = resource.get("url") or ""
                    key = (domain, url, actual_proto)
                    if key in seen[mode]:
                        n_duplicates[mode] += 1
                        continue
                    seen[mode].add(key)

                    path = resource.get("Scamper_traceroute_path")
                    hop_count = len(path) if path else None
                    responsive_hops = sum(1 for hop in path if hop != "*") if path else None

                    media_type = resource.get("type")
                    clean = tracker.clean(
                        resource, domain=domain, url=url, media_type=media_type,
                        protocol=actual_proto, mode=mode, ip_version=ip_version,
                    )
                    if clean is None:
                        continue

                    results[actual_proto][mode].append({
                        "domain": domain,
                        "media_type": media_type,
                        "network_mode": mode,
                        "protocol_mode": actual_proto,
                        "ip_version": ip_version,
                        "size_bytes": size_bytes,
                        "dns_time": clean["dns_time"],
                        "tcp_time": clean["tcp_time"],
                        "ssl_time": clean["ssl_time"],
                        "ttfb": clean["ttfb"],
                        "download_time": clean["download_time"],
                        "total_time": clean["total_time"],
                        "hop_count": hop_count,
                        "responsive_hops": responsive_hops,
                    })

    for mode in MODES:
        all_files = find_all_files_by_mode(input_dir, mode)
        is_ds = (mode == "dual_stack")
        for filepath in all_files:
            _process_file(filepath, mode, is_ds)
        for proto in ACTUAL_PROTOCOLS:
            print(
                f"  {proto}/{mode}: {len(results[proto][mode])} record(s) kept",
                file=sys.stderr,
            )
        print(
            f"  {mode}: {n_duplicates[mode]} duplicate/fallback resource(s) excluded "
            "(across all 3 protocols)",
            file=sys.stderr,
        )

    return (
        {proto: results[proto] for proto in ACTUAL_PROTOCOLS},
        false_dual_stack_domains,
        real_dual_stack_domains,
    )


def report_false_dual_stack(false_dual_stack_domains, real_dual_stack_domains, output_dir):
    """
    Print, per actual protocol, how many (and which) domains from the
    dual_stack file(s) were dropped for not being "real" dual-stack under
    that protocol -- i.e. every countable resource they loaded under that
    protocol went out over a single IP version, so Happy-Eyeballs never
    actually raced for them there. Also writes the full list to a CSV so
    it isn't just lost in stderr scrollback.
    Returns the CSV path.
    """
    print("\nFalse dual-stack domain filtering (dual_stack source, per actual protocol):", file=sys.stderr)
    csv_path = os.path.join(output_dir, "false_dual_stack_domains.csv")
    all_removed = set()
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Protocol", "Domain"])
        for proto in ACTUAL_PROTOCOLS:
            removed = sorted(set(false_dual_stack_domains[proto]))
            kept = sorted(set(real_dual_stack_domains[proto]))
            all_removed.update(removed)
            print(
                f"  {proto}: {len(removed)} domain(s) removed as false dual-stack "
                f"(all their {proto} resources went via a single IP version), "
                f"{len(kept)} domain(s) kept as real dual-stack.",
                file=sys.stderr,
            )
            # if removed:
            #     print(f"    Removed: {', '.join(removed)}", file=sys.stderr)
            for d in removed:
                writer.writerow([proto, d])
    print(
        f"  TOTAL: {len(all_removed)} distinct domain(s) removed as false "
        "dual-stack in at least one protocol.",
        file=sys.stderr,
    )
    print(f"Full false dual-stack domain list written to {csv_path}", file=sys.stderr)
    return csv_path


def _fmt_ms(val):
    """Format an optional millisecond timing value, or '' if missing."""
    return f"{val:.6f}" if val is not None else ""


def write_timing_csv(records_by_mode, csv_path):
    """Write every kept record (all 3 modes for one protocol) to one CSV."""
    fieldnames = [
        "Domain", "Media Type", "Network Mode", "Protocol Mode", "IP Version",
        "Size Bytes", "DNS Time ms", "TCP Time ms", "SSL Time ms", "TTFB ms",
        "Download Time ms", "Total Time ms", "Hop Count", "Responsive Hops",
    ]
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(fieldnames)
        for mode in MODES:
            for r in records_by_mode.get(mode, []):
                writer.writerow([
                    r["domain"], r["media_type"], r["network_mode"], r["protocol_mode"],
                    r["ip_version"], r["size_bytes"],
                    _fmt_ms(r["dns_time"]), _fmt_ms(r["tcp_time"]), _fmt_ms(r["ssl_time"]),
                    _fmt_ms(r["ttfb"]), _fmt_ms(r["download_time"]), _fmt_ms(r["total_time"]),
                    r["hop_count"] if r["hop_count"] is not None else "",
                    r["responsive_hops"] if r["responsive_hops"] is not None else "",
                ])
    print(f"CSV written to {csv_path}", file=sys.stderr)


def _phase_value(record, phase_field, metric):
    """
    A single record's contribution to a phase, or None if that phase
    isn't available for this resource (or, for metric='pace', if the
    resource has no resolvable size). metric='time' -> raw ms.
    metric='pace' -> ms per KB (phase time / size), per the requested
    "time divided by size" definition -- lower is faster, i.e. this is a
    pace, the inverse of the throughput/speed used in
    plot_speed_vs_size.py.

    Only 'pace' consults size_bytes; 'time' returns the raw phase value
    regardless of whether size is resolvable, so the timing (ms) figures
    aren't silently restricted to the subset of resources with a known
    size. (Previously this compared metric to the string "download_time",
    which metric is never actually set to -- so the division below never
    ran and every "pace" figure was silently identical to its "time"
    counterpart. Fixed to check metric == "pace" instead.)
    """
    val = record[phase_field]
    if val is None:
        return None
    if metric != "pace":
        return val
    size_bytes = record["size_bytes"]
    if size_bytes is None:
        return None
    return val / (size_bytes / 1024.0)


def aggregate_phase_stats(records, metric):
    """
    For a group of records (one bar), compute the median value and sample
    count for each of the 5 phases. Each phase is aggregated only over the
    records where that specific phase is available -- sample size
    genuinely varies field to field (e.g. ssl_time is absent for
    non-TLS/reused connections).
    Returns a list aligned with PHASES: [(field, label, median, n), ...].
    """
    stats = []
    for field, label in PHASES:
        values = [v for v in (_phase_value(r, field, metric) for r in records) if v is not None]
        median = float(np.median(values)) if values else 0.0
        stats.append((field, label, median, len(values)))
    return stats


def write_breakdown_csv(stats_by_category, csv_path, category_header):
    """Aggregated CSV: one row per (category, phase) with median + n."""
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([category_header, "Phase", "Median Time ms", "Median Pace ms_per_KB", "N"])
        for category, (time_stats, pace_stats) in stats_by_category.items():
            for (field, label, t_median, t_n), (_, _, p_median, p_n) in zip(time_stats, pace_stats):
                writer.writerow([category, label, f"{t_median:.6f}", f"{p_median:.6f}", t_n])
    print(f"CSV written to {csv_path}", file=sys.stderr)


def _by_mode_groups(records_by_mode):
    return {MODE_LABELS[mode]: records_by_mode.get(mode, []) for mode in MODES}


def _by_ipversion_dualstack_groups(records_by_mode):
    dual_stack = records_by_mode.get("dual_stack", [])
    return {
        IP_VERSION_LABELS[v]: [r for r in dual_stack if r["ip_version"] == v]
        for v in IP_VERSIONS
    }


def _plot_stacked_bars(groups, output_path, title, subtitle, ylabel, metric):
    """
    Shared stacked-bar renderer: one bar per (category -> records) entry
    in `groups` (insertion order preserved), 5 phase segments each, with
    the segment's median value and, for segments below MIN_PHASE_SAMPLES
    samples, a small "(n=..)" low-sample marker instead of trusting the
    number silently.
    """
    categories = list(groups.keys())
    fig, ax = plt.subplots(figsize=(max(6, len(categories) * 2.2), 6.5))
    x = np.arange(len(categories))

    bottoms = np.zeros(len(categories))
    any_data = False
    for field, label in PHASES:
        heights = []
        counts = []
        for category in categories:
            stats = aggregate_phase_stats(groups[category], metric)
            stat = next(s for s in stats if s[0] == field)
            heights.append(stat[2])
            counts.append(stat[3])
        if any(h > 0 for h in heights):
            any_data = True
        heights = np.array(heights)
        ax.bar(x, heights, bottom=bottoms, width=0.6, color=PHASE_COLORS[field], label=label)
        for i, (h, n) in enumerate(zip(heights, counts)):
            if h <= 0:
                continue
            marker = "" if n >= MIN_PHASE_SAMPLES else "*"
            if h / (bottoms[i] + h + 1e-9) > 0.06:  # only label segments tall enough to read
                ax.annotate(
                    f"{h:.0f}{marker}",
                    xy=(x[i], bottoms[i] + h / 2), ha="center", va="center",
                    fontsize=10, color="white",
                )
        bottoms += heights

    if not any_data:
        plt.close(fig)
        return None

    for i, total in enumerate(bottoms):
        recs = list(groups.values())[i]
        n_total = sum(1 for r in recs if any(r[f] is not None for f, _ in PHASES))
        ax.annotate(
            f"{total:.0f}\n(n={n_total})",
            xy=(x[i], total), ha="center", va="bottom",
            fontsize=10, fontweight="bold", annotation_clip=False,
        )

    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.set_ylabel(ylabel)
    ax.set_ylim(top=max(bottoms) * 1.1 if any_data else 1)
    # fig.suptitle(title, y=1.02)
    # ax.set_title(subtitle, fontsize=10, color="#555555", pad=10)
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1), frameon=False, fontsize=10)
    ax.grid(True, axis="y", linestyle="-", linewidth=0.4, alpha=0.4)

    fig.tight_layout()
    fig.savefig(output_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return output_path


def plot_timing_by_mode(records_by_mode, output_dir, protocol, metric):
    """
    3 stacked bars -- IPv4-only, IPv6-only, Dual-stack (real, both
    protocols pooled) -- each split into the 5 timing phases.
    metric: 'time' (raw ms) or 'pace' (ms per KB).
    """
    groups = _by_mode_groups(records_by_mode)
    metric_label = "Median time (ms)" if metric == "time" else "Median pace (ms per KB, lower = faster)"
    file_prefix = "timing" if metric == "time" else "pace"
    # title = (
    #     f"Network timing breakdown by reachability mode ({protocol})" if metric == "time"
    #     else f"Per-KB timing breakdown by reachability mode ({protocol})"
    # )
    # subtitle = (
    #     "Stacked median DNS / TCP / SSL / TTFB / Download time; "
    #     "* marks a segment with fewer than "
    #     f"{MIN_PHASE_SAMPLES} samples for that phase"
    # )
    out_path = os.path.join(output_dir, f"{file_prefix}_by_mode_{protocol}.png")
    result = _plot_stacked_bars(groups, out_path, None, None, metric_label, metric)
    if result is None:
        print(f"No usable data for {protocol}, skipping {file_prefix}-by-mode plot.", file=sys.stderr)
    return result


def plot_timing_by_ipversion_dualstack(records_by_mode, output_dir, protocol, metric):
    """
    2 stacked bars -- IPv4 vs IPv6, both drawn only from real dual-stack
    domains -- each split into the 5 timing phases. Same population as
    speed_vs_size_by_ipversion_{protocol}.png in plot_speed_vs_size.py.
    metric: 'time' (raw ms) or 'pace' (ms per KB).
    """
    groups = _by_ipversion_dualstack_groups(records_by_mode)
    metric_label = "Median time (ms)" if metric == "time" else "Median pace (ms per KB, lower = faster)"
    file_prefix = "timing" if metric == "time" else "pace"
    # title = (
    #     f"Network timing breakdown, IPv4 vs IPv6 within real dual-stack domains ({protocol})" if metric == "time"
    #     else f"Per-KB timing breakdown, IPv4 vs IPv6 within real dual-stack domains ({protocol})"
    # )
    # subtitle = (
    #     "Stacked median DNS / TCP / SSL / TTFB / Download time; "
    #     "* marks a segment with fewer than "
    #     f"{MIN_PHASE_SAMPLES} samples for that phase"
    # )
    out_path = os.path.join(output_dir, f"{file_prefix}_by_ipversion_dualstack_{protocol}.png")
    result = _plot_stacked_bars(groups, out_path, None, None, metric_label, metric)
    if result is None:
        print(f"No usable data for {protocol}, skipping {file_prefix}-by-ipversion plot.", file=sys.stderr)
    return result


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir", required=True,
        help="Directory containing the *_dual_stack_*.json, *_ipv4_only_*.json "
        "and *_ipv6_only_*.json files for all 4 protocol variants",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size", type=int, default=20000,
        help="Resources/domains scanned between progress prints (default 20000)",
    )
    ap.add_argument("--progress", action="store_true", help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    results_by_protocol = {}

    # Pass 1: collect every protocol's data first (and write its CSVs) --
    # the y-axis ranges below need to see all 3 protocols before any
    # figure is drawn.
    print("Collecting timing records across all protocol variants and modes ...", file=sys.stderr)
    tracker = TimingIssueTracker("timing_breakdown")
    all_data, false_dual_stack_domains, real_dual_stack_domains = collect_records_for_actual_protocol(
        args.input_dir, args.chunk_size, args.progress, tracker
    )
    report_false_dual_stack(false_dual_stack_domains, real_dual_stack_domains, args.output_dir)
    tracker.write_report(args.output_dir)

    for protocol in ACTUAL_PROTOCOLS:
        records_by_mode = all_data[protocol]
        if not any(records_by_mode.values()):
            print(f"No usable records for {protocol}, skipping.", file=sys.stderr)
            continue
        results_by_protocol[protocol] = records_by_mode

        csv_path = os.path.join(args.output_dir, f"timing_size_{protocol.lower()}.csv")
        write_timing_csv(records_by_mode, csv_path)

        by_mode_groups = _by_mode_groups(records_by_mode)
        stats_by_mode = {
            category: (aggregate_phase_stats(recs, "time"), aggregate_phase_stats(recs, "pace"))
            for category, recs in by_mode_groups.items()
        }
        write_breakdown_csv(
            stats_by_mode,
            os.path.join(args.output_dir, f"timing_breakdown_by_mode_{protocol.lower()}.csv"),
            "Mode",
        )

        by_ipv_groups = _by_ipversion_dualstack_groups(records_by_mode)
        stats_by_ipv = {
            category: (aggregate_phase_stats(recs, "time"), aggregate_phase_stats(recs, "pace"))
            for category, recs in by_ipv_groups.items()
        }
        write_breakdown_csv(
            stats_by_ipv,
            os.path.join(args.output_dir,
                         f"timing_breakdown_by_ipversion_dualstack_{protocol.lower()}.csv"),
            "IP Version",
        )

    if not results_by_protocol:
        print("No usable records for any protocol, nothing to plot.", file=sys.stderr)
        return

    # Pass 2: plot every protocol's 4 figures, each auto-scaled to its own
    # data (no shared y-axis range across protocols).
    for protocol, records_by_mode in results_by_protocol.items():
        out_path = plot_timing_by_mode(records_by_mode, args.output_dir, protocol, "time")
        if out_path:
            print(f"Timing-by-mode plot saved to {out_path}", file=sys.stderr)

        out_path = plot_timing_by_mode(records_by_mode, args.output_dir, protocol, "pace")
        if out_path:
            print(f"Pace-by-mode plot saved to {out_path}", file=sys.stderr)

        out_path = plot_timing_by_ipversion_dualstack(records_by_mode, args.output_dir, protocol, "time")
        if out_path:
            print(f"Timing-by-ipversion plot saved to {out_path}", file=sys.stderr)

        out_path = plot_timing_by_ipversion_dualstack(records_by_mode, args.output_dir, protocol, "pace")
        if out_path:
            print(f"Pace-by-ipversion plot saved to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()