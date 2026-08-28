#!/usr/bin/env python
"""
Builds a "degree of dual-stack" histogram: for every domain, look at all its resources,
and count how many were reachable via IPv4 only
(status_v4Sess == 200 and status_v6Sess != 200) vs IPv6 only
(status_v6Sess == 200 and status_v4Sess != 200). Resources where both or
neither protocol succeeded are not "countable" and are ignored.

Data is read directly from the per-mode JSON files (no merging step):

  - "dual_stack": from *_dual_stack_*.json files, restricted to domains with
    real evidence of Happy-Eyeballs racing -- at least one countable IPv4-only
    resource AND at least one countable IPv6-only resource. These domains land
    in the ]0%,100%[ bins (green). Domains where every resource was served via
    a single protocol are excluded (same "real dual-stack" definition as
    build_dual_stack_rank_records() in plot_speed_vs_size.py).
  - "ipv4_only": from *_ipv4_only_*.json files. All such domains are counted
    in the 0% bin (orange) by definition.
  - "ipv6_only": from *_ipv6_only_*.json files. All such domains are counted
    in the 100% bin (blue) by definition.

The histogram shows 12 categorical bars:
    0%,  ]0%,10%], ]10%,20%], ..., ]90%,100%[,  100%

The 0% bar is orange (IPv4-only domains), the 100% bar is blue (IPv6-only
domains), and the middle ten bars are green (real dual-stack domains).

Input data comes from netquartz output split by reachability class and
protocol, e.g.:
    <prefix>_dual_stack_http2_no_quic.json
    <prefix>_ipv4_only_http2_no_quic.json
    <prefix>_ipv6_only_http2_no_quic.json
(plus the http2_quic / no_http2_no_quic / no_http2_quic variants).
"""

import numpy as np
import matplotlib.pyplot as plt
import argparse
import bisect
import csv
import glob
import os
import sys
from collections import defaultdict

import ijson
import matplotlib

matplotlib.use("Agg")
matplotlib.rcParams.update({"font.size": 13})
DEFAULT_RANK_CUTOFFS = [1, 10, 100, 1000, 10000, 100000, 1000000]

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]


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


def find_all_files(input_dir, mode):
    """Find ALL files for a given mode across all four collection-mode variants."""
    return sorted(glob.glob(os.path.join(input_dir, f"*_{mode}_*.json")))




def countable_v4_v6(info):
    """
    Given a domain's info dict, return (v4_count, v6_count): the number of
    its resources that were reachable via IPv4 only and via IPv6 only,
    respectively. Resources where both or neither protocol succeeded are not
    countable and contribute to neither count.
    """
    v4_count = 0
    v6_count = 0
    for resource in info.get("resources") or []:
        v4_ok = resource.get("status_v4Sess") == 200
        v6_ok = resource.get("status_v6Sess") == 200
        if v4_ok and not v6_ok:
            v4_count += 1
        elif v6_ok and not v4_ok:
            v6_count += 1
        # both ok, or both failed: not countable, skip
    return v4_count, v6_count


def compute_percentages_dual_stack(files, chunk_size, progress):
    """
    Stream through ALL dual-stack files, classify resources by actual protocol,
    deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: [pct_v6_per_domain]}
    Each entry in the list is the % of IPv6-only resources (vs total countable)
    for one domain, computed only from resources using that actual protocol.
    Only domains with at least one countable IPv4-only AND one countable
    IPv6-only resource (for that protocol) are included.
    """
    # per_domain_counts[domain][actual_proto] = {"v4": n, "v6": n}
    per_domain = defaultdict(lambda: defaultdict(lambda: {"v4": 0, "v6": 0}))
    seen = set()  # (domain, url, actual_proto) -- dedup across file variants
    n_domains_seen = 0
    n_unknown_proto = 0
    n_duplicates = 0

    for filepath in files:
        print(f"Processing {os.path.basename(filepath)} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                n_domains_seen += 1
                if progress and n_domains_seen % chunk_size == 0:
                    print(f"  ...processed {n_domains_seen} domains", file=sys.stderr)

                for resource in info.get("resources") or []:
                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200
                    if not ((v4_ok and not v6_ok) or (v6_ok and not v4_ok)):
                        continue  # not countable

                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None:
                        n_unknown_proto += 1
                        continue

                    url = resource.get("url") or ""
                    key = (domain, url, actual_proto)
                    if key in seen:
                        n_duplicates += 1
                        continue
                    seen.add(key)

                    if v4_ok:
                        per_domain[domain][actual_proto]["v4"] += 1
                    else:
                        per_domain[domain][actual_proto]["v6"] += 1

    results = {proto: [] for proto in ACTUAL_PROTOCOLS}
    n_kept = defaultdict(int)
    n_skipped = defaultdict(int)

    for domain, proto_counts in per_domain.items():
        for proto, counts in proto_counts.items():
            v4, v6 = counts["v4"], counts["v6"]
            if v4 == 0 or v6 == 0:
                n_skipped[proto] += 1
                continue
            pct_v6 = (v6 / (v4 + v6)) * 100.0
            results[proto].append(pct_v6)
            n_kept[proto] += 1

    for proto in ACTUAL_PROTOCOLS:
        print(
            f"  {proto}: {n_kept[proto]} domain(s) kept as real dual-stack "
            f"(had countable resources on both protocols), {n_skipped[proto]} skipped",
            file=sys.stderr,
        )
    print(
        f"  ({n_duplicates} duplicate resource(s) excluded, "
        f"{n_unknown_proto} resource(s) with unknown protocol excluded)",
        file=sys.stderr,
    )
    return results


def count_unique_domains(files, label, chunk_size, progress):
    """Count unique domains across all given files (deduplicated by domain name)."""
    seen = set()
    n_seen = 0
    for filepath in files:
        print(f"Processing {os.path.basename(filepath)} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, _info in ijson.kvitems(f, "", use_float=True):
                seen.add(domain)
                n_seen += 1
                if progress and n_seen % chunk_size == 0:
                    print(f"  ...processed {n_seen} domain record(s)", file=sys.stderr)
    print(f"{label}: {len(seen)} unique domain(s)", file=sys.stderr)
    return len(seen)


def plot_deg_dual(dual_stack_percentages, n_ipv4_only, n_ipv6_only, output_dir, protocol):
    """
    Plot the degree-of-dual-stack histogram with 12 categorical bars.

    Bar coloring reflects the data source:
      - 0% bin   (orange): IPv4-only domains (count = n_ipv4_only)
      - ]0%,100%[ bins (green): real dual-stack domains
      - 100% bin (blue): IPv6-only domains (count = n_ipv6_only)

    Real dual-stack domains always fall strictly between 0% and 100% because
    they are required to have at least one countable resource on each protocol.
    """
    # (lower, upper, lower_inclusive, upper_inclusive, label)
    bin_defs = [
        (0, 0, True, True, "0%"),
        (0, 10, False, True, "]0%,10%]"),
        (10, 20, False, True, "]10%,20%]"),
        (20, 30, False, True, "]20%,30%]"),
        (30, 40, False, True, "]30%,40%]"),
        (40, 50, False, True, "]40%,50%]"),
        (50, 60, False, True, "]50%,60%]"),
        (60, 70, False, True, "]60%,70%]"),
        (70, 80, False, True, "]70%,80%]"),
        (80, 90, False, True, "]80%,90%]"),
        (90, 100, False, False, "]90%,100%["),
        (100, 100, True, True, "100%"),
    ]

    counts = np.zeros(len(bin_defs), dtype=int)

    # The 0% bin is entirely IPv4-only domains
    counts[0] = n_ipv4_only

    # Middle bins come from real dual-stack percentages (always in ]0%, 100%[)
    for pct in dual_stack_percentages:
        for i, (lo, hi, lo_incl, hi_incl, _) in enumerate(bin_defs[1:-1], start=1):
            lo_ok = pct >= lo if lo_incl else pct > lo
            hi_ok = pct <= hi if hi_incl else pct < hi
            if lo_ok and hi_ok:
                counts[i] += 1
                break

    # The 100% bin is entirely IPv6-only domains
    counts[-1] = n_ipv6_only

    total = counts.sum()
    pct_of_sites = 100.0 * counts / total if total else counts.astype(float)
    labels = [b[4] for b in bin_defs]
    x = np.arange(len(bin_defs))

    # orange for 0% (IPv4-only), green for middle (real dual-stack), blue for 100% (IPv6-only)
    colors = ["#DD8452"] + ["#55A868"] * 10 + ["#4C72B0"]

    fig, ax = plt.subplots(figsize=(11, 6))
    ax.bar(x, pct_of_sites, width=1.0, edgecolor="black", color=colors)

    # 50/50 sits exactly on the boundary between the ]40%,50%] and
    # ]50%,60%] bins (indices 5 and 6), so the reference line goes between
    # those two bars rather than through the middle of one of them.
    ax.axvline(5.5, color="red", linestyle="--", linewidth=1, label="50 / 50")

    ax.set_xlim(-0.5, len(bin_defs) - 0.5)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=45, ha="right")
    ax.set_xlabel(
        "Share of a domain's resources that are IPv6-only\n"
        "(0% = fully IPv4-only  <->  100% = fully IPv6-only, everything in between is dual-stack)"
    )
    ax.set_ylabel("% of sites")
    # ax.set_title(
    #     "Degree of dual-stack: IPv4-only vs IPv6-only resources per domain")

    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor="#DD8452", edgecolor="black", label="IPv4-only domains"),
        Patch(facecolor="#55A868", edgecolor="black", label="Real dual-stack domains"),
        Patch(facecolor="#4C72B0", edgecolor="black", label="IPv6-only domains"),
    ]
    ax.grid(True, alpha=0.3)
    ax.legend(handles=legend_elements)

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"dual_stack_degrees_{protocol}.png")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def load_rank_csv(path):
    """
    Parse the CrUX-style rank CSV (header: Rank,Domain,Open Page Rank) into a
    {domain: rank} dict. Loaded fully into memory -- this is just a
    domain -> int mapping, orders of magnitude smaller than the JSON result
    files, so it's fine to keep it all in RAM even for a top-1M list.
    """
    rank_map = {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                rank_map[row["Domain"]] = int(row["Rank"])
            except (KeyError, ValueError, TypeError):
                continue
    return rank_map


def build_dual_stack_rank_records(files, rank_map, chunk_size, progress):
    """
    Stream through ALL dual-stack files, classify resources by actual protocol,
    deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: [(domain, v4_prop, v6_prop, rank), ...]}
    Each entry represents one domain's per-actual-protocol resource balance,
    sorted by rank ascending.
    """
    per_domain = defaultdict(lambda: defaultdict(lambda: {"v4": 0, "v6": 0}))
    seen = set()  # (domain, url, actual_proto)
    n_unknown_proto = 0
    n_duplicates = 0

    for filepath in files:
        print(f"Processing {os.path.basename(filepath)} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for i, (domain, info) in enumerate(ijson.kvitems(f, "", use_float=True), start=1):
                if progress and i % chunk_size == 0:
                    print(f"  ...processed {i} domains", file=sys.stderr)

                if rank_map.get(domain) is None:
                    continue  # no rank, skip early

                for resource in info.get("resources") or []:
                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200
                    if not ((v4_ok and not v6_ok) or (v6_ok and not v4_ok)):
                        continue

                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None:
                        n_unknown_proto += 1
                        continue

                    url = resource.get("url") or ""
                    key = (domain, url, actual_proto)
                    if key in seen:
                        n_duplicates += 1
                        continue
                    seen.add(key)

                    if v4_ok:
                        per_domain[domain][actual_proto]["v4"] += 1
                    else:
                        per_domain[domain][actual_proto]["v6"] += 1

    results = {proto: [] for proto in ACTUAL_PROTOCOLS}
    n_unranked = 0
    n_zero_share = defaultdict(int)

    for domain, proto_counts in per_domain.items():
        rank = rank_map.get(domain)
        if rank is None or rank <= 0:
            n_unranked += 1
            continue

        for proto, counts in proto_counts.items():
            v4, v6 = counts["v4"], counts["v6"]
            total = v4 + v6
            if total == 0 or v4 == 0 or v6 == 0:
                n_zero_share[proto] += 1
                continue
            results[proto].append((domain, v4 / total, v6 / total, rank))

    for proto in ACTUAL_PROTOCOLS:
        results[proto].sort(key=lambda r: r[3])
        print(
            f"  {proto}: {len(results[proto])} dual-stack ranked domain(s) kept, "
            f"{n_zero_share[proto]} skipped (0% share on one side)",
            file=sys.stderr,
        )
    print(
        f"  ({n_unranked} domain(s) not in rank CSV, "
        f"{n_duplicates} duplicate resource(s) excluded, "
        f"{n_unknown_proto} resource(s) with unknown protocol)",
        file=sys.stderr,
    )
    return results


def write_dual_stack_rank_csv(records, output_path):
    """
    Write the ID,Domain,v4 Prop,v6 Prop,Top 1M Rank CSV, sorted by rank
    (already sorted by build_dual_stack_rank_records). ID is just the
    1-indexed row number -- it's what the plot's x-axis is built from.
    """
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ID", "Domain", "v4 Prop", "v6 Prop", "Top 1M Rank"])
        for i, (domain, v4_prop, v6_prop, rank) in enumerate(records, start=1):
            writer.writerow([i, domain, f"{v4_prop:.6f}", f"{v6_prop:.6f}", rank])
    print(f"Wrote {len(records)} row(s) -> {output_path}", file=sys.stderr)
    return output_path


def plot_dual_stack_by_rank(records, cutoffs, output_dir, proto, fig_width, fig_height):
    """
    Stacked bar chart of IPv4 vs IPv6 resource share, one bar per dual-stack
    domain. The x-axis is the row ID (1..N, one per kept domain) -- a
    continuous, gap-free sequence -- rather than the raw Top-1M rank, so
    domains that were excluded (not dual-stack, unranked, or uncountable)
    don't leave a hole. Tick labels ("Top 1", "Top 10", ...) are placed at
    whichever ID first reaches each rank threshold, which is why they end up
    unevenly spaced: it depends on how many dual-stack sites fall in each
    rank interval, not on the interval width itself.
    """
    if not records:
        print("No dual-stack ranked domains with countable resources; nothing to plot.",
              file=sys.stderr)
        return None

    ids = np.arange(1, len(records) + 1)
    ranks = [r[3] for r in records]  # already sorted ascending
    v4_prop = np.array([r[1] for r in records], dtype=float)
    v6_prop = np.array([r[2] for r in records], dtype=float)

    fig, ax = plt.subplots(figsize=(fig_width, fig_height))
    ax.bar(ids, v4_prop, width=1.0, color="#DD8452", edgecolor="none",
           linewidth=0, label="IPv4 resources")
    ax.bar(ids, v6_prop, bottom=v4_prop, width=1.0, color="#4C72B0", edgecolor="none",
           linewidth=0, label="IPv6 resources")

    ax.set_xlim(ids.min(), ids.max())
    ax.set_ylim(0, 1)

    # Place each "Top N" tick at the ID of the first domain whose rank >= N.
    # bisect_left assumes `ranks` is sorted ascending, which it is. Ticks
    # that would land within min_gap of the previous one are dropped so
    # labels don't overlap when many thresholds fall close together (e.g.
    # "Top 1" and "Top 10" when the first 10 ranks include few dual-stack
    # sites) -- widen --fig-width if you still see crowding.
    min_gap = max(1, int(0.015 * len(ranks)))
    tick_positions, tick_labels = [], []
    last_id = -min_gap
    for c in sorted(cutoffs):
        if c > ranks[-1]:
            continue  # cutoff beyond the last dual-stack domain we have
        idx = bisect.bisect_left(ranks, c)
        idx = min(idx, len(ranks) - 1)
        tick_id = idx + 1  # ids are 1-indexed
        if tick_id - last_id < min_gap:
            continue
        last_id = tick_id
        tick_positions.append(tick_id)
        tick_labels.append(f"Top {c:,}")

    ax.set_xticks(tick_positions)
    ax.set_xticklabels(tick_labels, rotation=45, ha="right")

    ax.set_xlabel("Dual-stack websites ranked according to Top1M")
    ax.set_ylabel("Percentage of resources")
    # fig.suptitle(f"Degree of dual-stack among dual-stack websites, by rank ({proto})",
    #              y=1.02)
    # Legend above the axes, matching "position_legend: above".
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.12), ncol=2, frameon=False)

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"dual_stack_degrees_by_rank_{proto}.png")
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir",
        required=True,
        help="Directory containing the *_dual_stack_*.json, *_ipv4_only_*.json "
        "and *_ipv6_only_*.json files for all 4 protocols",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size",
        type=int,
        default=20000,
        help="Domains scanned between progress prints (default 20000)",
    )
    ap.add_argument(
        "--rank-csv",
        default=None,
        required=True,
        help="CrUX-style CSV (header: Rank,Domain,Open Page Rank).",
    )
    ap.add_argument(
        "--rank-cutoffs",
        default=",".join(str(c) for c in DEFAULT_RANK_CUTOFFS),
        help="Comma-separated rank positions used as x-axis tick marks on the by-rank "
        f"figure. (default: {','.join(str(c) for c in DEFAULT_RANK_CUTOFFS)})",
    )
    ap.add_argument(
        "--fig-width",
        type=float,
        default=14.0,
        help="Width (inches) of the by-rank figure (default 14)",
    )
    ap.add_argument(
        "--fig-height",
        type=float,
        default=5.0,
        help="Height (inches) of the by-rank figure (default 5)",
    )
    ap.add_argument("--progress", action="store_true",
                    help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    print(f"Loading rank CSV {args.rank_csv} ...", file=sys.stderr)
    rank_map = load_rank_csv(args.rank_csv) if args.rank_csv else None
    if rank_map is not None:
        print(f"  {len(rank_map)} domain(s) with a rank", file=sys.stderr)

    dual_stack_files = find_all_files(args.input_dir, "dual_stack")
    ipv4_only_files = find_all_files(args.input_dir, "ipv4_only")
    ipv6_only_files = find_all_files(args.input_dir, "ipv6_only")

    dual_stack_pcts_by_proto = compute_percentages_dual_stack(
        dual_stack_files, args.chunk_size, args.progress)
    n_ipv4_only = count_unique_domains(ipv4_only_files, "IPv4-only", args.chunk_size, args.progress)
    n_ipv6_only = count_unique_domains(ipv6_only_files, "IPv6-only", args.chunk_size, args.progress)

    for proto in ACTUAL_PROTOCOLS:
        proto_lower = proto.lower()
        dual_stack_pcts = dual_stack_pcts_by_proto[proto]

        if not dual_stack_pcts and n_ipv4_only == 0 and n_ipv6_only == 0:
            print(f"No data for {proto}, skipping plot.", file=sys.stderr)
            continue

        out_path = plot_deg_dual(
            dual_stack_pcts, n_ipv4_only, n_ipv6_only, args.output_dir, proto)
        print(f"Plot saved to {out_path}", file=sys.stderr)

        if args.rank_csv:
            try:
                cutoffs = [int(c.strip()) for c in args.rank_cutoffs.split(",") if c.strip()]
            except ValueError:
                print(f"Could not parse --rank-cutoffs '{args.rank_cutoffs}'", file=sys.stderr)
                sys.exit(1)

            rank_records_by_proto = build_dual_stack_rank_records(
                dual_stack_files, rank_map, args.chunk_size, args.progress)
            rank_records = rank_records_by_proto[proto]
            csv_path = os.path.join(args.output_dir, f"dual_stack_by_rank_{proto_lower}.csv")
            if os.path.exists(csv_path):
                print(f"Reusing existing dual-stack rank CSV: {csv_path}", file=sys.stderr)
            else:
                write_dual_stack_rank_csv(rank_records, csv_path)
            rank_out_path = plot_dual_stack_by_rank(
                rank_records, cutoffs, args.output_dir, proto, args.fig_width, args.fig_height)
            if rank_out_path:
                print(f"By-rank plot saved to {rank_out_path}", file=sys.stderr)
        else:
            print("No --rank-csv given, skipping the by-rank figure.", file=sys.stderr)


if __name__ == "__main__":
    main()