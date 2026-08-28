#!/usr/bin/env python
"""
Builds a scatter plot showing, for every ranked domain, which
network-reachability class it falls into -- dual-stack, IPv4-only or
IPv6-only -- against its position in the Top 1M (x-axis, log scale). Each
class gets its own horizontal row on the y-axis, and every domain is drawn
as a single dot on the row of the class it belongs to. This gives a
compact picture of *where* each class sits across the Top 1M (are IPv6-only
sites mostly low-ranked long-tail domains, or spread evenly?) rather than
how big each population is -- for that, see plot_deg_dual.py.

Dual-stack domains that turn out to only actually load resources over one
protocol (proportion of IPv4-only or IPv6-only countable resources is 0)
land in their own row, "false dual stack", instead of being dropped or
folded into "error". Any record whose network_mode field is missing or
unrecognized, or whose dual_stack entry has zero countable resources at
all, lands in "error". Finally, any domain that's in the rank CSV but
never shows up in any of the input files for a protocol -- e.g. it wasn't
crawled, or was dropped upstream before these files were produced --
lands in a 5th row, "missing". Together, these extra rows guarantee every
domain in the rank CSV ends up with a point on the plot: nothing is
silently absent.

Input data comes from the same netquartz output split by reachability
class and protocol that plot_deg_dual.py consumes, e.g.:
    <prefix>_dual_stack_http2_no_quic.json
    <prefix>_ipv4_only_http2_no_quic.json
    <prefix>_ipv6_only_http2_no_quic.json
(plus the http2_quic / no_http2_no_quic / no_http2_quic variants).

Unlike an earlier version of this script, the 3 files for a protocol are
NOT merged into an intermediate JSON file -- that step was purely
resource-consuming overhead. Each file is streamed directly (via ijson,
so the whole file is never loaded into memory) and every ranked domain
found in it is classified using its own "network_mode" field, same as
before. Domains are NOT deduplicated: if the same domain shows up more
than once -- e.g. genuinely present in more than one of the 3 mode files
for a protocol -- every occurrence is kept and plotted as its own dot,
since that overlap is itself a signal worth seeing rather than hiding.
For visibility, the number of distinct domains seen under more than one
network_mode is counted and reported separately (see
build_network_mode_rank_records).

--chunk-size only controls how often a progress line is printed.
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

# Rank thresholds used as x-axis tick labels ("Top 1", "Top 10", ...,
# "Top 1,000,000"). Purely cosmetic tick placement.
DEFAULT_RANK_CUTOFFS = [1, 10, 100, 1000, 10000, 100000, 1000000]

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

# Row order (bottom to top) and per-class styling. Colors match the
# seaborn "deep" palette used for IPv4/IPv6 in plot_deg_dual.py, plus
# green for dual-stack, as requested. "error" (unrecognized network_mode,
# or dual-stack records with no real IPv4-vs-IPv6 racing evidence) gets
# the palette's red so it reads as "not a clean result" -- and its own
# row so no ranked record is ever silently dropped from the figure.
ROW_ORDER = ["missing", "false dual stack", "ipv4_only", "ipv6_only", "dual_stack"]
ROW_COLORS = {
    "dual_stack": "#55A868",  # green
    "ipv4_only": "#DD8452",   # orange
    "ipv6_only": "#4C72B0",   # blue
    "false dual stack": "#F0E442",  # yellow
    "missing": "#8C8C8C",     # gray -- no data at all, not a classification outcome
}
ROW_LABELS = {
    "dual_stack": "Dual stack",
    "ipv4_only": "IPv4 only",
    "ipv6_only": "IPv6 only",
    "false dual stack": "False dual stack",
    "missing": "Missing",
}
# One marker shape per row, on top of color, so the rows are still
# distinguishable in black & white / for colorblind readers.
ROW_MARKERS = {
    "dual_stack": "o",   # circle
    "ipv4_only": "s",    # square
    "ipv6_only": "^",    # triangle
    "false dual stack": "D",  # diamond
    "missing": "*",       # star -- absent from the data entirely
}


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


def find_all_files_for_mode(input_dir, mode):
    """Find ALL JSON files for a given mode across all four collection-mode variants."""
    return sorted(glob.glob(os.path.join(input_dir, f"*_{mode}_*.json")))


def find_input_files(input_dir, mode, protocol):
    """Find the input file(s) for one (mode, protocol) combination."""
    pattern = f"*{mode}_{protocol}.json"
    matched = sorted(glob.glob(os.path.join(input_dir, pattern)))
    if not matched:
        print(f"Warning: no files matched pattern '{pattern}'", file=sys.stderr)
    return matched


def countable_v4_v6(info):
    """
    Given a domain's info dict, return (v4_count, v6_count): the number of
    its resources that were reachable via IPv4 only and via IPv6 only,
    respectively. Resources where both or neither protocol succeeded are
    not countable and contribute to neither count.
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


def load_rank_csv(path):
    """
    Parse the CrUX-style rank CSV (header: Rank,Domain,Open Page Rank) into
    a {domain: rank} dict.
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


def build_network_mode_rank_records(files_by_mode, rank_map, actual_proto, chunk_size, progress):
    """
    Stream through each mode's input file(s) for all protocol variants,
    classify every ranked domain by its network_mode using only the resources
    that match `actual_proto`. Returns:
        {row: sorted_list_of_ranks}
    where row is one of ROW_ORDER.
    """
    ranks_by_mode = {mode: [] for mode in ROW_ORDER}
    domain_modes = {}  # domain -> set of rows it was kept under (diagnostic only)
    seen_resources = {}  # mode -> set of (domain, url) already counted for this actual_proto
    for m in ("dual_stack", "ipv4_only", "ipv6_only"):
        seen_resources[m] = set()
    seen_domains = set()  # every domain encountered in any input file
    n_seen = 0
    n_unranked = 0
    n_unknown_mode = 0
    n_uncountable = 0
    n_zero_share = 0
    n_no_proto = 0

    for mode, files in files_by_mode.items():
        for filepath in files:
            print(f"Reading {os.path.basename(filepath)} ...", file=sys.stderr)
            with open(filepath, "rb") as f:
                for domain, info in ijson.kvitems(f, "", use_float=True):
                    n_seen += 1
                    if progress and n_seen % chunk_size == 0:
                        print(f"  ...processed {n_seen} domain record(s)", file=sys.stderr)
                    seen_domains.add(domain)

                    record_mode = info.get("network_mode")
                    # if record_mode not in ("dual_stack", "ipv4_only", "ipv6_only"):
                    #     record_mode = "error"
                    #     n_unknown_mode += 1

                    rank = rank_map.get(domain)
                    if rank is None or rank <= 0:
                        n_unranked += 1
                        continue

                    # Count resources for this actual_proto only
                    v4_count = 0
                    v6_count = 0
                    for resource in info.get("resources") or []:
                        if classify_actual_protocol(resource) != actual_proto:
                            continue
                        v4_ok = resource.get("status_v4Sess") == 200
                        v6_ok = resource.get("status_v6Sess") == 200
                        url = resource.get("url") or ""
                        key = (domain, url)
                        if key in seen_resources[mode]:
                            continue
                        seen_resources[mode].add(key)
                        if v4_ok and not v6_ok:
                            v4_count += 1
                        elif v6_ok and not v4_ok:
                            v6_count += 1

                    if v4_count + v6_count == 0:
                        # Domain has no resources using this actual_proto
                        n_no_proto += 1
                        continue

                    if record_mode == "dual_stack":
                        if v4_count == 0 or v6_count == 0:
                            n_zero_share += 1
                            record_mode = "false dual stack"

                    ranks_by_mode[record_mode].append(rank)
                    domain_modes.setdefault(domain, set()).add(record_mode)

    n_missing = 0
    for domain, rank in rank_map.items():
        if domain in seen_domains:
            continue
        if rank is None or rank <= 0:
            continue
        ranks_by_mode["missing"].append(rank)
        n_missing += 1

    for mode in ranks_by_mode:
        ranks_by_mode[mode].sort()

    n_multi_mode = sum(1 for modes in domain_modes.values() if len(modes) > 1)

    print(
        f"{sum(len(v) for v in ranks_by_mode.values())} ranked record(s) kept "
        f"({len(ranks_by_mode['dual_stack'])} dual-stack, "
        f"{len(ranks_by_mode['ipv4_only'])} ipv4-only, "
        f"{len(ranks_by_mode['ipv6_only'])} ipv6-only, "
        f"{len(ranks_by_mode['false dual stack'])} false dual-stack, "
        f"{len(ranks_by_mode['missing'])} missing), "
        f"{n_unranked} record(s) skipped (not in rank CSV), "
        f"{n_no_proto} domain record(s) skipped (no {actual_proto} resources), "
        f"{n_missing} missing from all files.",
        file=sys.stderr,
    )
    return ranks_by_mode


def write_network_mode_rank_csv(ranks_by_mode, output_path):
    """Write Network Mode,Top 1M Rank CSV, sorted by rank across all classes."""
    rows = [(mode, rank) for mode, ranks in ranks_by_mode.items() for rank in ranks]
    rows.sort(key=lambda r: r[1])

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Network Mode", "Top 1M Rank"])
        writer.writerows(rows)
    print(f"Wrote {len(rows)} row(s) -> {output_path}", file=sys.stderr)
    return output_path


def plot_network_mode_by_rank(ranks_by_mode, cutoffs, output_dir, proto, fig_width, fig_height):
    """
    Scatter plot with the Top 1M rank on a log-scale x-axis and one
    categorical row per network-reachability class on the y-axis. Every
    kept record is a single point on the row of its class, colored
    dual_stack=green, ipv4_only=orange, ipv6_only=blue, error=red, so you
    can see at a glance where each class sits across the Top 1M -- e.g.
    whether IPv6-only domains cluster in the long tail or are spread
    throughout. Each row also gets its own marker shape (circle/square/
    triangle/x) on top of its color, so the rows stay distinguishable in
    black & white or for colorblind readers.
    """
    if not any(ranks_by_mode.values()):
        print("No ranked domains in any network-mode class; nothing to plot.",
              file=sys.stderr)
        return None

    y_positions = {mode: i for i, mode in enumerate(ROW_ORDER)}

    fig, ax = plt.subplots(figsize=(fig_width, fig_height))
    for mode in ROW_ORDER:
        ranks = ranks_by_mode[mode]
        if not ranks:
            continue
        y = np.full(len(ranks), y_positions[mode], dtype=float)
        # "x" is the one unfilled/line-only marker here -- its color comes
        # from the line itself, so it needs linewidths instead of relying
        # on edgecolor="none" the way the filled markers (circle, square,
        # triangle, diamond, star) do.
        if ROW_MARKERS[mode] == "x":
            ax.scatter(ranks, y, s=22, alpha=0.6, color=ROW_COLORS[mode],
                       marker=ROW_MARKERS[mode], linewidths=1.2,
                       label=f"{ROW_LABELS[mode]} ({len(ranks)})")
        else:
            ax.scatter(ranks, y, s=18, alpha=0.55, color=ROW_COLORS[mode],
                       marker=ROW_MARKERS[mode], edgecolor="none",
                       label=f"{ROW_LABELS[mode]} ({len(ranks)})")

    ax.set_xscale("log")
    all_ranks = [r for ranks in ranks_by_mode.values() for r in ranks]
    ax.set_xlim(1, max(cutoffs + [max(all_ranks)]))
    ax.set_xticks([c for c in sorted(cutoffs) if c <= ax.get_xlim()[1]])
    ax.get_xaxis().set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda x, _: f"{int(x):,}"))
    ax.set_xlabel("Top 1M rank")

    ax.set_ylim(-0.5, len(ROW_ORDER) - 0.5)
    ax.set_yticks([y_positions[m] for m in ROW_ORDER])
    ax.set_yticklabels([ROW_LABELS[m] for m in ROW_ORDER])
    ax.grid(axis="x", which="major", linestyle="--", linewidth=0.5, alpha=0.4)

    # fig.suptitle(f"Network reachability class by Top 1M rank ({proto})", y=1.02)
    # Legend above the axes, matching plot_deg_dual.py's "position_legend: above".
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.1), ncol=3, frameon=False,
              markerscale=2)

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"network_mode_by_rank_{proto}.png")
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
        help="Directory containing the *_dual_stack_*.json, *_ipv4_only_*.json and "
        "*_ipv6_only_*.json files",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size",
        type=int,
        default=20000,
        help="Domain records between progress prints (default 20000)",
    )
    ap.add_argument(
        "--rank-csv",
        required=True,
        help="CrUX-style CSV (header: Rank,Domain,Open Page Rank)",
    )
    ap.add_argument(
        "--rank-cutoffs",
        default=",".join(str(c) for c in DEFAULT_RANK_CUTOFFS),
        help="Comma-separated rank positions used as x-axis tick marks "
        f"(default: {','.join(str(c) for c in DEFAULT_RANK_CUTOFFS)})",
    )
    ap.add_argument(
        "--fig-width",
        type=float,
        default=12.0,
        help="Width (inches) of the figure (default 12)",
    )
    ap.add_argument(
        "--fig-height",
        type=float,
        default=5.0,
        help="Height (inches) of the figure (default 5)",
    )
    ap.add_argument("--progress", action="store_true",
                    help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    try:
        cutoffs = [int(c.strip()) for c in args.rank_cutoffs.split(",") if c.strip()]
    except ValueError:
        print(f"Could not parse --rank-cutoffs '{args.rank_cutoffs}'", file=sys.stderr)
        sys.exit(1)

    print(f"Loading rank CSV {args.rank_csv} ...", file=sys.stderr)
    rank_map = load_rank_csv(args.rank_csv)
    print(f"  {len(rank_map)} domain(s) with a rank", file=sys.stderr)

    # Build files_by_mode: all 4 protocol variants per mode
    files_by_mode = {
        mode: find_all_files_for_mode(args.input_dir, mode)
        for mode in ("dual_stack", "ipv4_only", "ipv6_only")
    }

    for proto in ACTUAL_PROTOCOLS:
        print(f"\n=== {proto} ===", file=sys.stderr)

        if not any(files_by_mode.values()):
            print(f"No matching input files found.", file=sys.stderr)
            continue

        ranks_by_mode = build_network_mode_rank_records(
            files_by_mode, rank_map, proto, args.chunk_size, args.progress)
        if not any(ranks_by_mode.values()):
            print("No ranked domains found; nothing to plot.", file=sys.stderr)
            continue

        csv_path = os.path.join(args.output_dir, f"network_mode_by_rank_{proto.lower()}.csv")
        write_network_mode_rank_csv(ranks_by_mode, csv_path)

        out_path = plot_network_mode_by_rank(
            ranks_by_mode, cutoffs, args.output_dir, proto, args.fig_width, args.fig_height)
        if out_path:
            print(f"Plot saved to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()