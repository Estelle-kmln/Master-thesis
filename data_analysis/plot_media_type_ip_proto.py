#!/usr/bin/env python
"""
Plot media type distribution by IPv4/IPv6, grouped by actual protocol used
(HTTP1, HTTP2, or QUIC) rather than the crawl collection mode.  Reads ALL
*_dual_stack_*.json files in one pass, classifies each resource by its
using_quic / http_version / http2_used / http1_used fields, deduplicates by
(domain, url, actual_protocol) to avoid counting the same resource twice
across the four collection-mode variants, and emits one figure/CSV per actual
protocol instead of one per collection variant.
"""

import numpy as np
import matplotlib.pyplot as plt
import argparse
import bisect
import csv
import glob
import json
import os
import sys

import ijson
import matplotlib

matplotlib.use("Agg")
matplotlib.rcParams.update({"font.size": 13})

# Media types with fewer than this many instances are merged into "other".
MIN_INSTANCES = 25

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]


def classify_actual_protocol(resource):
    """
    Classify a resource by the actual network protocol it used.
    Precedence: QUIC > HTTP2 > HTTP1.
    Returns 'QUIC', 'HTTP2', 'HTTP1', or None if the protocol cannot be
    determined from the available fields.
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

def media_v4_v6(info):
    """
    Given a domain's info dict, return (v4_count, v6_count): the number of
    its resources that were reachable via IPv4 only and via IPv6 only,
    respectively. Resources where both or neither protocol succeeded are not
    countable and contribute to neither count.
    """
    media_list = []
    for resource in info.get("resources") or []:
        v4_ok = resource.get("status_v4Sess") == 200
        v6_ok = resource.get("status_v6Sess") == 200
        media_type = resource.get("type")
        media_list.append((media_type, v4_ok, v6_ok))

    return media_list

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

def build_dual_stack_media_records(files, chunk_size, progress):
    """
    Stream through all dual-stack files, classify each resource by its actual
    protocol (QUIC/HTTP2/HTTP1), deduplicate by (domain, url, actual_protocol)
    across the four collection-mode variants, and return:
        {actual_protocol: [(media_type, v4_prop, v6_prop), ...]}
    Only resources from genuinely dual-stack domains (countable v4 AND v6
    resources) are included.  Deduplication and exclusion statistics are
    printed to stderr.
    """
    results = {proto: [] for proto in ACTUAL_PROTOCOLS}
    seen = set()   # (domain, url, actual_protocol) -- dedup across file variants
    n_not_dual_stack = 0
    n_uncountable = 0
    n_zero_share = 0
    n_duplicates = 0
    n_unknown_proto = 0
    n_resources = 0
    i = 0

    for filepath in files:
        print(f"Streaming {os.path.basename(filepath)} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                i += 1
                if progress and i % chunk_size == 0:
                    print(f"  ...processed {i} domains", file=sys.stderr)

                if info.get("network_mode") != "dual_stack":
                    n_not_dual_stack += 1
                    continue

                v4_count, v6_count = countable_v4_v6(info)
                if v4_count + v6_count == 0:
                    n_uncountable += 1
                    continue
                if v4_count == 0 or v6_count == 0:
                    n_zero_share += 1
                    continue

                for resource in info.get("resources") or []:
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

                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200
                    media_type = resource.get("type")
                    if not media_type:
                        media_type = "unknown"

                    results[actual_proto].append((media_type, float(v4_ok), float(v6_ok)))
                    n_resources += 1

    print(
        f"Done: {n_resources} resource(s) kept "
        f"({n_not_dual_stack} domain(s) not dual_stack, "
        f"{n_uncountable} with 0 countable resources, "
        f"{n_zero_share} dual-stack domain(s) skipped (0%% on one side), "
        f"{n_duplicates} duplicate(s) excluded, "
        f"{n_unknown_proto} resource(s) with unknown protocol excluded)",
        file=sys.stderr,
    )
    for proto in ACTUAL_PROTOCOLS:
        print(f"  {proto}: {len(results[proto])} resource(s)", file=sys.stderr)
    return results

def merge_rare_media_types(records):
    """Reclassify media types with fewer than MIN_INSTANCES occurrences as 'other'."""
    counts = {}
    for mt, _, _ in records:
        counts[mt] = counts.get(mt, 0) + 1
    rare = {mt for mt, n in counts.items() if n < MIN_INSTANCES}
    if not rare:
        return records
    return [("other" if mt in rare else mt, v4, v6) for mt, v4, v6 in records]


def write_dual_stack_percentages_per_media_type(records, output_path):
    """
    Write the Domain,Media Type,v4 Prop,v6 Prop,Top 1M Rank CSV, sorted by rank
    (already sorted by build_dual_stack_rank_records). ID is just the
    1-indexed row number -- it's what the plot's x-axis is built from.
    """
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ID", "Media Type", "v4 Prop", "v6 Prop"])
        for i, (media_type, v4_prop, v6_prop) in enumerate(records, start=1):
            writer.writerow([i, media_type, f"{v4_prop:.6f}", f"{v6_prop:.6f}"])
    print(f"Wrote {len(records)} row(s) -> {output_path}", file=sys.stderr)
    return output_path

def plot_dual_stack_percentages_per_media_type(records, output_dir, proto):
    """
    Stacked bar chart of IPv4 vs IPv6 resource share, one bar per media type.
    The x-axis is the media type, and the y-axis is the percentage of resources.
    """
    if not records:
        print("No dual-stack ranked domains with countable resources; nothing to plot.",
              file=sys.stderr)
        return None

    # One pass: collect the set of media types present, then aggregate counts
    # with a dict lookup (O(1) per record instead of list.index()'s O(n)).
    media_type_set = {media_type for media_type, _, _ in records}
    media_types = sorted(media_type_set)
    idx_of = {media_type: idx for idx, media_type in enumerate(media_types)}

    v4_counts = [0] * len(media_types)
    v6_counts = [0] * len(media_types)
    for media_type, v4_prop, v6_prop in records:
        idx = idx_of[media_type]
        v4_counts[idx] += v4_prop
        v6_counts[idx] += v6_prop

    total_counts = [v4 + v6 for v4, v6 in zip(v4_counts, v6_counts)]
    pct_v4 = [v4 / total if total > 0 else 0 for v4, total in zip(v4_counts, total_counts)]
    pct_v6 = [v6 / total if total > 0 else 0 for v6, total in zip(v6_counts, total_counts)]

    # Overall (all media types combined) IPv6 share -- the "if it were random"
    # baseline. A media type's bar sitting close to this line behaves like the
    # average resource; bars clearly above/below it are the ones that lean
    # towards IPv6 or IPv4 respectively.
    grand_v4 = sum(v4_counts)
    grand_v6 = sum(v6_counts)
    baseline_pct_v6 = grand_v6 / (grand_v4 + grand_v6) if (grand_v4 + grand_v6) > 0 else 0.5

    fig, ax = plt.subplots(figsize=(11, 6))
    x = np.arange(len(media_types))
    ax.bar(x, pct_v4, width=0.6, label="IPv4 resources", color="#DD8452")
    ax.bar(x, pct_v6, width=0.6, bottom=pct_v4, label="IPv6 resources", color="#4C72B0")

    # Baseline showing the overall IPv6 share across all media types, so
    # deviations per media type are easy to spot at a glance.
    ax.axhline(baseline_pct_v6, color="black", linestyle="--", linewidth=1,
               label=f"Overall IPv6 share ({baseline_pct_v6:.0%})")

    # Annotate each bar with its deviation from the baseline and its sample
    # size (n), so a media type with only a handful of resources isn't
    # mistaken for a strong, reliable signal.
    for i, media_type in enumerate(media_types):
        n = round(total_counts[i])
        if n == 0:
            # No countable resources for this media type -- there's nothing
            # to compare against the baseline, so say so instead of showing
            # a misleading 0% split.
            ax.annotate(
                "no data",
                xy=(x[i], 0.02), ha="center", va="bottom",
                fontsize=10, color="#999999", annotation_clip=False,
            )
            continue
        deviation = pct_v6[i] - baseline_pct_v6
        sign = "+" if deviation > 0 else ""
        label_color = "#4C72B0" if deviation > 0 else "#DD8452"
        weight = "bold"
        ax.annotate(
            f"{sign}{deviation:.0%}\n(n={n})",
            xy=(x[i], 1.02),
            ha="center", va="bottom",
            fontsize=10, color=label_color, fontweight=weight,
            annotation_clip=False,
        )

    ax.set_xticks(x)
    ax.set_xticklabels(media_types, rotation=30, ha="right")
    ax.set_ylim(0, 1)

    ax.set_xlabel("Media Type")
    ax.set_ylabel("Percentage of resources")
    # fig.suptitle(f"IPv4 vs IPv6 resource share by media type, dual-stack sites ({proto})",
    #              y=1.05)
    # ax.set_title(
    #     "Labels above bars: deviation from the overall IPv6 share (dashed line) and sample size",
    #     fontsize=9, color="#555555", pad=28,
    # )
    # Legend above the axes, matching "position_legend: above".
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.16), ncol=3, frameon=False)

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"dual_stack_degrees_by_media_type_{proto}.png")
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
        help="Directory containing the *_dual_stack_*.json files (all four "
        "collection-mode variants are read automatically)",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size",
        type=int,
        default=20000,
        help="Domains between progress prints (default 20000)",
    )
    ap.add_argument(
        "--fig-width",
        type=float,
        default=14.0,
        help="Width (inches) of the figure (default 14)",
    )
    ap.add_argument(
        "--fig-height",
        type=float,
        default=5.0,
        help="Height (inches) of the figure (default 5)",
    )
    ap.add_argument(
        "--force-remerge",
        action="store_true",
        help="Recompute outputs even if the CSV already exists.",
    )
    ap.add_argument("--progress", action="store_true",
                    help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    all_files = find_all_dual_stack_files(args.input_dir)
    if not all_files:
        print("No *_dual_stack_*.json files found in --input-dir.", file=sys.stderr)
        return

    results = build_dual_stack_media_records(all_files, args.chunk_size, args.progress)

    for proto in ACTUAL_PROTOCOLS:
        records = merge_rare_media_types(results[proto])
        proto_lower = proto.lower()
        csv_path = os.path.join(args.output_dir,
                                f"dual_stack_by_media_type_{proto_lower}.csv")
        if os.path.exists(csv_path) and not args.force_remerge:
            print(f"Reusing existing CSV: {csv_path}", file=sys.stderr)
        else:
            write_dual_stack_percentages_per_media_type(records, csv_path)
        plot_dual_stack_percentages_per_media_type(records, args.output_dir, proto)


if __name__ == "__main__":
    main()