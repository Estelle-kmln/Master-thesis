#!/usr/bin/env python
"""
Plots boxplots (median, quartiles, whiskers, outliers) of traceroute hop
count, grouped by resource media type, with a separate IPv4 and IPv6 box per
media type. Data is restricted to "real dual-stack" domains, matching the
filter already used in plot_media_type_ip_proto.py and plot_hop_cdf.py:

    - info.get("network_mode") == "dual_stack" (excludes the IPv6-only
      entries and the IPv4-only entries added by merge_domains -- see
      build_dual_stack_media_records() in plot_media_type_ip_proto.py), AND
    - the domain has at least one countable IPv4-only resource AND at least
      one countable IPv6-only resource (countable_v4_v6() -- same "real
      dual-stack" evidence requirement as everywhere else).

Domains that fail either check (pure IPv4-only / pure IPv6-only sites, or
sites with zero countable resources) are excluded entirely.

Each resource is classified exactly once, exactly like countable_v4_v6():
    - status_v4Sess == 200 and status_v6Sess != 200  -> "v4 resource"
    - status_v6Sess == 200 and status_v4Sess != 200  -> "v6 resource"
    - both ok or both failed                          -> not countable, skipped
Its media type comes from resource["type"], with "ping" and "texttrack"
merged into a synthetic "other" bucket (MERGE_INTO_OTHER, same as
plot_media_type_ip_proto.py). Any other media type that ends up with fewer
than --min-samples resources on BOTH the IPv4 and IPv6 side is folded into
that same "other" bucket instead of being dropped -- so every resource
still shows up somewhere, just without a sparse, unreadable box of its
own. Its hop count is len(Scamper_traceroute_path) (including any "*"
unresponsive hops); resources with a missing/empty traceroute are dropped
from the hop-count sample (but still count towards the domain-level
real-dual-stack eligibility check).

The x-axis is the media type; the y-axis is hop count. For each media type,
an orange (IPv4) and a blue (IPv6) box sit side by side. Outlier points are
hidden by default (see --show-outliers) since hop-count distributions can
have a long tail that otherwise stretches the y-axis and shrinks every box
to a sliver; the y-axis then autoscales tightly to the whiskers instead of
matplotlib's default margin.

Input data comes from netquartz output, e.g.:
    <prefix>_dual_stack_http2_no_quic.json
    <prefix>_dual_stack_http2_quic.json
    <prefix>_dual_stack_no_http2_no_quic.json
    <prefix>_dual_stack_no_http2_quic.json
"""

import argparse
import csv
import glob
import os
import sys
from collections import defaultdict

import ijson
import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
matplotlib.rcParams.update({"font.size": 13})

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

# Media types merged into the synthetic "other" bucket before aggregation.
MERGE_INTO_OTHER = {}

# Same palette as plot_deg_dual.py / plot_hop_cdf.py: orange = IPv4, blue = IPv6.
COLOR_V4 = "#DD8452"
COLOR_V6 = "#4C72B0"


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


def hop_count(resource):
    """
    Return the number of hops for a resource's traceroute, or None if no
    usable traceroute is present. Hop count is simply len(Scamper_traceroute_path);
    "*" (unresponsive) entries are still counted as hops.
    """
    path = resource.get("Scamper_traceroute_path")
    if isinstance(path, list) and len(path) > 0:
        return len(path)
    return None


def media_type_of(resource):
    """Resource media type, with ping/texttrack merged into 'other'."""
    media_type = resource.get("type")
    if media_type in MERGE_INTO_OTHER:
        return "other"
    return media_type


def build_hop_records_by_media_type(files, chunk_size, progress):
    """
    Stream through all dual-stack files, classify each resource by its actual
    protocol, deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: {media_type: {"v4": [hops...], "v6": [hops...]}}}
    Only resources from genuinely dual-stack domains are included.
    """
    results = {proto: defaultdict(lambda: {"v4": [], "v6": []}) for proto in ACTUAL_PROTOCOLS}
    seen = set()  # (domain, url, actual_protocol) -- dedup across file variants

    n_domains = 0
    n_not_dual_stack = 0
    n_uncountable = 0
    n_single_protocol = 0
    n_kept_domains = 0
    n_no_traceroute = 0
    n_duplicates = 0
    n_unknown_proto = 0

    for filepath in files:
        print(f"Processing {os.path.basename(filepath)} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                n_domains += 1
                if progress and n_domains % chunk_size == 0:
                    print(f"  ...processed {n_domains} domains", file=sys.stderr)

                if info.get("network_mode") != "dual_stack":
                    n_not_dual_stack += 1
                    continue

                v4_count, v6_count = countable_v4_v6(info)
                if v4_count + v6_count == 0:
                    n_uncountable += 1
                    continue
                if v4_count == 0 or v6_count == 0:
                    n_single_protocol += 1
                    continue

                n_kept_domains += 1
                for resource in info.get("resources") or []:
                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200
                    if not ((v4_ok and not v6_ok) or (v6_ok and not v4_ok)):
                        continue  # not countable, skip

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

                    h = hop_count(resource)
                    if h is None:
                        n_no_traceroute += 1
                        continue

                    media_type = media_type_of(resource)
                    proto_key = "v4" if (v4_ok and not v6_ok) else "v6"
                    results[actual_proto][media_type][proto_key].append(h)

    print(
        f"Domains: {n_domains} scanned, {n_kept_domains} kept as real dual-stack, "
        f"{n_not_dual_stack} skipped (not dual_stack), "
        f"{n_uncountable} skipped (0 countable resources), "
        f"{n_single_protocol} skipped (0% share on one side), "
        f"{n_duplicates} duplicate resource(s) excluded, "
        f"{n_unknown_proto} resource(s) with unknown protocol excluded",
        file=sys.stderr,
    )
    print(f"{n_no_traceroute} countable resource(s) dropped for missing traceroute", file=sys.stderr)
    return results


def write_summary_csv(hops_by_media, output_path):
    """Write a per-media-type/per-protocol summary (n, median, quartiles) CSV."""
    media_types = sorted(hops_by_media.keys())
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Media Type", "Protocol", "n", "mean", "p5", "p25", "median", "p75", "p95"])
        for media_type in media_types:
            for proto_key, label in (("v4", "IPv4"), ("v6", "IPv6")):
                values = hops_by_media[media_type][proto_key]
                if not values:
                    writer.writerow([media_type, label, 0, "", "", "", "", "", ""])
                    continue
                arr = np.asarray(values, dtype=float)
                writer.writerow([
                    media_type, label, len(arr),
                    f"{arr.mean():.3f}",
                    f"{np.percentile(arr, 5):.2f}",
                    f"{np.percentile(arr, 25):.2f}",
                    f"{np.median(arr):.2f}",
                    f"{np.percentile(arr, 75):.2f}",
                    f"{np.percentile(arr, 95):.2f}",
                ])
    print(f"Wrote summary -> {output_path}", file=sys.stderr)
    return output_path


def _merge_small_media_types(hops_by_media, min_samples):
    """
    Return {media_type: {"v4": [...], "v6": [...]}} where any media type
    (other than "other" itself) with fewer than min_samples resources on
    BOTH the IPv4 and IPv6 side has had its hop counts folded into "other"
    instead of being dropped. Every resource that made it into
    hops_by_media still contributes to exactly one bucket in the result.
    """
    merged = defaultdict(lambda: {"v4": [], "v6": []})
    merged_away = []
    for mt, d in hops_by_media.items():
        v4 = d["v4"]
        v6 = d["v6"]
        if mt != "other" and max(len(v4), len(v6)) < min_samples:
            target = "other"
            merged_away.append(mt)
        else:
            target = mt
        merged[target]["v4"].extend(v4)
        merged[target]["v6"].extend(v6)
    return merged, merged_away


def plot_hops_by_media_type(hops_by_media, output_dir, protocol, fig_width, fig_height,
                             min_samples, show_outliers):
    """
    Side-by-side IPv4/IPv6 boxplots of hop count, one media-type group per
    x position. Media types where BOTH sides have fewer than min_samples
    resources are folded into "other" rather than dropped, so every
    resource still shows up somewhere (see _merge_small_media_types); a
    group where only one side is short is still drawn on its own but
    flagged via its "(n=...)" label.

    Hop-count distributions can have a long tail (a handful of very long
    routes vs. the bulk clustered around a typical hop count), so outlier
    points are hidden by default (show_outliers=False): with them shown,
    autoscaling stretches the y-axis to fit the outliers and every box
    collapses to a sliver near the bottom. The boxes/whiskers themselves
    are unaffected either way -- whis=(5, 95) always means the whiskers
    sit at the 5th/95th percentile; only the individual points beyond that
    are hidden.
    """
    merged, merged_away = _merge_small_media_types(hops_by_media, min_samples)
    if merged_away:
        print(
            f"Merging media type(s) with < {min_samples} samples on both sides into "
            f"'other': {sorted(merged_away)}",
            file=sys.stderr,
        )

    media_types = sorted(
        mt for mt, d in merged.items() if d["v4"] or d["v6"]
    )
    if not media_types:
        print("No media type has enough data to plot; skipping.", file=sys.stderr)
        return None

    fig, ax = plt.subplots(figsize=(fig_width, fig_height))

    positions_v4 = np.arange(len(media_types)) - 0.2
    positions_v6 = np.arange(len(media_types)) + 0.2
    box_width = 0.35

    data_v4 = [merged[mt]["v4"] or [np.nan] for mt in media_types]
    data_v6 = [merged[mt]["v6"] or [np.nan] for mt in media_types]

    bp_v4 = ax.boxplot(
        data_v4, positions=positions_v4, widths=box_width,
        patch_artist=True, showfliers=show_outliers, whis=(5, 95),
        medianprops=dict(color="black"),
    )
    bp_v6 = ax.boxplot(
        data_v6, positions=positions_v6, widths=box_width,
        patch_artist=True, showfliers=show_outliers, whis=(5, 95),
        medianprops=dict(color="black"),
    )
    for box in bp_v4["boxes"]:
        box.set_facecolor(COLOR_V4)
        box.set_alpha(0.8)
    for box in bp_v6["boxes"]:
        box.set_facecolor(COLOR_V6)
        box.set_alpha(0.8)
    if show_outliers:
        for flier in bp_v4["fliers"]:
            flier.set(marker="o", markersize=3, markerfacecolor=COLOR_V4,
                       markeredgecolor="none", alpha=0.4)
        for flier in bp_v6["fliers"]:
            flier.set(marker="o", markersize=3, markerfacecolor=COLOR_V6,
                       markeredgecolor="none", alpha=0.4)

    # Sample sizes folded into the tick label itself (rather than separate
    # annotations below the axis) so a sparse group isn't mistaken for a
    # strong signal, without colliding with the rotated tick text.
    tick_labels = []
    for mt in media_types:
        n_v4 = len(merged[mt]["v4"])
        n_v6 = len(merged[mt]["v6"])
        tick_labels.append(f"{mt}\n(v4 n={n_v4}, v6 n={n_v6})")

    ax.set_xticks(np.arange(len(media_types)))
    ax.set_xticklabels(tick_labels, rotation=30, ha="right", fontsize=10)
    ax.set_xlabel("Media Type")
    ax.set_ylabel("Number of hops")

    if not show_outliers:
        # With fliers hidden, autoscale to the whiskers (not the default
        # matplotlib margin, which still budgets space for points that are
        # no longer drawn) so the boxes actually fill the figure.
        whisker_tops = [
            y for w in bp_v4["whiskers"] + bp_v6["whiskers"]
            for y in w.get_ydata() if np.isfinite(y)
        ]
        if whisker_tops:
            ax.set_ylim(min(whisker_tops) * 0.92, max(whisker_tops) * 1.08)

    # fig.suptitle(
    #     "IPv4 vs IPv6 traceroute hop count by media type\n"
    #     f"(real dual-stack domains only, {protocol})",
    #     y=1.06,
    # )
    ax.grid(True, axis="y", alpha=0.3)

    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor=COLOR_V4, edgecolor="black", alpha=0.8, label="IPv4"),
        Patch(facecolor=COLOR_V6, edgecolor="black", alpha=0.8, label="IPv6"),
    ]
    ax.legend(handles=legend_elements, loc="lower center", bbox_to_anchor=(0.5, 1.0),
              ncol=2, frameon=False)

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"hops_by_media_type_{protocol}.png")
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
        help="Domains scanned between progress prints (default 20000)",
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
        default=6.0,
        help="Height (inches) of the figure (default 6)",
    )
    ap.add_argument(
        "--min-samples",
        type=int,
        default=5,
        help="Fold a media type into 'other' if BOTH its IPv4 and IPv6 sample sizes "
        "are below this (default 5)",
    )
    ap.add_argument(
        "--show-outliers", action="store_true",
        help="Draw individual outlier points beyond the 5th/95th percentile whiskers "
        "(off by default -- with a long-tailed hop-count distribution this shrinks the "
        "boxes to slivers, since the y-axis has to stretch to fit the outliers)",
    )
    ap.add_argument("--progress", action="store_true",
                     help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    all_files = find_all_dual_stack_files(args.input_dir)
    if not all_files:
        print("No *_dual_stack_*.json files found in --input-dir.", file=sys.stderr)
        return

    results_by_proto = build_hop_records_by_media_type(all_files, args.chunk_size, args.progress)

    for proto in ACTUAL_PROTOCOLS:
        print(f"\n=== {proto} ===", file=sys.stderr)
        hops_by_media = results_by_proto[proto]

        if not hops_by_media:
            print(f"No data for {proto}, skipping.", file=sys.stderr)
            continue

        csv_path = os.path.join(args.output_dir, f"hops_by_media_type_{proto.lower()}.csv")
        write_summary_csv(hops_by_media, csv_path)

        out_path = plot_hops_by_media_type(
            hops_by_media, args.output_dir, proto,
            args.fig_width, args.fig_height, args.min_samples, args.show_outliers,
        )
        if out_path:
            print(f"Plot saved to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()