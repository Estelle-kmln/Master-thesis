#!/usr/bin/env python
"""
Companion to plot_cdf_dualstack_timing.py and the dual-stack figures of
plot_timing_breakdown.py: instead of a CDF or a stacked median, this shows
the full distribution of one timing phase as a boxplot per resource media
type, with a separate IPv4 and IPv6 box per media type -- same layout as
plot_hops_by_media_type.py, but for time (ms) instead of hop count.

Two phases are plotted, each its own figure per protocol: download_time
and ttfb (the two phases most directly comparable to speed -- see
plot_speed_vs_size.py -- as opposed to tcp_time/ssl_time, which are
already covered as CDFs in plot_cdf_dualstack_timing.py).

Same data source and "real dual-stack" domain filter as
plot_cdf_dualstack_timing.py (NOT plot_hops_by_media_type.py's extra
network_mode == "dual_stack" check, which is redundant here since we only
ever read the *_dual_stack_*.json files to begin with): read directly from
the matching *_dual_stack_*.json file for each protocol, keep a domain's
resources for a given protocol only if that domain has, *specifically
within that protocol*, at least one countable IPv4-only resource AND at
least one countable IPv6-only resource (status_v4Sess == 200 xor
status_v6Sess == 200) -- eligibility is decided per (domain,
actual_protocol) pair, not once per domain pooled across all protocols.
Same "real dual-stack" definition as build_dual_stack_rank_records() /
compute_percentages_dual_stack() in plot_deg_dual.py, and as
plot_timing_breakdown.py. A domain can therefore be "real dual-stack" for
HTTP/1 while not qualifying for QUIC, if its QUIC resources all happened
to go out over a single IP version.

Each resource is classified exactly once by the same countable rule:
    - status_v4Sess == 200 and status_v6Sess != 200  -> "v4 resource"
    - status_v6Sess == 200 and status_v4Sess != 200  -> "v6 resource"
    - both ok or both failed                          -> not countable, skipped
Its media type comes from resource["type"], with "ping" and "texttrack"
merged into a synthetic "other" bucket (MERGE_INTO_OTHER, same as
plot_hops_by_media_type.py / plot_media_type_ip_proto.py). Any other media
type that ends up with fewer than --min-samples resources on BOTH the
IPv4 and IPv6 side, for the phase being plotted, is folded into that same
"other" bucket instead of being dropped -- so every resource still shows
up somewhere, just without a sparse, unreadable box of its own. This
merge is decided per phase (download_time and ttfb can merge a different
set of media types), so it only affects that phase's own figure. Resources
served from a cache/service-worker/prefetch are dropped entirely (as in
plot_cdf_dualstack_timing.py), since they wouldn't reflect real network
timing. A resource missing the phase field being plotted (e.g. no ttfb)
is dropped from that phase's sample only.

The x-axis is the media type; the y-axis is time in ms. For each media
type, an orange (IPv4) and a blue (IPv6) box sit side by side -- same
IP_VERSION_COLORS convention as plot_cdf_dualstack_timing.py /
plot_speed_vs_size.py.

Outputs per protocol:
  - timing_by_media_type_{protocol}.csv                (n/mean/percentiles,
    both phases, both IP versions, every media type)
  - timing_by_media_type_download_time_{protocol}.png
  - timing_by_media_type_ttfb_{protocol}.png
"""

import argparse
import csv
import glob
import os
import sys
from collections import defaultdict

import ijson
import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt
matplotlib.rcParams.update({"font.size": 13})

from timing_sanity import TimingIssueTracker

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

# Media types merged into the synthetic "other" bucket before aggregation.
# Same set as plot_hops_by_media_type.py / plot_media_type_ip_proto.py.
MERGE_INTO_OTHER = {"ping", "texttrack"}

# The 2 phases plotted, each its own figure: (field, label, filename infix).
METRICS = [
    ("download_time", "Download time", "download_time"),
    ("ttfb", "TTFB", "ttfb"),
]

# Same palette as plot_cdf_dualstack_timing.py / plot_speed_vs_size.py:
# orange = IPv4, blue = IPv6.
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



def _resolve_ip_version(resource):
    """
    Return 'ipv4', 'ipv6', or None. Only unambiguous cases count: exactly
    one of the two protocols returned a 200. Resources where both or
    neither succeeded are not attributable to a single protocol and are
    skipped (same "countable" convention as plot_cdf_dualstack_timing.py,
    plot_timing_breakdown.py and plot_hops_by_media_type.py).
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


def media_type_of(resource):
    """Resource media type, with ping/texttrack merged into 'other'."""
    media_type = resource.get("type")
    if media_type in MERGE_INTO_OTHER:
        return "other"
    return media_type


def build_timing_records_by_media_type(files, chunk_size, progress, tracker):
    """
    Stream through all dual-stack files, classify each resource by its actual
    protocol, deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: {media_type: {"ipv4": {field: [values]}, "ipv6": {field: [values]}}}}
    A domain's resources for a given actual protocol are included only if
    that domain is "real dual-stack" *for that protocol specifically* --
    i.e. it has at least one countable IPv4-only AND one countable
    IPv6-only resource within that protocol (see
    _countable_v4_v6_per_protocol()), decided independently per protocol.
    Cached/prefetched resources are excluded. Resources with a corrupted
    timing sub-record (see timing_sanity.py) have their timing fields
    excluded here too -- tracked via `tracker`.
    """
    results = {
        proto: defaultdict(lambda: {"ipv4": defaultdict(list), "ipv6": defaultdict(list)})
        for proto in ACTUAL_PROTOCOLS
    }
    seen = set()  # (domain, url, actual_protocol) -- dedup across file variants

    n_domains = 0
    n_kept_domains_by_proto = {proto: 0 for proto in ACTUAL_PROTOCOLS}
    n_seen_resources = 0
    n_kept_resources = 0
    n_duplicates = 0
    n_unknown_proto = 0

    for filepath in files:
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
                    continue  # not really dual-stack for any protocol
                for proto in eligible_protos:
                    n_kept_domains_by_proto[proto] += 1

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

                    media_type = media_type_of(resource)
                    clean = tracker.clean(
                        resource, domain=domain, url=url, media_type=media_type,
                        protocol=actual_proto, ip_version=ip_version,
                    )
                    if clean is None:
                        continue
                    n_kept_resources += 1
                    for field, _, _ in METRICS:
                        val = clean[field]
                        if val is not None:
                            results[actual_proto][media_type][ip_version][field].append(val)

    for proto in ACTUAL_PROTOCOLS:
        print(
            f"  {proto}: {n_kept_domains_by_proto[proto]}/{n_domains} domain(s) kept as "
            "'real' dual-stack for that protocol",
            file=sys.stderr,
        )
    print(
        f"  kept {n_kept_resources}/{n_seen_resources} countable resources "
        f"({n_duplicates} duplicate(s) excluded, {n_unknown_proto} unknown protocol)",
        file=sys.stderr,
    )
    return results


def write_summary_csv(values_by_media, csv_path):
    """One row per (media type, IP version, phase): n/mean/percentiles."""
    media_types = sorted(values_by_media.keys())
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Media Type", "IP Version", "Phase", "n", "mean",
            "p5", "p25", "median", "p75", "p95",
        ])
        for media_type in media_types:
            for ip_version, label in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
                for field, phase_label, _ in METRICS:
                    values = values_by_media[media_type][ip_version][field]
                    if not values:
                        writer.writerow([media_type, label, phase_label, 0, "", "", "", "", "", ""])
                        continue
                    arr = np.asarray(values, dtype=float)
                    writer.writerow([
                        media_type, label, phase_label, len(arr),
                        f"{arr.mean():.3f}",
                        f"{np.percentile(arr, 5):.2f}",
                        f"{np.percentile(arr, 25):.2f}",
                        f"{np.median(arr):.2f}",
                        f"{np.percentile(arr, 75):.2f}",
                        f"{np.percentile(arr, 95):.2f}",
                    ])
    print(f"CSV written to {csv_path}", file=sys.stderr)


def _merge_small_media_types(values_by_media, field, min_samples):
    """
    Return {media_type: {"ipv4": [...], "ipv6": [...]}} for one phase field,
    where any media type (other than "other" itself) with fewer than
    min_samples resources on BOTH the IPv4 and IPv6 side has had its values
    folded into "other" instead of being dropped. Every resource that made
    it into values_by_media still contributes to exactly one bucket in the
    result.
    """
    merged = defaultdict(lambda: {"ipv4": [], "ipv6": []})
    merged_away = []
    for mt, d in values_by_media.items():
        v4 = d["ipv4"][field]
        v6 = d["ipv6"][field]
        if mt != "other" and max(len(v4), len(v6)) < min_samples:
            target = "other"
            merged_away.append(mt)
        else:
            target = mt
        merged[target]["ipv4"].extend(v4)
        merged[target]["ipv6"].extend(v6)
    return merged, merged_away


def plot_timing_by_media_type(values_by_media, output_dir, protocol, field, phase_label,
                               infix, fig_width, fig_height, min_samples, show_outliers):
    """
    Side-by-side IPv4/IPv6 boxplots of one timing phase, one media-type
    group per x position. Media types where BOTH sides have fewer than
    min_samples resources for this phase are folded into "other" rather
    than dropped, so every resource still shows up somewhere (see
    _merge_small_media_types); a group where only one side is short is
    still drawn on its own but flagged via its "(n=...)" label. Same
    layout/logic as plot_hops_by_media_type.py's boxplot, just keyed on a
    timing field instead of hop count.

    Timing distributions are heavily right-skewed (a handful of very slow
    resources vs. the bulk clustered near 0), so outlier points are hidden
    by default (show_outliers=False): with them shown, autoscaling stretches
    the y-axis to fit the outliers and every box collapses to a sliver near
    0. The boxes/whiskers themselves are unaffected either way -- whis=(5,
    95) always means the whiskers sit at the 5th/95th percentile; only the
    individual points beyond that are hidden.
    """
    merged, merged_away = _merge_small_media_types(values_by_media, field, min_samples)
    if merged_away:
        print(
            f"Merging media type(s) with < {min_samples} '{phase_label}' samples "
            f"on both sides into 'other': {sorted(merged_away)}",
            file=sys.stderr,
        )

    media_types = sorted(
        mt for mt, d in merged.items() if d["ipv4"] or d["ipv6"]
    )
    if not media_types:
        print(f"No media type has enough '{phase_label}' data to plot; skipping.", file=sys.stderr)
        return None

    fig, ax = plt.subplots(figsize=(fig_width, fig_height))

    positions_v4 = np.arange(len(media_types)) - 0.2
    positions_v6 = np.arange(len(media_types)) + 0.2
    box_width = 0.35

    data_v4 = [merged[mt]["ipv4"] or [np.nan] for mt in media_types]
    data_v6 = [merged[mt]["ipv6"] or [np.nan] for mt in media_types]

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
        n_v4 = len(merged[mt]["ipv4"])
        n_v6 = len(merged[mt]["ipv6"])
        tick_labels.append(f"{mt}\n(v4 n={n_v4}, v6 n={n_v6})")

    ax.set_xticks(np.arange(len(media_types)))
    ax.set_xticklabels(tick_labels, rotation=30, ha="right", fontsize=10)
    ax.set_xlabel("Media Type")
    ax.set_ylabel(f"{phase_label} (ms)")
    ax.set_yscale("log")

    if not show_outliers:
        # With fliers hidden, autoscale to the whiskers (not the default
        # matplotlib margin, which still budgets space for points that are
        # no longer drawn) so the boxes actually fill the figure.
        whisker_tops = [
            y for w in bp_v4["whiskers"] + bp_v6["whiskers"]
            for y in w.get_ydata() if np.isfinite(y)
        ]
        # if whisker_tops:
        #     ax.set_ylim(0, max(whisker_tops) * 1.08)
    # fig.suptitle(
    #     f"IPv4 vs IPv6 {phase_label.lower()} by media type\n"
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
    out_path = os.path.join(output_dir, f"timing_by_media_type_{infix}_{protocol}.png")
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir", required=True,
        help="Directory containing the *_dual_stack_*.json files (all four "
        "collection-mode variants are read automatically)",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--chunk-size", type=int, default=20000,
        help="Domains/resources scanned between progress prints (default 20000)",
    )
    ap.add_argument(
        "--fig-width", type=float, default=12.0,
        help="Width (inches) of each figure (default 12)",
    )
    ap.add_argument(
        "--fig-height", type=float, default=6.0,
        help="Height (inches) of each figure (default 6)",
    )
    ap.add_argument(
        "--min-samples", type=int, default=20,
        help="Fold a media type into 'other' for a phase's figure if BOTH its IPv4 "
        "and IPv6 sample sizes for that phase are below this (default 20)",
    )
    ap.add_argument(
        "--show-outliers", action="store_true",
        help="Draw individual outlier points beyond the 5th/95th percentile whiskers "
        "(off by default -- with heavily right-skewed timing data this shrinks the "
        "boxes to slivers, since the y-axis has to stretch to fit the outliers)",
    )
    ap.add_argument("--progress", action="store_true", help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    all_files = find_all_dual_stack_files(args.input_dir)
    if not all_files:
        print("No *_dual_stack_*.json files found in --input-dir.", file=sys.stderr)
        return

    print("Collecting timing records across all protocol variants ...", file=sys.stderr)
    tracker = TimingIssueTracker("timing_by_media_type")
    results = build_timing_records_by_media_type(all_files, args.chunk_size, args.progress, tracker)
    tracker.write_report(args.output_dir)

    for proto in ACTUAL_PROTOCOLS:
        print(f"\n=== {proto} ===", file=sys.stderr)
        proto_lower = proto.lower()
        values_by_media = results[proto]

        if not values_by_media:
            print(f"No data for {proto}, skipping.", file=sys.stderr)
            continue

        csv_path = os.path.join(args.output_dir, f"timing_by_media_type_{proto_lower}.csv")
        write_summary_csv(values_by_media, csv_path)

        for field, phase_label, infix in METRICS:
            out_path = plot_timing_by_media_type(
                values_by_media, args.output_dir, proto, field, phase_label, infix,
                args.fig_width, args.fig_height, args.min_samples, args.show_outliers,
            )
            if out_path:
                print(f"{phase_label} plot saved to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()