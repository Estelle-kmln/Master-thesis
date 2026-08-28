#!/usr/bin/env python
"""
Plots the CDF of traceroute hop count for IPv4 vs IPv6, restricted to "real
dual-stack" domains -- i.e. domains from the *_dual_stack_*.json files that
have at least one countable IPv4-only resource AND at least one countable
IPv6-only resource (same "real dual-stack" filter used elsewhere, e.g.
build_dual_stack_rank_records() / compute_percentages_dual_stack() in
plot_deg_dual.py). Domains where every resource loaded over a single
protocol (pure IPv4-only or pure IPv6-only sites) are entirely excluded, so
what remains is genuine Happy-Eyeballs racing behaviour.

For each such domain, every resource is classified exactly once:
    - status_v4Sess == 200 and status_v6Sess != 200  -> "v4 resource"
    - status_v6Sess == 200 and status_v4Sess != 200  -> "v6 resource"
    - both ok or both failed                          -> not countable, skipped
Resources where both protocols succeeded are ambiguous (which path did the
browser actually take?) so, like countable_v4_v6() in plot_deg_dual.py, they
are ignored rather than guessed at.

For each countable resource we take its hop count as len(Scamper_traceroute_path)
(the number of entries in the traceroute -- including any "*" unresponsive
hops, since those are still hops the packet traversed). Resources with a
missing/empty traceroute are dropped from the hop-count arrays but still
count towards the domain's real-dual-stack eligibility check.

The two resulting hop-count samples (v4 and v6, pooled across all kept
domains) are drawn as empirical CDFs (step plots) on the same axes, one
figure per protocol variant, so you can see e.g. whether IPv6 paths tend to
be shorter than IPv4 paths for the same set of dual-stack sites.

Input data comes from netquartz output, e.g.:
    <prefix>_dual_stack_http2_no_quic.json
    <prefix>_dual_stack_http2_quic.json
    <prefix>_dual_stack_no_http2_no_quic.json
    <prefix>_dual_stack_no_http2_quic.json
"""

import argparse
import glob
import os
import sys

import ijson
import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
matplotlib.rcParams.update({"font.size": 13})

# Actual protocol groups: replaces the 4 collection-mode file variants.
ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

# Same palette as plot_deg_dual.py: orange = IPv4, blue = IPv6.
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


def find_input_files(input_dir, protocol):
    """Find *_dual_stack_<protocol>.json files."""
    pattern = os.path.join(input_dir, f"*_dual_stack_{protocol}.json")
    matched = sorted(glob.glob(pattern))
    if not matched:
        print(f"Warning: no files matched pattern '*_dual_stack_{protocol}.json'", file=sys.stderr)
    return matched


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


def collect_hop_counts_real_dual_stack(files, chunk_size, progress):
    """
    Stream through all dual-stack files, classify resources by actual protocol,
    deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: {"v4": [hop_counts...], "v6": [hop_counts...]}}
    Only resources from genuinely dual-stack domains are included.
    """
    results = {proto: {"v4": [], "v6": []} for proto in ACTUAL_PROTOCOLS}
    seen = set()  # (domain, url, actual_protocol) -- dedup across file variants
    n_domains = 0
    n_kept_domains = 0
    n_skipped_domains = 0
    n_not_dual_stack = 0
    n_v4_no_traceroute = 0
    n_v6_no_traceroute = 0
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

                # Check real dual-stack eligibility
                v4_count = 0
                v6_count = 0
                for resource in info.get("resources") or []:
                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200
                    if v4_ok and not v6_ok:
                        v4_count += 1
                    elif v6_ok and not v4_ok:
                        v6_count += 1

                if v4_count == 0 or v6_count == 0:
                    n_skipped_domains += 1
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
                    if v4_ok:
                        if h is not None:
                            results[actual_proto]["v4"].append(h)
                        else:
                            n_v4_no_traceroute += 1
                    else:
                        if h is not None:
                            results[actual_proto]["v6"].append(h)
                        else:
                            n_v6_no_traceroute += 1

    print(
        f"Domains: {n_domains} scanned, {n_kept_domains} kept as real dual-stack, "
        f"{n_not_dual_stack} skipped (not network_mode=='dual_stack'), "
        f"{n_skipped_domains} skipped (single-protocol or no countable resources), "
        f"{n_duplicates} duplicate resource(s) excluded, "
        f"{n_unknown_proto} resource(s) with unknown protocol excluded",
        file=sys.stderr,
    )
    for proto in ACTUAL_PROTOCOLS:
        print(
            f"  {proto}: {len(results[proto]['v4'])} IPv4 resource(s) "
            f"({n_v4_no_traceroute} dropped for missing traceroute), "
            f"{len(results[proto]['v6'])} IPv6 resource(s) "
            f"({n_v6_no_traceroute} dropped for missing traceroute)",
            file=sys.stderr,
        )
    return results


def ecdf(values):
    """Return (sorted_x, y) for the empirical CDF of `values`."""
    x = np.sort(np.asarray(values, dtype=float))
    y = np.arange(1, len(x) + 1) / len(x)
    return x, y


def summarize(label, values, file=sys.stderr):
    if not values:
        print(f"{label}: no data", file=file)
        return
    arr = np.asarray(values, dtype=float)
    print(
        f"{label}: n={len(arr)}, mean={arr.mean():.2f}, "
        f"median={np.median(arr):.1f}, p90={np.percentile(arr, 90):.1f}, "
        f"min={arr.min():.0f}, max={arr.max():.0f}",
        file=file,
    )


def plot_hop_cdf(v4_hops, v6_hops, output_dir, protocol, xmax):
    """Draw the IPv4-vs-IPv6 hop-count CDF for one protocol variant."""
    fig, ax = plt.subplots(figsize=(9, 6))

    if v4_hops:
        x, y = ecdf(v4_hops)
        ax.step(x, y, where="post", color=COLOR_V4, linewidth=2,
                 label=f"IPv4 (n={len(v4_hops)})")
    if v6_hops:
        x, y = ecdf(v6_hops)
        ax.step(x, y, where="post", color=COLOR_V6, linewidth=2,
                 label=f"IPv6 (n={len(v6_hops)})")

    ax.set_xlabel("Number of hops")
    ax.set_ylabel("CDF")
    ax.set_ylim(0, 1)
    if xmax is not None:
        ax.set_xlim(1, xmax)
    else:
        ax.set_xlim(left=1)
    # ax.set_title(
    #     "IPv4 vs IPv6 traceroute hop count\n"
    #     f"(real dual-stack domains only, {protocol})"
    # )
    ax.grid(True, alpha=0.3)
    ax.legend(loc="lower right")

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"hop_cdf_{protocol}.png")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir",
        required=True,
        help="Directory containing the *_dual_stack_*.json files for all 4 collection variants",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output plots")
    ap.add_argument(
        "--chunk-size",
        type=int,
        default=20000,
        help="Domains scanned between progress prints (default 20000)",
    )
    ap.add_argument(
        "--xmax",
        type=float,
        default=None,
        help="Fix the x-axis upper limit (number of hops). Default: auto.",
    )
    ap.add_argument("--progress", action="store_true",
                     help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    all_files = find_all_dual_stack_files(args.input_dir)
    if not all_files:
        print("No *_dual_stack_*.json files found in --input-dir.", file=sys.stderr)
        return

    results = collect_hop_counts_real_dual_stack(all_files, args.chunk_size, args.progress)

    for proto in ACTUAL_PROTOCOLS:
        print(f"\n=== {proto} ===", file=sys.stderr)
        v4_hops = results[proto]["v4"]
        v6_hops = results[proto]["v6"]

        if not v4_hops and not v6_hops:
            print(f"No hop-count data for {proto}, skipping plot.", file=sys.stderr)
            continue

        summarize("IPv4 hops", v4_hops)
        summarize("IPv6 hops", v6_hops)

        out_path = plot_hop_cdf(v4_hops, v6_hops, args.output_dir, proto, args.xmax)
        print(f"Plot saved to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()