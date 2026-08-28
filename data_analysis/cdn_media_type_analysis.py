#!/usr/bin/env python
"""
CDN x media-type analysis for the dual-stack degree work.

Ties together the two things already looked at separately:
  - plot_media_type_ip_proto.py: which media types skew IPv4/IPv6
  - cdn_analysis.py: which CDN a resource/domain is served from

Motivation (observed in plot_media_type_ip_proto.py's output): the entry
point of a dual-stack site (the HTML document) is roughly IPv4/IPv6
balanced, but the surrounding resource ecosystem (fonts, scripts,
stylesheets, ...) is heavily IPv6-skewed. The natural next question is
*who* is serving that skew: is it a handful of CDNs pushing IPv6 hard for
certain resource types, or is the skew spread evenly across hosters?

This script answers that with a single output: for each (CDN, media type)
pair, the % of that pair's countable resources reachable over IPv6 vs
IPv4, plus the sample size n. That is exactly a 2D relationship (CDN x
media type), so the main output is a heatmap -- rows are CDNs, columns are
media types, cell color is the IPv6 share, cell text is "pct% (n=...)".
A stacked/grouped bar chart doesn't scale to two categorical axes at once
without either exploding into dozens of bars or hiding one axis, so a
heatmap is the more legible choice here.

Domain- and resource-level definitions are kept identical to the existing
scripts so the numbers stay directly comparable:

  - Only resources from domains actually run in "dual_stack" network mode
    are considered (same restriction as plot_media_type_ip_proto.py).
  - Within a domain, only "genuinely dual-stack" resources are kept, and
    that gate is evaluated PER ACTUAL PROTOCOL, not once across a
    domain's resources pooled together: a domain's HTTP2 resources are
    kept only if that domain has countable resources non-zero on BOTH the
    v4 and v6 side WITHIN HTTP2 specifically, independently of whether
    its QUIC or HTTP1 resources are v4/v6/dual. This mirrors Estelle's
    dual-stack definition exactly as cdn_analysis.py applies it for its
    own per-protocol table (domain_bucket_for_protocol()), rather than
    its protocol-independent domain_bucket() -- so a domain that is
    dual-stack overall but happens to be, say, IPv6-only for QUIC
    specifically contributes no QUIC resources here, same as it would be
    entirely absent from cdn_analysis.py's QUIC table. (An earlier
    version of this script computed the gate once, protocol-independent,
    which could leak a domain's QUIC resources into the QUIC heatmap on
    the strength of its HTTP1/HTTP2 dual-stack-ness alone.)
  - A resource is "countable" if it succeeded on exactly one of
    status_v4Sess / status_v6Sess (both-succeeded and both-failed
    resources are excluded, same as everywhere else in this codebase).
  - The CDN for a countable resource is resolved from the IP of whichever
    side actually succeeded (ip_v4Sess or ip_v6Sess) -- there's no
    ambiguity to arbitrate here the way there is for the domain-level
    main-page CDN in cdn_analysis.py, because per Happy Eyeballs only one
    side is ever actually connected for a given countable resource.
  - "ping" and "texttrack" media types are folded into "other", same as
    MERGE_INTO_OTHER in plot_media_type_ip_proto.py.
  - CDN identification (KNOWN_CDN_ASN_PATTERNS, cdn_for_ip, open_asn_db)
    is copied verbatim from cdn_analysis.py so a resource's CDN bucket is
    identical to what that script would report.

Streaming: same approach as the other two scripts -- ijson.kvitems over
each *_dual_stack_<proto>.json file, one domain at a time, nothing but the
small per-(CDN, media type) count table kept in memory.
"""

import argparse
import csv
import glob
import os
import sys
from collections import defaultdict

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap, TwoSlopeNorm
matplotlib.rcParams.update({"font.size": 13})

import ijson

try:
    import geoip2.database
    import geoip2.errors
except ImportError:
    geoip2 = None


# ---------------------------------------------------------------------------
# Copied from cdn_analysis.py, unchanged, so CDN buckets match that script.
# ---------------------------------------------------------------------------

KNOWN_CDN_ASN_PATTERNS = [
    ("cloudflare", "Cloudflare"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("edgecast", "Edgecast"),
    ("verizon media", "Edgecast"),
    ("limelight", "Edgio"),
    ("edgio", "Edgio"),
    ("stackpath", "StackPath"),
    ("highwinds", "StackPath"),
    ("cdn77", "CDN77"),
    ("bunnyway", "bunny.net"),
    ("bunny.net", "bunny.net"),
    ("g-core", "G-Core Labs"),
    ("gcore", "G-Core Labs"),
    ("amazon", "Amazon (AWS/CloudFront)"),
    ("google", "Google"),
    ("microsoft", "Microsoft/Azure"),
    ("azure", "Microsoft/Azure"),
    ("ovh", "OVH"),
    ("hetzner", "Hetzner"),
    ("digitalocean", "DigitalOcean"),
    ("digital ocean", "DigitalOcean"),
    ("leaseweb", "Leaseweb"),
    ("alibaba", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"),
    ("incapsula", "Imperva/Incapsula"),
    ("imperva", "Imperva/Incapsula"),
    ("sucuri", "Sucuri"),
]


def open_asn_db(path):
    """Open the MaxMind ASN mmdb via geoip2, or return None (with a warning)
    if it's missing / the geoip2 package isn't installed -- CDN will then
    come back as 'Unknown' for every IP instead of hard-failing the whole
    run."""
    if not path:
        print("No --asn-db given: CDN will be 'Unknown' everywhere.", file=sys.stderr)
        return None
    if geoip2 is None:
        print(
            "geoip2 package not installed (pip install geoip2 --break-system-packages); "
            "CDN will be 'Unknown' everywhere.",
            file=sys.stderr,
        )
        return None
    if not os.path.exists(path):
        print(f"--asn-db '{path}' not found; CDN will be 'Unknown' everywhere.", file=sys.stderr)
        return None
    return geoip2.database.Reader(path)


def cdn_for_ip(reader, ip, cache):
    """Resolve an IP to a CDN display name via the ASN db + KNOWN_CDN_ASN_PATTERNS.
    Falls back to the raw AS organization name if it doesn't match any known
    pattern, and to 'Unknown' if there's no ASN db, no IP, or no DB hit."""
    if not ip:
        return "Unknown"
    if ip in cache:
        return cache[ip]
    if reader is None:
        cache[ip] = "Unknown"
        return "Unknown"
    try:
        org = reader.asn(ip).autonomous_system_organization
    except (geoip2.errors.AddressNotFoundError, ValueError):
        org = None
    if not org:
        cache[ip] = "Unknown"
        return "Unknown"
    org_lower = org.lower()
    for pattern, display_name in KNOWN_CDN_ASN_PATTERNS:
        if pattern in org_lower:
            cache[ip] = display_name
            return display_name
    cache[ip] = org  # unmatched: keep the raw AS org name as its own bucket
    return org


# ---------------------------------------------------------------------------
# Copied from plot_media_type_ip_proto.py, unchanged.
# ---------------------------------------------------------------------------

MERGE_INTO_OTHER = {"ping", "texttrack"}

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


def find_all_dual_stack_files(input_dir):
    """Find ALL dual_stack JSON files across all four collection-mode variants."""
    return sorted(glob.glob(os.path.join(input_dir, "*_dual_stack_*.json")))


def countable_v4_v6_by_protocol(info):
    """Return {actual_proto: (v4_count, v6_count)}, counting only resources
    that succeeded on exactly one side (v4 XOR v6), scoped separately per
    actual protocol -- the same computation as cdn_analysis.py's
    domain_bucket_for_protocol(), just returning raw counts instead of a
    bucket label. A domain's "genuinely dual-stack" gate below is applied
    per entry of this dict, so it can pass for one protocol and fail for
    another within the very same domain."""
    counts = {proto: [0, 0] for proto in ACTUAL_PROTOCOLS}  # [v4_count, v6_count]
    for resource in info.get("resources") or []:
        v4_ok = resource.get("status_v4Sess") == 200
        v6_ok = resource.get("status_v6Sess") == 200
        if v4_ok == v6_ok:
            continue  # not countable: both succeeded or both failed
        actual_proto = classify_actual_protocol(resource)
        if actual_proto is None:
            continue
        if v4_ok:
            counts[actual_proto][0] += 1
        else:
            counts[actual_proto][1] += 1
    return {proto: tuple(c) for proto, c in counts.items()}


# ---------------------------------------------------------------------------
# Core: stream domains, emit one (cdn, media_type, side) per countable
# resource of a genuinely dual-stack domain.
# ---------------------------------------------------------------------------

def build_cdn_media_type_counts(files, asn_reader, chunk_size, progress):
    """
    Stream through all dual-stack files, classify each resource by its actual
    protocol, deduplicate by (domain, url, actual_protocol), and return:
        {actual_protocol: {cdn: {media_type: {"v4": n, "v6": n}}}}
    Only resources from domains that are genuinely dual-stack FOR THAT
    RESOURCE'S OWN ACTUAL PROTOCOL are included (countable v4 AND v6
    within that protocol specifically) -- see module docstring and
    countable_v4_v6_by_protocol(). A domain can therefore contribute its
    HTTP2 resources here while its QUIC resources are skipped entirely,
    exactly mirroring which domains would/wouldn't appear in
    cdn_analysis.py's HTTP2 vs. QUIC tables.
    """
    counts = {proto: defaultdict(lambda: defaultdict(lambda: {"v4": 0, "v6": 0}))
              for proto in ACTUAL_PROTOCOLS}
    cdn_cache = {}
    seen = set()  # (domain, url, actual_protocol) -- dedup across file variants
    i = 0
    n_not_dual_stack = 0
    n_zero_share_domain = 0
    n_zero_share_proto = 0
    n_resources = 0
    n_duplicates = 0
    n_unknown_proto = 0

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

                proto_counts = countable_v4_v6_by_protocol(info)
                dual_stack_protos = {
                    proto for proto, (v4c, v6c) in proto_counts.items() if v4c > 0 and v6c > 0
                }
                if not dual_stack_protos:
                    # Not genuinely dual-stack for ANY actual protocol -- none
                    # of this domain's resources can appear in any table.
                    n_zero_share_domain += 1
                    continue

                for resource in info.get("resources") or []:
                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200
                    if v4_ok == v6_ok:
                        continue  # not countable

                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None:
                        n_unknown_proto += 1
                        continue

                    if actual_proto not in dual_stack_protos:
                        # Domain is dual-stack overall (or for a different
                        # protocol) but not for THIS resource's protocol --
                        # skip it, same as cdn_analysis.py's per-protocol table.
                        n_zero_share_proto += 1
                        continue

                    url = resource.get("url") or ""
                    key = (domain, url, actual_proto)
                    if key in seen:
                        n_duplicates += 1
                        continue
                    seen.add(key)

                    media_type = resource.get("type")
                    if media_type in MERGE_INTO_OTHER:
                        media_type = "other"
                    if not media_type:
                        media_type = "unknown"

                    ip = resource.get("ip_v4Sess") if v4_ok else resource.get("ip_v6Sess")
                    cdn = cdn_for_ip(asn_reader, ip, cdn_cache)

                    counts[actual_proto][cdn][media_type]["v4" if v4_ok else "v6"] += 1
                    n_resources += 1

    print(
        f"Done: {n_resources} countable resource(s) kept from domains that are "
        f"genuinely dual-stack for the resource's own actual protocol "
        f"({n_not_dual_stack} domain(s) not in dual_stack network_mode, "
        f"{n_zero_share_domain} domain(s) skipped for 0% share on one side for "
        f"EVERY protocol, {n_zero_share_proto} resource(s) skipped because their "
        f"own protocol wasn't dual-stack for that domain even though another "
        f"protocol was, {n_duplicates} duplicate resource(s) excluded, "
        f"{n_unknown_proto} resource(s) with unknown protocol excluded)",
        file=sys.stderr,
    )
    return counts


# ---------------------------------------------------------------------------
# Reduce to a matrix: top-N CDNs (rest folded into "Other") x media types.
# ---------------------------------------------------------------------------

def build_matrix(counts, top_n_cdns):
    """
    Returns (cdns, media_types, v4_mat, v6_mat, baseline_pct_v6) where
    v4_mat / v6_mat are 2D lists indexed [cdn_idx][media_type_idx].
    `counts` is {cdn: {media_type: {"v4": n, "v6": n}}} for a single protocol.
    """
    cdn_totals = {cdn: sum(mt["v4"] + mt["v6"] for mt in mts.values())
                  for cdn, mts in counts.items()}
    ranked_cdns = sorted(cdn_totals.items(), key=lambda kv: kv[1], reverse=True)

    kept_cdns = [cdn for cdn, _ in ranked_cdns[:top_n_cdns]]
    overflow_cdns = [cdn for cdn, _ in ranked_cdns[top_n_cdns:]]

    media_type_totals = defaultdict(int)
    for mts in counts.values():
        for media_type, c in mts.items():
            media_type_totals[media_type] += c["v4"] + c["v6"]
    media_types = sorted(media_type_totals, key=lambda mt: media_type_totals[mt], reverse=True)

    cdns = list(kept_cdns)
    if overflow_cdns:
        cdns.append("Other")

    v4_mat = [[0] * len(media_types) for _ in cdns]
    v6_mat = [[0] * len(media_types) for _ in cdns]
    mt_idx = {mt: j for j, mt in enumerate(media_types)}

    def add(cdn_row, cdn):
        for media_type, c in counts[cdn].items():
            j = mt_idx[media_type]
            v4_mat[cdn_row][j] += c["v4"]
            v6_mat[cdn_row][j] += c["v6"]

    for row, cdn in enumerate(kept_cdns):
        add(row, cdn)
    if overflow_cdns:
        other_row = len(cdns) - 1
        for cdn in overflow_cdns:
            add(other_row, cdn)

    grand_v4 = sum(sum(row) for row in v4_mat)
    grand_v6 = sum(sum(row) for row in v6_mat)
    baseline_pct_v6 = grand_v6 / (grand_v4 + grand_v6) if (grand_v4 + grand_v6) > 0 else 0.5

    return cdns, media_types, v4_mat, v6_mat, baseline_pct_v6


# ---------------------------------------------------------------------------
# Output 1: full (CDN, media type) table as CSV, unrolled (not just top-N).
# ---------------------------------------------------------------------------

def write_cdn_media_type_csv(counts, output_path):
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["CDN", "Media Type", "v4 n", "v6 n", "IPv6 %"])
        for cdn in sorted(counts, key=lambda c: -sum(mt["v4"] + mt["v6"] for mt in counts[c].values())):
            for media_type, c in sorted(counts[cdn].items(), key=lambda kv: -(kv[1]["v4"] + kv[1]["v6"])):
                total = c["v4"] + c["v6"]
                pct_v6 = 100.0 * c["v6"] / total if total else 0.0
                writer.writerow([cdn, media_type, c["v4"], c["v6"], f"{pct_v6:.1f}"])
    print(f"Wrote full CDN x media-type table -> {output_path}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Output 2: heatmap, CDN (rows) x media type (columns), cell = % IPv6.
# ---------------------------------------------------------------------------

def plot_cdn_media_type_heatmap(cdns, media_types, v4_mat, v6_mat, baseline_pct_v6,
                                 output_dir, proto, min_n):
    if not cdns or not media_types:
        print("Nothing to plot (no countable resources).", file=sys.stderr)
        return None

    n_rows, n_cols = len(cdns), len(media_types)
    pct_v6 = np.full((n_rows, n_cols), np.nan)
    totals = np.zeros((n_rows, n_cols), dtype=int)
    for i in range(n_rows):
        for j in range(n_cols):
            total = v4_mat[i][j] + v6_mat[i][j]
            totals[i, j] = total
            if total >= min_n:
                pct_v6[i, j] = v6_mat[i][j] / total

    # Diverging colormap centered on the overall IPv6 baseline: orange for
    # IPv4-leaning cells, blue for IPv6-leaning ones, matching the color
    # convention already used in plot_media_type_ip_proto.py.
    cmap = LinearSegmentedColormap.from_list("v4_v6", ["#DD8452", "#F5F0E8", "#4C72B0"])
    norm = TwoSlopeNorm(vmin=0.0, vcenter=baseline_pct_v6, vmax=1.0)

    fig_w = max(6.0, 1.0 * n_cols + 3.0)
    fig_h = max(4.0, 0.55 * n_rows + 2.0)
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))

    masked = np.ma.masked_invalid(pct_v6)
    im = ax.imshow(masked, cmap=cmap, norm=norm, aspect="auto")
    im.cmap.set_bad("#EEEEEE")

    for i in range(n_rows):
        for j in range(n_cols):
            n = totals[i, j]
            if n < min_n:
                ax.text(j, i, "no data" if n == 0 else f"n={n}\n(<{min_n})",
                         ha="center", va="center", fontsize=10, color="#999999")
                continue
            pct = pct_v6[i, j]
            text_color = "white" if abs(pct - baseline_pct_v6) > 0.25 else "black"
            ax.text(j, i, f"{pct:.0%}\n(n={n})", ha="center", va="center",
                     fontsize=10, color=text_color)

    ax.set_xticks(np.arange(n_cols))
    ax.set_xticklabels(media_types, rotation=30, ha="right")
    ax.set_yticks(np.arange(n_rows))
    ax.set_yticklabels(cdns)
    ax.set_xlabel("Media Type")
    ax.set_ylabel("CDN")

    # fig.suptitle(f"IPv6 share of resources by CDN and media type, dual-stack sites ({proto})", y=1.02)
    # ax.set_title(
    #     f"Cell = % of that CDN/media-type's countable resources over IPv6 (n = sample size). "
    #     f"Overall baseline: {baseline_pct_v6:.0%} IPv6",
    #     fontsize=10, color="#555555", pad=12,
    # )

    cbar = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02)
    cbar.set_label("IPv6 share")
    cbar.set_ticks([0.0, baseline_pct_v6, 1.0])
    cbar.set_ticklabels(["0% (all IPv4)", f"{baseline_pct_v6:.0%} (baseline)", "100% (all IPv6)"])

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"cdn_media_type_heatmap_{proto}.png")
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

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
        "--asn-db", default=None,
        help="Path to a MaxMind GeoLite2-ASN.mmdb file for CDN/AS identification. "
        "If omitted, CDN comes back as 'Unknown' everywhere.",
    )
    ap.add_argument(
        "--top-n-cdns", type=int, default=10,
        help="Number of individual CDN rows to keep in the heatmap (default 10).",
    )
    ap.add_argument(
        "--min-n", type=int, default=5,
        help="Minimum countable resources a (CDN, media type) cell needs before "
        "its IPv6%% is shown (default 5).",
    )
    ap.add_argument(
        "--chunk-size", type=int, default=20000,
        help="Domains between progress prints (default 20000)",
    )
    ap.add_argument("--progress", action="store_true", help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    asn_reader = open_asn_db(args.asn_db)

    all_files = find_all_dual_stack_files(args.input_dir)
    if not all_files:
        print("No *_dual_stack_*.json files found in --input-dir.", file=sys.stderr)
        return

    all_counts = build_cdn_media_type_counts(
        all_files, asn_reader, args.chunk_size, args.progress)

    for proto in ACTUAL_PROTOCOLS:
        print(f"\n=== Protocol variant: {proto} ===", file=sys.stderr)
        counts = all_counts[proto]

        if not counts:
            print("No countable resources found, skipping outputs.", file=sys.stderr)
            continue

        proto_lower = proto.lower()
        write_cdn_media_type_csv(
            counts, os.path.join(args.output_dir, f"cdn_media_type_table_{proto_lower}.csv"))

        cdns, media_types, v4_mat, v6_mat, baseline_pct_v6 = build_matrix(counts, args.top_n_cdns)
        out_path = plot_cdn_media_type_heatmap(
            cdns, media_types, v4_mat, v6_mat, baseline_pct_v6,
            args.output_dir, proto, args.min_n)
        if out_path:
            print(f"Heatmap saved to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()