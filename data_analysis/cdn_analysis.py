#!/usr/bin/env python
"""
CDN analysis for the dual-stack degree work (cfr. Donnet email 17/08/2026,
"Re: Graphiques degre dual stack - TFE Netquartz").

Produces two things:

1. One CDN distribution table PER actual protocol (HTTP1, HTTP2, QUIC):
   for each CDN (top --top-n-cdns by domain count, the rest folded into
   "Other"), the % of IPv4-only / dual-stack / IPv6-only domains hosted
   there. Both the bucket AND the CDN are recomputed per protocol --
   a domain's resources loaded over HTTP2 can have a different v4/v6
   mix, and even resolve to a different CDN edge, than its resources
   loaded over QUIC, so this is NOT just the same table printed three
   times (an earlier version of this script computed the table once,
   protocol-independent -- that hid exactly this kind of difference). A
   domain only appears in a given protocol's table if it actually has at
   least one resource that used that protocol and successfully connected
   over v4 and/or v6; a domain that never used e.g. QUIC at all is simply
   absent from the QUIC table rather than miscounted into it.

   "Dual-stack" (within a single protocol's table) uses Estelle's
   definition: a domain counts as dual-stack for that protocol only if
   it has *some* resources of that protocol loaded over IPv4 AND *some*
   loaded over IPv6 (0% < v6-share < 100%). A domain that is
   structurally dual-stack-capable but happened to get 100% (or 0%) of
   that protocol's resources over one family (e.g. because Chromium
   cached the Happy-Eyeballs winner, cfr. Donnet's email) is bucketed as
   IPv4-only / IPv6-only for that protocol, same as a domain that never
   supported the other family at all.

2. One delta-hop / delta-speed scatter PER actual protocol (HTTP1, HTTP2,
   QUIC), one bubble per CDN: x = median(hop_v6) - median(hop_v4),
   y = log(median(speed_v6) / median(speed_v4)), bubble size ~ combined
   sample size. Positive y means IPv6 was faster. The interesting
   quadrant is bottom-left: IPv6 has a topologically shorter path
   (Delta hop < 0) but is still slower (Delta speed < 0).

   IMPORTANT (cfr. Donnet's PDF, "Client / edge A / edge B" and "la
   selection du CDN/edge peut dependre de la famille d'adresses, du DNS
   et du routage"): this build does NOT pair an individual resource's v4
   measurement with its v6 measurement the way an earlier version of this
   script did. Inside a single dual-stack run, Happy Eyeballs only ever
   actually *connects* one family per resource (the other side gets a
   600/601 "session skipped" sentinel) -- so a true per-resource (v4, v6)
   pair essentially never exists in the real dual-stack data. The
   previous version filled the missing side in from the forced
   ipv4_only/ipv6_only crawls, but forcing a family can resolve to a
   *different* edge/CDN PoP than the one Happy Eyeballs organically
   reached, which silently turns "IPv6 vs IPv4 to the same edge" into
   "IPv6's real edge vs IPv4's forced, possibly different edge". Because
   IPv6 wins the Happy Eyeballs race far more often than IPv4 in this
   dataset, that mixing systematically dominated the old plot.

   Instead: for domains in the "dual_stack" bucket, every resource's
   REAL, actually-connected measurement (whichever family won) is kept,
   tagged with the family that won and the CDN of the IP that was
   actually reached. Per CDN and per actual protocol, this gives two
   independent (unpaired) distributions -- "hops/speeds observed when v4
   won" and "hops/speeds observed when v6 won" -- which are compared via
   their medians. Because the two groups are unpaired, the IQR-style
   error bars on the plot come from bootstrap resampling each group
   independently (--n-bootstrap resamples) rather than from the IQR of
   raw paired deltas. ipv4_only/ipv6_only files are used ONLY to find
   structurally single-family domains for the table above; they no
   longer feed the delta plot at all.

Timing sanity: a resource's download_time (used to compute speed) can be
corrupted -- see timing_sanity.py, which must sit next to this script.
Every resource is passed through TimingIssueTracker.clean() as it's read;
a flagged resource keeps its hop count (hop count doesn't come from the
timing sub-record) but is excluded from the speed comparison. Flagged
resources are written to invalid_timing_resources_cdn_analysis.csv /
invalid_timing_summary_cdn_analysis.txt in --output-dir.

CDN identification uses a local MaxMind GeoLite2-ASN.mmdb (--asn-db):
the AS organization name of a resource's IP is matched, by substring,
against a small table of known CDN operators (KNOWN_CDN_ASN_PATTERNS);
anything unmatched keeps its raw AS org name as its "CDN", so a dominant
hoster still gets its own bucket instead of silently disappearing into
the crowd -- only --top-n-cdns actually get their own row/bubble in the
outputs, the rest are grouped into "Other". The top-N CDN list (and the
color assigned to each) is computed ONCE, globally, and reused for the
table AND for all three protocol bubble plots, so the same CDN keeps the
same color everywhere and "Other" always means the same set of CDNs.

Because the real input files can be very large, all 3 reachability-class
files are streamed with ijson in a single pass each (never loaded whole
into memory). Only compact per-domain/per-URL summaries (hop counts,
speeds, IPs) are kept in RAM between passes, not the raw resource dicts.
"""

import argparse
import csv
import glob
import math
import os
import statistics
import sys
from collections import defaultdict

import ijson
import matplotlib
import numpy as np

from timing_sanity import TimingIssueTracker

matplotlib.use("Agg")
import matplotlib.pyplot as plt
matplotlib.rcParams.update({"font.size": 13})

try:
    import geoip2.database
    import geoip2.errors
except ImportError:
    geoip2 = None


ACTUAL_PROTOCOLS = ["HTTP1", "HTTP2", "QUIC"]

FILE_SUFFIXES = {
    "dual_stack": "_dual_stack_*.json",
    "ipv4_only": "_ipv4_only_*.json",
    "ipv6_only": "_ipv6_only_*.json",
}

# (substring to look for in the AS organization name, case-insensitive) ->
# display name. Checked in order, first match wins, so put more specific
# patterns before generic ones. Extend this list as new CDNs show up in
# the "Other" rows.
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


# ---------------------------------------------------------------------------
# ASN / CDN lookup
# ---------------------------------------------------------------------------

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
    pattern, and to 'Unknown' if there's no ASN db, no IP, or no DB hit.
    `cache` is a plain dict the caller keeps across calls (many resources
    share the same IP / same AS, and mmdb lookups aren't free)."""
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
# Small per-resource helpers
# ---------------------------------------------------------------------------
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


def hop_count(resource):
    """Topological hop count = length of Scamper_traceroute_path (stars
    included -- an unresponsive hop is still a hop, cfr. Donnet's email
    point 1: hop count is a topology measure, not a distance/quality one).
    None if there's no traceroute for this resource."""
    path = resource.get("Scamper_traceroute_path")
    if not path:
        return None
    return len(path)


def download_speed_kBps(resource, timing):
    """KB/s = transferred bytes / download_time(ms), *1000/1024. Prefers
    transfer_size (over-the-wire, includes headers/compression framing)
    over encoded_body_size; falls back to the latter if transfer_size is
    missing. `timing` is the dict returned by TimingIssueTracker.clean()
    for this resource, NOT the raw resource dict -- download_time comes
    from there so a resource with a corrupted timing sub-record (cfr.
    timing_sanity.py) correctly comes back as None here rather than a
    bogus negative/huge speed. None if size or time is missing/non-positive."""
    size = resource.get("transfer_size")
    if size is None:
        size = resource.get("encoded_body_size")
    time_ms = timing.get("download_time")
    if not size or not time_ms or time_ms <= 0:
        return None
    return (size / time_ms) * 1000.0 / 1024.0


def find_main_resource(info):
    """Best-effort pick of the main-page resource for domain-level CDN
    assignment (used only for the CDN distribution table): prefer
    type == 'document', else the resource whose url matches main_page,
    else just the first resource."""
    resources = info.get("resources") or []
    if not resources:
        return None
    main_page = info.get("main_page")
    for r in resources:
        if r.get("type") == "document":
            return r
    if main_page:
        for r in resources:
            if r.get("url", "").rstrip("/") == main_page.rstrip("/"):
                return r
    return resources[0]


def domain_bucket(info):
    """Behavioural IPv4-only / dual-stack / IPv6-only bucket for a domain
    that appears in the dual-stack file, using Estelle's definition:
    dual-stack means SOME resources loaded over v4 AND some over v6 (i.e.
    0% < v6-share < 100%), not just "was run in dual-stack network mode".
    Returns None if the domain has zero countable resources."""
    v4_count = 0
    v6_count = 0
    for resource in info.get("resources") or []:
        v4_ok = resource.get("status_v4Sess") == 200
        v6_ok = resource.get("status_v6Sess") == 200
        if v4_ok and not v6_ok:
            v4_count += 1
        elif v6_ok and not v4_ok:
            v6_count += 1
    total = v4_count + v6_count
    if total == 0:
        return None
    if v6_count == 0:
        return "ipv4_only"
    if v4_count == 0:
        return "ipv6_only"
    return "dual_stack"


def domain_bucket_for_protocol(urls, actual_proto):
    """Same idea as domain_bucket(), but scoped to a single actual
    protocol, computed from the already-deduplicated per-URL structure
    built in load_dual_stack_pass (ds_domains[domain]["urls"]) instead of
    the raw resource list. Returns None if the domain has zero countable
    resources for this protocol -- including if it never used the
    protocol at all -- so callers can skip the domain for that protocol's
    table entirely rather than miscount it."""
    v4_count = 0
    v6_count = 0
    for protos in urls.values():
        sides = protos.get(actual_proto)
        if sides is None:
            continue
        v4_ok = sides["v4"] is not None
        v6_ok = sides["v6"] is not None
        if v4_ok and not v6_ok:
            v4_count += 1
        elif v6_ok and not v4_ok:
            v6_count += 1
    total = v4_count + v6_count
    if total == 0:
        return None
    if v6_count == 0:
        return "ipv4_only"
    if v4_count == 0:
        return "ipv6_only"
    return "dual_stack"


# ---------------------------------------------------------------------------
# Pass 1: stream the dual-stack file(s)
# ---------------------------------------------------------------------------

def load_dual_stack_pass(files, progress, chunk_size, tracker):
    """
    Returns ds_domains: {domain: {"bucket": str, "cdn_ip": str|None,
                         "proto_cdn_ip": {actual_proto: ip},
                         "urls": {url: {actual_proto: {"v4": (hop,speed,ip)|None,
                                                        "v6": (hop,speed,ip)|None}}}}}
    "cdn_ip" is the protocol-independent main-resource IP (kept for
    rank_cdns' global CDN ranking). "proto_cdn_ip" is a per-actual-protocol
    representative IP -- the main resource's IP if the main resource used
    that protocol, else the IP of the first resource seen for that
    protocol -- used to resolve each protocol's own CDN table, since a
    domain's resources can resolve to a different CDN edge per protocol.

    Both "v4" and "v6" entries in "urls" are ALWAYS real, actually-connected
    measurements (status_v{4,6}Sess == 200 in the dual_stack file itself)
    -- nothing forced/filled-in from another file is ever stored here.
    Deduplication: (domain, url, actual_proto) across all input files.

    `tracker` is a TimingIssueTracker: every resource's timing sub-record
    is run through tracker.clean() exactly once here (a resource's
    dns/tcp/ssl/ttfb/download/total_time fields describe a single
    download event, not one per address family, so cleaning once and
    reusing the result for whichever family(ies) matched is correct).
    clean() never returns None -- on a flagged resource it returns a dict
    with all 6 timing fields set to None -- so a flagged resource still
    gets its hop count here (hop count comes from Scamper_traceroute_path,
    not the timing sub-record) but download_speed_kBps() below correctly
    comes back None for it, which build_family_records/aggregate_family_deltas
    then treat as "no usable speed" while still counting the hop.
    """
    ds_domains = {}
    seen = set()  # (domain, url, actual_proto)
    n_processed = 0
    n_no_countable = 0
    n_duplicates = 0

    for filepath in files:
        print(f"Pass 1/3 (dual_stack): streaming {os.path.basename(filepath)} ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                n_processed += 1
                if progress and n_processed % chunk_size == 0:
                    print(f"  ...{n_processed} domains seen so far", file=sys.stderr)

                bucket = domain_bucket(info)
                if bucket is None:
                    n_no_countable += 1
                    continue

                main = find_main_resource(info)
                cdn_ip = None
                if main is not None:
                    if main.get("status_v4Sess") == 200:
                        cdn_ip = main.get("ip_v4Sess")
                    elif main.get("status_v6Sess") == 200:
                        cdn_ip = main.get("ip_v6Sess")
                    if not cdn_ip:
                        cdn_ip = main.get("ip_v4Sess") or main.get("ip_v6Sess")

                if domain not in ds_domains:
                    ds_domains[domain] = {"bucket": bucket, "cdn_ip": cdn_ip, "proto_cdn_ip": {}, "urls": {}}

                urls = ds_domains[domain]["urls"]
                proto_ips = ds_domains[domain]["proto_cdn_ip"]
                for resource in info.get("resources") or []:
                    url = resource.get("url")
                    if not url:
                        continue
                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None:
                        continue

                    key = (domain, url, actual_proto)
                    if key in seen:
                        n_duplicates += 1
                        continue
                    seen.add(key)

                    v4_ok = resource.get("status_v4Sess") == 200
                    v6_ok = resource.get("status_v6Sess") == 200

                    # Per-protocol representative CDN IP: prefer the main
                    # resource's IP for this protocol; otherwise keep the
                    # first one seen (never overwritten by a later
                    # non-main resource of the same protocol).
                    ip_candidate = resource.get("ip_v4Sess") or resource.get("ip_v6Sess")
                    is_main = (resource is main)
                    if ip_candidate and (actual_proto not in proto_ips or is_main):
                        proto_ips[actual_proto] = ip_candidate

                    if url not in urls:
                        urls[url] = {}
                    if actual_proto not in urls[url]:
                        urls[url][actual_proto] = {"v4": None, "v6": None}
                    entry = urls[url][actual_proto]

                    timing = tracker.clean(
                        resource, domain=domain, url=url,
                        media_type=resource.get("type"), protocol=actual_proto,
                        mode="dual_stack", ip_version=("v4" if v4_ok else "v6" if v6_ok else None),
                    )
                    if timing is None:
                        continue

                    if v4_ok:
                        entry["v4"] = (hop_count(resource), download_speed_kBps(resource, timing),
                                       resource.get("ip_v4Sess"))
                    if v6_ok:
                        entry["v6"] = (hop_count(resource), download_speed_kBps(resource, timing),
                                       resource.get("ip_v6Sess"))

    print(
        f"Pass 1 done: {len(ds_domains)} dual-stack-capable domain(s) kept, "
        f"{n_no_countable} skipped (0 countable resources), "
        f"{n_duplicates} duplicate resource(s) excluded",
        file=sys.stderr,
    )
    return ds_domains


# ---------------------------------------------------------------------------
# Pass 2 / 3: stream the forced-single-family files ONLY to find
# structurally single-family domains for the CDN table. These files no
# longer feed the delta plot -- see module docstring.
# ---------------------------------------------------------------------------

def find_structural_single_family_domains(files, family, ds_domains, progress, chunk_size):
    """
    family is 'v4' or 'v6'. Returns {domain: {"cdn_ip": str|None,
    "protos_seen": set(str), "proto_cdn_ip": {actual_proto: ip}}} for
    domains that appear in this forced-family file but NOT in ds_domains
    (i.e. domains that never showed up as dual-stack-capable at all --
    structurally IPv4-only or IPv6-only). Used for the CDN tables.
    "protos_seen" / "proto_cdn_ip" let a per-protocol table include the
    domain only for the protocol(s) it actually used, with the CDN read
    from its main resource for that protocol where possible (else the
    first resource seen for that protocol) -- same convention as
    load_dual_stack_pass. "cdn_ip" stays protocol-independent (main
    resource overall) for rank_cdns' global ranking.
    """
    ip_key = "ip_v4Sess" if family == "v4" else "ip_v6Sess"
    struct_domains = {}
    n_processed = 0

    for filepath in files:
        print(f"Streaming {os.path.basename(filepath)} (structural {family}-only scan) ...", file=sys.stderr)
        with open(filepath, "rb") as f:
            for domain, info in ijson.kvitems(f, "", use_float=True):
                n_processed += 1
                if progress and n_processed % chunk_size == 0:
                    print(f"  ...{n_processed} domains seen so far", file=sys.stderr)

                if domain in ds_domains or domain in struct_domains:
                    continue

                main = find_main_resource(info)
                cdn_ip = None
                if main is not None:
                    if main.get("status_v4Sess") == 200:
                        cdn_ip = main.get("ip_v4Sess")
                    elif main.get("status_v6Sess") == 200:
                        cdn_ip = main.get("ip_v6Sess")
                    if not cdn_ip:
                        cdn_ip = main.get("ip_v4Sess") or main.get("ip_v6Sess")

                protos_seen = set()
                proto_cdn_ip = {}
                for resource in info.get("resources") or []:
                    actual_proto = classify_actual_protocol(resource)
                    if actual_proto is None:
                        continue
                    protos_seen.add(actual_proto)
                    ip_candidate = resource.get(ip_key)
                    is_main = (resource is main)
                    if ip_candidate and (actual_proto not in proto_cdn_ip or is_main):
                        proto_cdn_ip[actual_proto] = ip_candidate

                struct_domains[domain] = {
                    "cdn_ip": cdn_ip,
                    "protos_seen": protos_seen,
                    "proto_cdn_ip": proto_cdn_ip,
                }

    print(
        f"  {len(struct_domains)} structurally {family}-only domain(s) found",
        file=sys.stderr,
    )
    return struct_domains


# ---------------------------------------------------------------------------
# Global CDN ranking + fixed colors (shared across the table and all 3
# protocol bubble plots, cfr. question 3)
# ---------------------------------------------------------------------------

def rank_cdns(ds_domains, struct_v4only, struct_v6only, asn_reader, top_n):
    """Global CDN ranking by total domain count across all 3 buckets.
    Protocol-independent by construction (a domain's CDN doesn't depend
    on which protocol a given resource happened to use), so this ranking
    -- and the color assigned to each entry -- can be reused everywhere."""
    cdn_cache = {}
    counts = defaultdict(int)
    for entry in ds_domains.values():
        counts[cdn_for_ip(asn_reader, entry["cdn_ip"], cdn_cache)] += 1
    for entry in struct_v4only.values():
        counts[cdn_for_ip(asn_reader, entry["cdn_ip"], cdn_cache)] += 1
    for entry in struct_v6only.values():
        counts[cdn_for_ip(asn_reader, entry["cdn_ip"], cdn_cache)] += 1
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    return [cdn for cdn, _ in ranked[:top_n]], len(ranked)


def build_cdn_colors(top_cdns):
    """Fixed CDN -> color mapping, reused for the table (informationally)
    and for every protocol's bubble plot, so the same CDN always gets the
    same color and 'Other' always means the same set of CDNs."""
    cmap = plt.get_cmap("tab10") if len(top_cdns) <= 10 else plt.get_cmap("tab20")
    colors = {cdn: cmap(i % cmap.N) for i, cdn in enumerate(top_cdns)}
    colors["Other"] = (0.55, 0.55, 0.55, 1.0)  # fixed neutral grey, never collides with tab10/tab20
    return colors


# ---------------------------------------------------------------------------
# Output 1: CDN distribution table, one per actual protocol
# ---------------------------------------------------------------------------

def build_cdn_table_for_protocol(ds_domains, struct_v4only, struct_v6only, asn_reader, top_cdns, actual_proto):
    """Returns rows: (cdn_name, ipv4_only_pct, dual_stack_pct, ipv6_only_pct,
    ipv4_only_n, dual_stack_n, ipv6_only_n) for the fixed top_cdns list
    (in that order), plus a trailing 'Other' row folding in everything
    else, if any -- all scoped to actual_proto: a domain contributes to
    this table only if it actually used actual_proto (dual-stack domains:
    at least one resource of that protocol connected over v4 and/or v6;
    structural domains: at least one resource of that protocol at all),
    and its CDN is resolved from that protocol's representative IP, not
    the domain's overall main-page IP -- so this can legitimately differ
    from the HTTP1/HTTP2/QUIC tables for the same CDN."""
    cdn_cache = {}
    counts = defaultdict(lambda: {"ipv4_only": 0, "dual_stack": 0, "ipv6_only": 0})

    for entry in ds_domains.values():
        bucket = domain_bucket_for_protocol(entry["urls"], actual_proto)
        if bucket is None:
            continue  # domain never used this protocol (or never connected either family for it)
        cdn = cdn_for_ip(asn_reader, entry["proto_cdn_ip"].get(actual_proto), cdn_cache)
        counts[cdn][bucket] += 1

    for struct_domains, bucket in ((struct_v4only, "ipv4_only"), (struct_v6only, "ipv6_only")):
        for entry in struct_domains.values():
            if actual_proto not in entry["protos_seen"]:
                continue
            cdn = cdn_for_ip(asn_reader, entry["proto_cdn_ip"].get(actual_proto), cdn_cache)
            counts[cdn][bucket] += 1

    col_totals = {
        b: sum(c[b] for c in counts.values())
        for b in ("ipv4_only", "dual_stack", "ipv6_only")
    }

    def pct_row(cdn, c):
        return (
            cdn,
            100.0 * c["ipv4_only"] / col_totals["ipv4_only"] if col_totals["ipv4_only"] else 0.0,
            100.0 * c["dual_stack"] / col_totals["dual_stack"] if col_totals["dual_stack"] else 0.0,
            100.0 * c["ipv6_only"] / col_totals["ipv6_only"] if col_totals["ipv6_only"] else 0.0,
            c["ipv4_only"], c["dual_stack"], c["ipv6_only"],
        )

    top_set = set(top_cdns)
    rows = [pct_row(cdn, counts[cdn]) for cdn in top_cdns if cdn in counts]

    other = {"ipv4_only": 0, "dual_stack": 0, "ipv6_only": 0}
    has_other = False
    for cdn, c in counts.items():
        if cdn not in top_set:
            has_other = True
            for b in other:
                other[b] += c[b]
    if has_other:
        rows.append(pct_row("Other", other))

    return rows


def write_cdn_table_csv(rows, output_path):
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "CDN",
            "IPv4-only %", "Dual-stack %", "IPv6-only %",
            "IPv4-only n", "Dual-stack n", "IPv6-only n",
        ])
        for cdn, p4, pds, p6, n4, nds, n6 in rows:
            writer.writerow([cdn, f"{p4:.1f}", f"{pds:.1f}", f"{p6:.1f}", n4, nds, n6])
    print(f"Wrote CDN table -> {output_path}", file=sys.stderr)


def print_cdn_table(rows, actual_proto):
    print(f"\nCDN distribution ({actual_proto}):", file=sys.stderr)
    header = f"{'CDN':<28}{'IPv4-only':>12}{'Dual-stack':>12}{'IPv6-only':>12}"
    print(header, file=sys.stderr)
    print("-" * len(header), file=sys.stderr)
    for cdn, p4, pds, p6, *_ in rows:
        print(f"{cdn:<28}{p4:>11.1f}%{pds:>11.1f}%{p6:>11.1f}%", file=sys.stderr)


# ---------------------------------------------------------------------------
# Output 2: delta-hop / delta-speed per CDN, per actual protocol.
# Real, unpaired, dual-stack-only measurements -- see module docstring.
# ---------------------------------------------------------------------------

def build_family_records(ds_domains, asn_reader, actual_proto):
    """One (domain, url, cdn, family, hop, speed) record per REAL
    (actually-connected) measurement for actual_proto, family in
    {'v4','v6'} being whichever family won Happy Eyeballs for that
    specific resource. CDN is resolved from the IP that resource actually
    reached -- never a forced/fallback IP. No cross-family pairing is
    attempted; that happens (as an aggregate, not a per-resource join) in
    aggregate_family_deltas below.

    A record is skipped entirely when both hop and speed are missing."""
    cdn_cache = {}
    records = []
    n_hop_usable = 0
    n_speed_usable = 0
    n_dropped_both_missing = 0

    for domain, entry in ds_domains.items():
        for url, protos in entry["urls"].items():
            sides = protos.get(actual_proto)
            if sides is None:
                continue  # this URL didn't use actual_proto
            for family in ("v4", "v6"):
                side = sides[family]
                if side is None:
                    continue
                hop, speed, ip = side
                if hop is None and not speed:
                    n_dropped_both_missing += 1
                    continue
                if hop is not None:
                    n_hop_usable += 1
                if speed:
                    n_speed_usable += 1
                cdn = cdn_for_ip(asn_reader, ip, cdn_cache)
                records.append((domain, url, cdn, family, hop, speed))

    print(
        f"{len(records)} real per-resource measurement(s) kept for {actual_proto} "
        f"({n_hop_usable} with a usable hop count, {n_speed_usable} with a usable speed; "
        f"{n_dropped_both_missing} record(s) dropped entirely for having neither)",
        file=sys.stderr,
    )
    return records


def write_family_records_csv(records, output_path):
    """hop and/or speed can be blank on a given row if missing from the source."""
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Domain", "URL", "CDN", "Family", "Hop count", "Speed (kB/s)"])
        for domain, url, cdn, family, hop, speed in records:
            writer.writerow([
                domain, url, cdn, family,
                hop if hop is not None else "",
                f"{speed:.3f}" if speed else "",
            ])
    print(f"Wrote raw per-resource family observations -> {output_path}", file=sys.stderr)


def _bootstrap_delta(rng, v4_vals, v6_vals, n_bootstrap, log_ratio):
    """Resample v4_vals and v6_vals independently (they are NOT paired)
    n_bootstrap times, compute the statistic (median diff, or log of
    median ratio) each time, and return (point_estimate, iqr_lo, iqr_hi)
    where the IQR is taken over the bootstrap distribution of the
    statistic itself -- the unpaired equivalent of an error bar."""
    v4 = np.asarray(v4_vals, dtype=float)
    v6 = np.asarray(v6_vals, dtype=float)
    idx4 = rng.integers(0, len(v4), size=(n_bootstrap, len(v4)))
    idx6 = rng.integers(0, len(v6), size=(n_bootstrap, len(v6)))
    med4 = np.median(v4[idx4], axis=1)
    med6 = np.median(v6[idx6], axis=1)
    if log_ratio:
        boot = np.log(med6 / med4)
        point = math.log(float(np.median(v6)) / float(np.median(v4)))
    else:
        boot = med6 - med4
        point = float(np.median(v6) - np.median(v4))
    lo, hi = np.percentile(boot, [25, 75])
    return point, float(lo), float(hi)


def aggregate_family_deltas(records, top_cdns, n_bootstrap=300, seed=0):
    """Returns rows in top_cdns order (plus a trailing 'Other'):
    (cdn, n, n_v4, n_v6, v6_win_rate,
     med_delta_hop, hop_lo, hop_hi,
     med_delta_logspeed, speed_lo, speed_hi).
    med_delta_hop = median(hop_v6) - median(hop_v4) (unpaired groups);
    hop_lo/hi and speed_lo/hi are bootstrap IQRs of that statistic."""
    by_cdn = defaultdict(lambda: {"v4_hop": [], "v6_hop": [], "v4_speed": [], "v6_speed": []})
    for domain, url, cdn, family, hop, speed in records:
        if hop is not None:
            by_cdn[cdn][f"{family}_hop"].append(hop)
        if speed:
            by_cdn[cdn][f"{family}_speed"].append(speed)

    rng = np.random.default_rng(seed)

    def make_row(cdn, vals):
        v4h, v6h, v4s, v6s = vals["v4_hop"], vals["v6_hop"], vals["v4_speed"], vals["v6_speed"]
        if not v4h or not v6h or not v4s or not v6s:
            return None
        mh, hlo, hhi = _bootstrap_delta(rng, v4h, v6h, n_bootstrap, log_ratio=False)
        ms, slo, shi = _bootstrap_delta(rng, v4s, v6s, n_bootstrap, log_ratio=True)
        n_v4, n_v6 = len(v4h), len(v6h)
        return (cdn, n_v4 + n_v6, n_v4, n_v6, n_v6 / (n_v4 + n_v6),
                mh, hlo, hhi, ms, slo, shi)

    rows = []
    for cdn in top_cdns:
        if cdn in by_cdn:
            row = make_row(cdn, by_cdn[cdn])
            if row is not None:
                rows.append(row)

    top_set = set(top_cdns)
    other_vals = {"v4_hop": [], "v6_hop": [], "v4_speed": [], "v6_speed": []}
    for cdn, vals in by_cdn.items():
        if cdn not in top_set:
            for k in other_vals:
                other_vals[k].extend(vals[k])
    other_row = make_row("Other", other_vals)
    if other_row is not None:
        rows.append(other_row)

    return rows


def write_delta_summary_csv(rows, output_path):
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "CDN", "n", "n_v4", "n_v6", "IPv6 win rate",
            "Median delta hop (v6-v4)", "Delta hop boot. IQR lo", "Delta hop boot. IQR hi",
            "Median delta log-speed (v6 vs v4)", "Delta log-speed boot. IQR lo", "Delta log-speed boot. IQR hi",
        ])
        for cdn, n, n4, n6, wr, mh, hlo, hhi, ms, slo, shi in rows:
            writer.writerow([cdn, n, n4, n6, f"{wr:.3f}",
                              f"{mh:.3f}", f"{hlo:.3f}", f"{hhi:.3f}",
                              f"{ms:.3f}", f"{slo:.3f}", f"{shi:.3f}"])
    print(f"Wrote per-CDN delta summary -> {output_path}", file=sys.stderr)


def plot_delta_bubbles(rows, output_dir, proto, cdn_colors):
    """Scatter: x = median(hop_v6) - median(hop_v4), y = log(median(speed_v6)
    / median(speed_v4)), unpaired groups, error bars = bootstrap IQR of
    each statistic, bubble area ~ combined sample size. Bottom-left
    quadrant (shorter AND slower over IPv6) is the counter-intuitive one
    from the email. Colors come from the shared, global cdn_colors map so
    the same CDN keeps the same color across all 3 protocol plots."""
    if not rows:
        print("No delta records to plot.", file=sys.stderr)
        return None

    fig, ax = plt.subplots(figsize=(13, 10))
    max_n = max(r[1] for r in rows)

    # Hop counts are integers, so multiple CDNs can share the same Δhop.
    # Spread them with a small horizontal jitter (sorted by y) so they don't stack.
    x_groups = defaultdict(list)
    for i, row in enumerate(rows):
        x_groups[round(row[5], 1)].append(i)
    x_offsets = [0.0] * len(rows)
    jitter_step = 0.3
    for group in x_groups.values():
        if len(group) > 1:
            by_y = sorted(group, key=lambda idx: rows[idx][8])
            start = -(len(by_y) - 1) * jitter_step / 2
            for j, idx in enumerate(by_y):
                x_offsets[idx] = start + j * jitter_step

    for i, (cdn, n, n4, n6, wr, mh, hlo, hhi, ms, slo, shi) in enumerate(rows):
        color = cdn_colors.get(cdn, (0.55, 0.55, 0.55, 1.0))
        size = 200 + 1800 * (n / max_n)
        xp = mh + x_offsets[i]
        ax.errorbar(
            xp, ms,
            xerr=[[mh - hlo], [hhi - mh]],
            yerr=[[ms - slo], [shi - ms]],
            fmt="none", ecolor="black", elinewidth=2, capsize=3, zorder=1,
        )
        ax.scatter(xp, ms, s=size, color=color, edgecolor="black", linewidth=0.7,
                   alpha=0.85, zorder=2, label=f"{cdn} (n={n}, v6 win rate={wr:.0%})")

    ax.axhline(0, color="grey", linestyle="--", linewidth=1)
    ax.axvline(0, color="grey", linestyle="--", linewidth=1)
    ax.margins(x=0.12, y=0.15)

    ax.set_xlabel("Delta hop count: median(Hop_v6) - median(Hop_v4)\n"
                   "negative = IPv6 topologically shorter (unpaired groups)")
    ax.set_ylabel("Delta log-speed: log(median(speed_v6) / median(speed_v4))\n"
                   "negative = IPv6 slower")
    # ax.set_title(f"Per-CDN delta hop vs. delta download speed, IPv6 vs IPv4 ({proto})\n"
    #              "real dual-stack measurements only, bubble size ~ sample size, error bars = bootstrap IQR")
    legend = ax.legend(
        loc="upper left", bbox_to_anchor=(1.02, 1.0), fontsize=10, frameon=False,
        labelspacing=1.3,
        handletextpad=0.8,
    )
    handles = getattr(legend, "legend_handles", None) or legend.legendHandles
    for handle in handles:
        handle.set_sizes([60])

    fig.tight_layout()
    out_path = os.path.join(output_dir, f"cdn_delta_hop_speed_{proto}.png")
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# Input file discovery
# ---------------------------------------------------------------------------

def find_files(input_dir, reachability_class):
    pattern = "*" + FILE_SUFFIXES[reachability_class]
    matched = sorted(glob.glob(os.path.join(input_dir, pattern)))
    if not matched:
        print(f"Warning: no files matched pattern '{pattern}'", file=sys.stderr)
    return matched


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir", required=True,
        help="Directory containing the *_dual_stack_*.json, "
        "*_ipv4_only_*.json and *_ipv6_only_*.json files.",
    )
    ap.add_argument("--output-dir", required=True, help="Directory for output")
    ap.add_argument(
        "--asn-db", default=None,
        help="Path to a MaxMind GeoLite2-ASN.mmdb file.",
    )
    ap.add_argument(
        "--top-n-cdns", type=int, default=10,
        help="Number of individual CDN rows/bubbles to keep (default 10)",
    )
    ap.add_argument(
        "--n-bootstrap", type=int, default=300,
        help="Bootstrap resamples used for the delta-plot error bars (default 300)",
    )
    ap.add_argument("--seed", type=int, default=0, help="Bootstrap RNG seed (default 0)")
    ap.add_argument(
        "--chunk-size", type=int, default=20000,
        help="Domains between progress prints (default 20000)",
    )
    ap.add_argument("--progress", action="store_true", help="Print periodic progress to stderr")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    asn_reader = open_asn_db(args.asn_db)

    ds_files = find_files(args.input_dir, "dual_stack")
    v4_files = find_files(args.input_dir, "ipv4_only")
    v6_files = find_files(args.input_dir, "ipv6_only")

    if not ds_files:
        print("No dual-stack file(s) found, stopping.", file=sys.stderr)
        return

    tracker = TimingIssueTracker("cdn_analysis")
    ds_domains = load_dual_stack_pass(ds_files, args.progress, args.chunk_size, tracker)

    struct_v4only = {}
    if v4_files:
        struct_v4only = find_structural_single_family_domains(
            v4_files, "v4", ds_domains, args.progress, args.chunk_size)
    else:
        print("No ipv4_only file(s): structural IPv4-only domains missing from the table.",
              file=sys.stderr)

    struct_v6only = {}
    if v6_files:
        struct_v6only = find_structural_single_family_domains(
            v6_files, "v6", ds_domains, args.progress, args.chunk_size)
    else:
        print("No ipv6_only file(s): structural IPv6-only domains missing from the table.",
              file=sys.stderr)

    # --- Global CDN ranking + colors, shared by the table and all 3 plots ---
    top_cdns, total_cdns = rank_cdns(ds_domains, struct_v4only, struct_v6only, asn_reader, args.top_n_cdns)
    n_other_cdns = total_cdns - len(top_cdns)
    other_summary = (
        f"Total unique CDNs observed: {total_cdns}\n"
        f"Top CDNs shown individually: {len(top_cdns)}\n"
        f"CDNs merged into 'Other': {n_other_cdns}\n"
    )
    print(other_summary, file=sys.stderr)
    other_summary_path = os.path.join(args.output_dir, "cdn_other_count.txt")
    with open(other_summary_path, "w", encoding="utf-8") as _f:
        _f.write(other_summary)
    print(f"Wrote CDN Other count -> {other_summary_path}", file=sys.stderr)
    cdn_colors = build_cdn_colors(top_cdns)

    # --- Output 1 + 2: CDN distribution table AND delta hop / delta speed,
    # both per actual protocol ---
    for proto in ACTUAL_PROTOCOLS:
        print(f"\n=== Protocol variant: {proto} ===", file=sys.stderr)
        proto_lower = proto.lower()

        table_rows = build_cdn_table_for_protocol(
            ds_domains, struct_v4only, struct_v6only, asn_reader, top_cdns, proto)
        print_cdn_table(table_rows, proto)
        write_cdn_table_csv(table_rows, os.path.join(args.output_dir, f"cdn_table_{proto_lower}.csv"))

        records = build_family_records(ds_domains, asn_reader, proto)
        if not records:
            print("No real dual-stack measurements found, skipping delta plot.", file=sys.stderr)
            continue

        write_family_records_csv(
            records, os.path.join(args.output_dir, f"cdn_family_records_{proto_lower}.csv"))
        delta_rows = aggregate_family_deltas(records, top_cdns, args.n_bootstrap, args.seed)
        write_delta_summary_csv(
            delta_rows, os.path.join(args.output_dir, f"cdn_delta_summary_{proto_lower}.csv"))
        out_path = plot_delta_bubbles(delta_rows, args.output_dir, proto, cdn_colors)
        if out_path:
            print(f"Delta plot saved to {out_path}", file=sys.stderr)

    print()
    tracker.write_report(args.output_dir)


if __name__ == "__main__":
    main()