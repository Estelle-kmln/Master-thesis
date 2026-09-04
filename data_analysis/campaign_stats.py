#!/usr/bin/env python3
"""
campaign_stats.py — Aggregate Netquartz campaign output into the numbers
needed for the "Campaign Statistics" section of the thesis (Tables:
scale, outcomes, data volume).

WHY STREAMING
-------------
Per-condition JSON files can be multi-gigabyte (~2 GB), and you have up to
12 conditions x 10 VMs = up to 120 of them. Loading each with json.load()
would blow past the 15 GiB RAM available on a t3.xlarge. This script uses
`ijson` to stream the top-level {domain: record} object one domain at a
time, so peak memory stays roughly constant regardless of file size
(the only thing that grows with dataset size is the set of unique IPs /
traceroute subnets / domain names, which is small compared to raw JSON).

USAGE
-----
    pip install ijson --break-system-packages   # once, if not already installed

    python campaign_stats.py --input-dir /path/to/all/vm/outputs \
        [--total-input-domains 676157] \
        [--v4-prefix 24] [--v6-prefix 48] \
        [--json-report campaign_stats.json] \
        [--tex-out campaign_stats_filled.tex]

The script recursively finds every *.json file under --input-dir (however
you've organised the 10 VMs' outputs — flat folder, one subfolder per VM,
one subfolder per location, doesn't matter), and does not rely on
filenames: it reads `network_mode` / `protocol_mode` straight out of each
domain record, so it's robust to whatever naming convention each VM used.

WHAT IT COMPUTES
-----------------
1. Scale table:
   - domains successfully measured (>=1 condition with status==200)
   - total (domain, condition) pairs with status==200
   - total sub-resources collected
   - unique server IPs contacted (from resources[].connected_ip)
   - scamper traceroutes performed, deduplicated by subnet (see below)

2. Outcome distribution table:
   - counts of domain-level `status` in {200, -1, -7, -9, -10}
   - "n/a" QUIC-gated exclusions: see ASSUMPTIONS below — this is the one
     number that can't be read off a single field, it's inferred.

3. Data volume table:
   - raw file size per (network_mode, protocol_mode) condition, summed
     across every VM file that reports that condition (a proxy for what
     the size will be once you merge the 10 VMs into 12 final files —
     merging won't change this materially since per-domain JSON payload
     dominates over the fixed top-level braces/commas overhead)
   - total uncompressed size across all 12 conditions
   - compressed size: NOT computed (the script doesn't touch your
     archives) — pass --archive-path to a .tar.gz/.zip if you want that
     row filled in automatically.

ASSUMPTIONS YOU SHOULD VERIFY
------------------------------
- QUIC-requiring protocol modes are auto-detected by name: any
  protocol_mode containing "quic" but NOT containing "no_quic"
  (e.g. matches "http3_quic", would NOT match "http2_no_quic"). If your
  actual protocol_mode strings don't follow that convention, pass
  --quic-modes explicitly (comma-separated) to override the heuristic.
- A domain is counted as "QUIC-gated" for a given network_mode if it is
  present (any status) in at least one NON-quic protocol file for that
  network_mode, but absent entirely from a quic protocol file for that
  same network_mode. Domains absent from ALL 4 protocol files for a
  network_mode (i.e. unreachable in that mode, per your probe-and-skip
  logic) are NOT counted here — they're a different exclusion reason and
  aren't part of the outcome table's status breakdown.
- Traceroute dedup key: connected_ip masked to a /24 (IPv4) or /48 (IPv6)
  network, following the description "/24-deduplicated" in your table.
  Adjust --v4-prefix / --v6-prefix if your scamper_cache.py used a
  different mask (e.g. bare /64 for v6).
- "Unique server IPs contacted" and traceroute dedup are both computed
  from resources[].connected_ip. A resource only contributes a traceroute
  if resources[].Scamper_traceroute_path is present and non-empty.
"""

import argparse
import gzip
import ipaddress
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

try:
    import ijson
except ImportError:
    print("ERROR: this script needs `ijson` for streaming large files.\n"
          "Install it with: pip install ijson --break-system-packages",
          file=sys.stderr)
    sys.exit(1)


KNOWN_STATUS_CODES = {200, -1, -2, -3, -7, -9, -10}


def iter_domain_records(filepath):
    """Stream (domain, record_dict) pairs from a netquartz per-condition
    JSON file without loading the whole file into memory."""
    open_fn = gzip.open if filepath.suffix == ".gz" else open
    mode = "rb"
    with open_fn(filepath, mode) as f:
        for domain, record in ijson.kvitems(f, ""):
            yield domain, record


def mask_ip(ip_str, v4_prefix, v6_prefix):
    """Return the network string for an IP, masked to the configured
    prefix length, for traceroute deduplication. Returns None on
    unparseable input."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except (ValueError, TypeError):
        return None
    if ip.version == 4:
        net = ipaddress.ip_network(f"{ip}/{v4_prefix}", strict=False)
    else:
        net = ipaddress.ip_network(f"{ip}/{v6_prefix}", strict=False)
    return str(net)


def find_json_files(input_dirs):
    input_files = []
    for input_dir in input_dirs:
        input_files.extend(sorted(Path(input_dir).rglob("*.json")) + sorted(Path(input_dir).rglob("*.json.gz")))
    return sorted(input_files)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input-dirs", required=True, help="Comma-separated list of folders to scan recursively for *.json / *.json.gz condition files (any layout: flat, per-VM subfolders, per-location subfolders, ...). E.g. --input-dirs vm1,vm2,vm3 or --input-dirs /data/vm1,/data/vm2")
    ap.add_argument("--total-input-domains", type=int, default=676157, help="Denominator for the 'max attempts' figure (default: 676157)")
    ap.add_argument("--num-conditions", type=int, default=12, help="Number of network_mode x protocol_mode conditions (default: 12)")
    ap.add_argument("--v4-prefix", type=int, default=24, help="IPv4 prefix length for traceroute dedup (default: 24)")
    ap.add_argument("--v6-prefix", type=int, default=48, help="IPv6 prefix length for traceroute dedup (default: 48)")
    ap.add_argument("--quic-modes", default=None, help="Comma-separated list of protocol_mode values that require QUIC/Alt-Svc h3. If omitted, auto-detected via name heuristic (contains 'quic', not 'no_quic').")
    ap.add_argument("--archive-path", default=None, help="Path to your final compressed archive (.tar.gz/.zip/...) to report its size in the data-volume table")
    ap.add_argument("--json-report", default="campaign_stats.json", help="Where to write the full machine-readable summary")
    ap.add_argument("--tex-out", default="campaign_stats_filled.tex", help="Where to write the LaTeX tables with [TODO]s filled in")
    ap.add_argument("--progress-every", type=int, default=200000, help="Print a progress line every N domain records processed")
    args = ap.parse_args()

    input_dirs = [d.strip() for d in args.input_dirs.split(",") if d.strip()]
    for d in input_dirs:
        if not Path(d).is_dir():
            print(f"ERROR: not a directory: {d}", file=sys.stderr)
            sys.exit(1)
    files = find_json_files(input_dirs)
    if not files:
        print(f"No .json/.json.gz files found under {input_dirs}", file=sys.stderr)
        sys.exit(1)
    print(f"Found {len(files)} JSON file(s) across {len(input_dirs)} input dir(s): {input_dirs}\n")

    # ---- accumulators -----------------------------------------------
    status_counts = Counter()                 # domain-level status -> count of (domain,condition) pairs
    unexpected_status_examples = defaultdict(list)
    domains_measured_ok = set()                # domains with status==200 in >=1 condition, anywhere
    total_pairs_200 = 0
    total_subresources = 0
    unique_ips = set()
    traceroute_subnets = set()

    # presence[domain][network_mode] = set of protocol_modes seen (any status)
    presence = defaultdict(lambda: defaultdict(set))

    protocol_modes_seen = set()
    network_modes_seen = set()

    # bytes per (network_mode, protocol_mode), summed across all files reporting that condition
    bytes_per_condition = defaultdict(int)
    # which (network_mode, protocol_mode) each *file* corresponds to (peeked from first record)
    file_condition = {}

    n_records_total = 0

    for fi, fp in enumerate(files, 1):
        size = fp.stat().st_size
        print(f"[{fi}/{len(files)}] {fp}  ({size/1e9:.3f} GB)")
        this_file_netmode = None
        this_file_protomode = None
        n_in_file = 0

        for domain, record in iter_domain_records(fp):
            n_in_file += 1
            n_records_total += 1
            if args.progress_every and n_records_total % args.progress_every == 0:
                print(f"    ... {n_records_total:,} domain records processed so far")

            status = record.get("status")
            netmode = record.get("network_mode")
            protomode = record.get("protocol_mode")

            if this_file_netmode is None and netmode is not None:
                this_file_netmode = netmode
                this_file_protomode = protomode
                network_modes_seen.add(netmode)
                protocol_modes_seen.add(protomode)

            if netmode is not None:
                presence[domain][netmode].add(protomode)

            if status in KNOWN_STATUS_CODES:
                status_counts[status] += 1
            else:
                status_counts["other"] += 1
                unexpected_status_examples[status].append((str(fp), domain))

            if status == 200:
                domains_measured_ok.add(domain)
                total_pairs_200 += 1

            resources = record.get("resources")
            if resources:
                total_subresources += len(resources)
                for res in resources:
                    ip = res.get("connected_ip")
                    if ip:
                        unique_ips.add(ip)
                    if res.get("Scamper_traceroute_path"):
                        key = mask_ip(ip, args.v4_prefix, args.v6_prefix) if ip else None
                        if key:
                            traceroute_subnets.add(key)

        bytes_per_condition[(this_file_netmode, this_file_protomode)] += size
        file_condition[str(fp)] = (this_file_netmode, this_file_protomode)
        print(f"    -> {n_in_file:,} domain records | network_mode={this_file_netmode} protocol_mode={this_file_protomode}")

    print(f"\nTotal domain records processed across all files: {n_records_total:,}\n")

    # ---- QUIC-gated exclusion inference -------------------------------
    if args.quic_modes:
        quic_modes = set(m.strip() for m in args.quic_modes.split(","))
    else:
        quic_modes = {m for m in protocol_modes_seen
                      if m and "quic" in m.lower() and "no_quic" not in m.lower()}
    non_quic_modes = protocol_modes_seen - quic_modes

    print(f"Network modes seen:  {sorted(network_modes_seen)}")
    print(f"Protocol modes seen: {sorted(protocol_modes_seen)}")
    print(f"  -> classified as QUIC-requiring:     {sorted(quic_modes)}")
    print(f"  -> classified as non-QUIC:           {sorted(non_quic_modes)}\n")

    na_quic_gated = 0
    for domain, netmodes in presence.items():
        for netmode, protos_seen in netmodes.items():
            reachable = bool(protos_seen & non_quic_modes)
            if reachable:
                missing_quic = quic_modes - protos_seen
                na_quic_gated += len(missing_quic)

    # ---- report ---------------------------------------------------------
    total_uncompressed_bytes = sum(bytes_per_condition.values())
    archive_bytes = None
    if args.archive_path and os.path.exists(args.archive_path):
        archive_bytes = os.path.getsize(args.archive_path)

    summary = {
        "input_dirs": input_dirs,
        "num_files": len(files),
        "num_domain_records_total": n_records_total,
        "scale": {
            "input_domains": args.total_input_domains,
            "max_attempts": args.total_input_domains * args.num_conditions,
            "domains_measured_ok": len(domains_measured_ok),
            "total_pairs_status_200": total_pairs_200,
            "total_subresources": total_subresources,
            "unique_server_ips": len(unique_ips),
            "scamper_traceroutes_deduped": len(traceroute_subnets),
        },
        "outcomes": {
            "200": status_counts.get(200, 0),
            "-1": status_counts.get(-1, 0),
            "-7": status_counts.get(-7, 0),
            "-9": status_counts.get(-9, 0),
            "-10": status_counts.get(-10, 0),
            "na_quic_gated": na_quic_gated,
            "other_unexpected": status_counts.get("other", 0),
        },
        "unexpected_status_examples": {str(k): v for k, v in unexpected_status_examples.items()},
        "data_volume": {
            f"{nm}/{pm}": {"bytes": b, "GB": round(b / 1e9, 3)}
            for (nm, pm), b in sorted(bytes_per_condition.items(), key=lambda x: str(x[0]))
        },
        "total_uncompressed_GB": round(total_uncompressed_bytes / 1e9, 3),
        "archive_bytes": archive_bytes,
        "archive_GB": round(archive_bytes / 1e9, 3) if archive_bytes else None,
        "quic_modes_detected": sorted(quic_modes),
        "non_quic_modes_detected": sorted(non_quic_modes),
        "network_modes_detected": sorted(network_modes_seen),
        "traceroute_dedup_v4_prefix": args.v4_prefix,
        "traceroute_dedup_v6_prefix": args.v6_prefix,
    }

    with open(args.json_report, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"Wrote machine-readable summary -> {args.json_report}")

    if status_counts.get("other", 0):
        print(f"\nWARNING: {status_counts['other']} record(s) had an unrecognised status code. "
              f"Examples (status -> [(file, domain), ...]): {dict(list(unexpected_status_examples.items())[:5])}")

    # ---- filled-in LaTeX ---------------------------------------------
    n_bytes_per_condition_pairs = sorted(bytes_per_condition.items(), key=lambda x: str(x[0]))
    size_lines = "\n".join(
        f"% {nm}/{pm}: {b/1e9:.2f} GB" for (nm, pm), b in n_bytes_per_condition_pairs
    )
    archive_row = f"{archive_bytes/1e9:.2f}" if archive_bytes else "[TODO -- pass --archive-path]"

    tex = f"""%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
\\section{{Campaign Statistics}}\\label{{sec:campaign_stats}}
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
\\subsection{{Scale}}
Table~\\ref{{tab:scale}} summarises the scope of the data collection. The maximum number of measurement attempts is bounded by {args.total_input_domains:,} domains $\\times$ {args.num_conditions} conditions = \\textbf{{{args.total_input_domains * args.num_conditions:,} attempts}}. The actual number is lower because QUIC conditions are excluded for domains without \\texttt{{Alt-Svc: h3}} support, and some domains are unreachable in specific network modes.
\\begin{{table}}[H]
\\centering
\\begin{{tabular}}{{p{{7.5cm}}rl}}
\\hline
\\textbf{{Metric}} & \\textbf{{Value}} & \\textbf{{Notes}} \\\\
\\hline
Input domains (after deduplication) & {args.total_input_domains:,} & from CrUX top-1\\,M \\\\
Batches executed & 68 & 10,000 domains each \\\\
Maximum (domain, condition) pairs & {args.total_input_domains * args.num_conditions:,} & ${args.total_input_domains:,} \\times {args.num_conditions}$ \\\\
Domains successfully measured ($\\geq$1 condition) & \\textbf{{{len(domains_measured_ok):,}}} & status = 200 \\\\
Total (domain, condition) pairs with status 200 & \\textbf{{{total_pairs_200:,}}} & \\\\
Total sub-resources collected & \\textbf{{{total_subresources:,}}} & across all conditions \\\\
Unique server IPs contacted & \\textbf{{{len(unique_ips):,}}} & from \\texttt{{connected\\_ip}} field \\\\
Scamper traceroutes performed & \\textbf{{{len(traceroute_subnets):,}}} & /{args.v4_prefix}-deduplicated \\\\
\\hline
\\end{{tabular}}
\\caption{{Campaign scale summary.}}
\\label{{tab:scale}}
\\end{{table}}
\\subsection{{Outcome Distribution}}
Not every measurement attempt yields usable data. Table~\\ref{{tab:outcomes}} breaks down the outcomes by status code, aggregated across all (domain, condition) pairs.
\\begin{{table}}[H]
\\centering
\\begin{{tabular}}{{clr}}
\\hline
\\textbf{{Code}} & \\textbf{{Meaning}} & \\textbf{{Count}} \\\\
\\hline
200    & Successful page load with resources collected & \\textbf{{{status_counts.get(200,0):,}}} \\\\
$-$1   & Page load timeout ($>$15 s) & \\textbf{{{status_counts.get(-1,0):,}}} \\\\
$-$7   & Playwright browser error (non-network) & \\textbf{{{status_counts.get(-7,0):,}}} \\\\
$-$9   & Anti-bot challenge detected (Status-200 trap) & \\textbf{{{status_counts.get(-9,0):,}}} \\\\
$-$10  & Total per-domain timeout exceeded (120 s) & \\textbf{{{status_counts.get(-10,0):,}}} \\\\
(n/a)  & QUIC-gated exclusion (no \\texttt{{Alt-Svc: h3}}) & \\textbf{{{na_quic_gated:,}}} \\\\
\\hline
\\end{{tabular}}
\\caption{{Distribution of measurement outcomes by status code across all conditions.}}
\\label{{tab:outcomes}}
\\end{{table}}
\\subsection{{Final Dataset Volume}}
\\begin{{table}}[H]
\\centering
\\begin{{tabular}}{{ll}}
\\hline
\\textbf{{Item}} & \\textbf{{Size}} \\\\
\\hline
Number of per-condition JSON output files & {args.num_conditions} \\\\
Size per file (uncompressed) & \\textbf{{see per-condition breakdown below, avg {total_uncompressed_bytes/max(len(bytes_per_condition),1)/1e9:.2f}}} GB \\\\
Total uncompressed dataset & \\textbf{{{total_uncompressed_bytes/1e9:.2f}}} GB \\\\
Total compressed archive & \\textbf{{{archive_row}}} GB \\\\
\\hline
\\end{{tabular}}
\\caption{{Final dataset size.}}
\\label{{tab:data_volume}}
\\end{{table}}
% Per-condition size breakdown (for your own reference / to sanity-check the average above):
{size_lines}
Each of the twelve per-condition JSON files maps domain names to their measurement records in the format described in Section~\\ref{{sec:output_format}} of Chapter~\\ref{{tool}}. The full structure of a measurement record --- including all per-resource fields --- is documented in Appendix~\\ref{{appendix:json}}.
"""
    with open(args.tex_out, "w") as f:
        f.write(tex)
    print(f"Wrote filled-in LaTeX -> {args.tex_out}")

    print("\n=== QUICK SUMMARY ===")
    print(f"Domains measured OK (>=1 condition): {len(domains_measured_ok):,}")
    print(f"(domain,condition) pairs @ status 200: {total_pairs_200:,}")
    print(f"Sub-resources collected: {total_subresources:,}")
    print(f"Unique server IPs: {len(unique_ips):,}")
    print(f"Traceroutes (/{args.v4_prefix} v4, /{args.v6_prefix} v6 deduped): {len(traceroute_subnets):,}")
    print(f"Status -1/-7/-9/-10: {status_counts.get(-1,0):,} / {status_counts.get(-7,0):,} / {status_counts.get(-9,0):,} / {status_counts.get(-10,0):,}")
    print(f"QUIC-gated (n/a): {na_quic_gated:,}")
    print(f"Total uncompressed size: {total_uncompressed_bytes/1e9:.2f} GB")


if __name__ == "__main__":
    main()