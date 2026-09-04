#!/usr/bin/env python
"""
Build a domain-count summary table:
  rows    = network mode  (dual_stack, ipv4_only, ipv6_only)
  columns = effective protocol observed (HTTP1, HTTP2, QUIC)

For dual_stack: only domains with at least one countable IPv4-only resource
AND at least one countable IPv6-only resource are kept (same "real dual-stack"
filter as plot_speed_vs_size.py / plot_deg_dual.py).  A "countable" resource
is one where exactly one of status_v4Sess / status_v6Sess == 200, i.e. an
unambiguous Happy-Eyeballs outcome.  Domains where every resource went
entirely over IPv4 or entirely over IPv6 are excluded -- they carry no
IPv4-vs-IPv6 signal.

A domain-file pair is classified as:
  QUIC   if any of its resources has using_quic == True
  HTTP2  elif any resource has http_version in ("h2", "h2c")
  HTTP1  otherwise

Each (domain, file) pair is counted independently: a domain tested under
four different protocol files for the same mode can appear in multiple
columns if the observed protocol differed.

Outputs (written to --output-dir):
  domain_count_table.csv   machine-readable, one row per network mode + totals
  domain_count_table.txt   human-readable version of the same table
The table is also printed to stdout.
"""

import argparse
import csv
import glob
import os
import sys

import ijson

MODES = ["dual_stack", "ipv4_only", "ipv6_only"]
PROTOCOLS = ["http2_no_quic", "http2_quic", "no_http2_no_quic", "no_http2_quic"]
COLUMNS = ["HTTP1", "HTTP2", "QUIC"]


# ---------------------------------------------------------------------------
# Helpers (same logic as plot_speed_vs_size.py so results are consistent)
# ---------------------------------------------------------------------------

def _resolve_ip_version(resource):
    """
    Return 'ipv4', 'ipv6', or None.
    Only unambiguous outcomes count: exactly one of status_v4Sess / status_v6Sess
    equals 200.
    """
    v4_ok = resource.get("status_v4Sess") == 200
    v6_ok = resource.get("status_v6Sess") == 200
    if v4_ok and not v6_ok:
        return "ipv4"
    if v6_ok and not v4_ok:
        return "ipv6"
    return None


def _is_real_dual_stack(resources):
    """
    True only when the domain has at least one countable IPv4-only resource
    AND at least one countable IPv6-only resource -- i.e. genuine evidence of
    Happy-Eyeballs racing.
    """
    has_v4 = any(_resolve_ip_version(r) == "ipv4" for r in resources)
    has_v6 = any(_resolve_ip_version(r) == "ipv6" for r in resources)
    return has_v4 and has_v6


def classify_resource_protocol(resource):
    """
    Classify a single resource by the actual network protocol it used.
    Precedence: QUIC > HTTP2 > HTTP1.
    Returns 'QUIC', 'HTTP2', 'HTTP1', or None if unknown.
    """
    if resource.get("using_quic") or resource.get("http_version") == "h3":
        return "QUIC"
    if resource.get("http2_used") or resource.get("http_version") in ("h2", "h2c"):
        return "HTTP2"
    if resource.get("http1_used") or resource.get("http_version") in ("h1", "http/1.1", "http/1.0"):
        return "HTTP1"
    return None


def classify_domain_protocol(resources):
    """
    Classify a domain-file pair by the actual network protocol observed
    across ALL of its resources (this is the "actual protocol" the table's
    columns refer to -- see module docstring).
    Precedence: QUIC if any resource used QUIC; else HTTP2 if any resource
    used HTTP2; else HTTP1 if any resource used HTTP1. Returns None if no
    resource's protocol could be determined at all.
    """
    per_resource = [classify_resource_protocol(r) for r in resources]
    if "QUIC" in per_resource:
        return "QUIC"
    if "HTTP2" in per_resource:
        return "HTTP2"
    if "HTTP1" in per_resource:
        return "HTTP1"
    return None


# ---------------------------------------------------------------------------
# Core counting
# ---------------------------------------------------------------------------

def find_input_files(input_dir, mode, protocol):
    pattern = f"*{mode}_{protocol}.json"
    matched = sorted(glob.glob(os.path.join(input_dir, pattern)))
    if not matched:
        print(f"Warning: no files matched '{pattern}'", file=sys.stderr)
    return matched


def count_domains(input_dir):
    """
    Return a nested dict: counts[mode][column] = domain count.
    Iterates over all 12 (mode x protocol) file combinations.
    """
    counts = {mode: {col: 0 for col in COLUMNS} for mode in MODES}
    skipped_ds = 0     # dual_stack domains filtered out (not real dual-stack)
    mismatched_mode = 0  # domains whose own network_mode disagrees with the file's mode
    # (mode, domain, protocol) -> True, to avoid double-counting a domain within
    # the same network mode + protocol combo (e.g. if it were split across
    # multiple shard files). Mode MUST be part of the key: the same domain
    # legitimately appears under all three modes, and those are independent
    # measurements, not duplicates of each other.
    seen = {}

    for mode in MODES:
        for protocol in PROTOCOLS:
            files = find_input_files(input_dir, mode, protocol)
            for filepath in files:
                print(f"  Reading {filepath} ...", file=sys.stderr)
                n_total = 0
                with open(filepath, "rb") as f:
                    for domain, info in ijson.kvitems(f, "", use_float=True):
                        n_total += 1

                        # Sanity check: the file name says `mode`, but trust
                        # (and verify) the per-domain network_mode field too.
                        actual_mode = info.get("network_mode")
                        if actual_mode != mode:
                            mismatched_mode += 1
                            print(
                                f"    WARNING: {filepath}: domain '{domain}' has "
                                f"network_mode={actual_mode!r}, expected {mode!r} "
                                f"from filename -- skipping",
                                file=sys.stderr,
                            )
                            continue

                        resources = info.get("resources") or []
                        if mode == "dual_stack":
                            if not _is_real_dual_stack(resources):
                                skipped_ds += 1
                                continue
                        col = classify_domain_protocol(resources)
                        if col is None:
                            continue
                        key = (mode, domain, protocol)
                        if key in seen:
                            continue
                        seen[key] = True
                        counts[mode][col] += 1
                print(
                    f"    {mode}/{protocol}: {n_total} domains read",
                    file=sys.stderr,
                )

    print(
        f"\nDual-stack domains excluded (not real dual-stack): {skipped_ds:,}",
        file=sys.stderr,
    )
    if mismatched_mode:
        print(
            f"Domains excluded for network_mode mismatch with filename: {mismatched_mode:,}",
            file=sys.stderr,
        )
    return counts


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_table(counts):
    """Return a list of text lines forming a human-readable table."""
    col_w = 12
    label_w = 16
    header = (
        f"{'':>{label_w}} | {'HTTP1':>{col_w}} | {'HTTP2':>{col_w}} "
        f"| {'QUIC':>{col_w}} | {'TOTAL':>{col_w}}"
    )
    sep = "-" * len(header)
    lines = [sep, header, sep]
    for mode in MODES:
        row = counts[mode]
        total = sum(row.values())
        lines.append(
            f"{mode:>{label_w}} | {row['HTTP1']:>{col_w},} | {row['HTTP2']:>{col_w},} "
            f"| {row['QUIC']:>{col_w},} | {total:>{col_w},}"
        )
    lines.append(sep)
    col_totals = {col: sum(counts[m][col] for m in MODES) for col in COLUMNS}
    grand = sum(col_totals.values())
    lines.append(
        f"{'TOTAL':>{label_w}} | {col_totals['HTTP1']:>{col_w},} | {col_totals['HTTP2']:>{col_w},} "
        f"| {col_totals['QUIC']:>{col_w},} | {grand:>{col_w},}"
    )
    lines.append(sep)
    return lines


def write_csv(counts, csv_path):
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Network Mode", "HTTP1", "HTTP2", "QUIC", "Total"])
        for mode in MODES:
            row = counts[mode]
            writer.writerow([mode, row["HTTP1"], row["HTTP2"], row["QUIC"], sum(row.values())])
        col_totals = {col: sum(counts[m][col] for m in MODES) for col in COLUMNS}
        writer.writerow(
            ["TOTAL", col_totals["HTTP1"], col_totals["HTTP2"], col_totals["QUIC"],
             sum(col_totals.values())]
        )
    print(f"CSV written to {csv_path}", file=sys.stderr)


def write_txt(lines, txt_path):
    with open(txt_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Table written to {txt_path}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--input-dir", required=True,
        help=(
            "Directory containing the 12 JSON files "
            "(*_dual_stack_*.json, *_ipv4_only_*.json, *_ipv6_only_*.json "
            "for each of the 4 protocol modes)"
        ),
    )
    ap.add_argument(
        "--output-dir", default=None,
        help="Directory for output files (default: same as --input-dir)",
    )
    args = ap.parse_args()

    output_dir = args.output_dir or args.input_dir
    os.makedirs(output_dir, exist_ok=True)

    print("Counting domains across all 12 files ...\n", file=sys.stderr)
    counts = count_domains(args.input_dir)

    lines = format_table(counts)
    print("\n" + "\n".join(lines))

    write_csv(counts, os.path.join(output_dir, "domain_count_table.csv"))
    write_txt(lines, os.path.join(output_dir, "domain_count_table.txt"))


if __name__ == "__main__":
    main()