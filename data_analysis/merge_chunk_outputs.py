#!/usr/bin/env python3
"""
merge_chunk_outputs.py
=======================
Standalone merge tool for an in-progress (or interrupted) campaign_runs/
directory.  Mirrors the merge logic in run_rotated_campaign.py's
merge_outputs(), but works directly on whatever is currently present in
chunk_outputs/ — no need to wait for the campaign to finish.

Per-chunk files are named (produced by run_rotated_campaign.py):

    <input_base>_chunk<N>__<network_mode>__<protocol_mode>.json

This script groups all files by (input_base, network_mode, protocol_mode),
concatenates their {"domain": {...}, ...} dicts into one JSON per group, and
writes the result to --final-outputs-dir as:

    <input_base>_<network_mode>_<protocol_mode>.json

(same naming convention as run_rotated_campaign.py's final_output_path).

By default, the original per-chunk files are DELETED once their merged
output has been written successfully, so chunk_outputs/ ends up containing
only the small number of merged files (12 per input_base, instead of
N_chunks x 12). Use --dry-run to preview without writing or deleting
anything, or --keep-chunks to merge but keep the originals.

Usage:
  python3 merge_chunk_outputs.py
  python3 merge_chunk_outputs.py --chunk-outputs-dir campaign_runs/chunk_outputs
  python3 merge_chunk_outputs.py --dry-run
  python3 merge_chunk_outputs.py --keep-chunks
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from collections import defaultdict
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# Matches "<prefix>__<nm>__<pm>.json" where prefix ends in "_chunk<N>".
_CHUNK_SUFFIX_RE = re.compile(r"^(?P<prefix>.+)_chunk(?P<idx>\d+)$")


def discover_groups(chunk_out_dir: Path) -> dict[tuple[str, str, str], list[Path]]:
    """Group every chunk_outputs/*.json file by (input_base, nm, pm).

    Files that don't match the expected naming convention are skipped with
    a warning (they are left untouched either way).
    """
    groups: dict[tuple[str, str, str], list[Path]] = defaultdict(list)

    for path in sorted(chunk_out_dir.glob("*.json")):
        stem = path.stem  # filename without ".json"
        parts = stem.split("__")
        if len(parts) != 3:
            log.warning("Skipping file with unexpected name (no '__nm__pm' pattern): %s", path.name)
            continue

        prefix, nm, pm = parts
        m = _CHUNK_SUFFIX_RE.match(prefix)
        if not m:
            log.warning("Skipping file with unexpected name (no '_chunkN' suffix): %s", path.name)
            continue

        input_base = m.group("prefix")
        groups[(input_base, nm, pm)].append(path)

    return groups


def merge_group(paths: list[Path]) -> dict:
    """Merge a list of per-chunk JSON files ({"domain": {...}}) into one dict.

    Duplicate domain keys across chunks are logged and the first occurrence
    is kept (matches run_rotated_campaign.py's merge_outputs() behaviour).
    """
    merged: dict = {}
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                obj: dict = json.load(fh)
        except Exception as e:
            log.error("Failed to read %s — skipping this chunk: %s", path.name, e)
            continue

        for k, v in obj.items():
            if k in merged:
                log.warning(
                    "Duplicate domain key '%s' found in %s (keeping first occurrence)",
                    k, path.name,
                )
                continue
            merged[k] = v

    return merged


def main() -> None:
    script_dir = Path(__file__).parent.resolve()

    parser = argparse.ArgumentParser(
        description="Merge partial chunk_outputs/ JSONs into 12 per-condition files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--chunk-outputs-dir",
        type=Path,
        default=script_dir / "campaign_runs" / "chunk_outputs",
        metavar="DIR",
        help="Directory containing the per-chunk JSONs (default: ./campaign_runs/chunk_outputs).",
    )
    parser.add_argument(
        "--final-outputs-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help=(
            "Directory to write merged JSONs into "
            "(default: <chunk-outputs-dir>/../final_outputs)."
        ),
    )
    parser.add_argument(
        "--keep-chunks",
        action="store_true",
        help="Do not delete the original per-chunk files after merging.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be merged/deleted without writing or deleting anything.",
    )
    args = parser.parse_args()

    chunk_out_dir: Path = args.chunk_outputs_dir.resolve()
    if not chunk_out_dir.is_dir():
        log.error("chunk-outputs-dir does not exist or is not a directory: %s", chunk_out_dir)
        sys.exit(1)

    final_out_dir: Path = (
        args.final_outputs_dir.resolve()
        if args.final_outputs_dir
        else (chunk_out_dir.parent / "final_outputs")
    )

    groups = discover_groups(chunk_out_dir)
    if not groups:
        log.warning("No matching chunk output files found in %s — nothing to do.", chunk_out_dir)
        return

    log.info(
        "Found %d group(s) (input_base x network_mode x protocol_mode) across %d file(s).",
        len(groups), sum(len(v) for v in groups.values()),
    )

    if not args.dry_run:
        final_out_dir.mkdir(parents=True, exist_ok=True)

    total_domains = 0
    for (input_base, nm, pm), paths in sorted(groups.items()):
        target = final_out_dir / f"{input_base}_{nm}_{pm}.json"
        log.info(
            "Merging %-4d chunk file(s) → %s",
            len(paths), target.relative_to(final_out_dir.parent) if not args.dry_run else target.name,
        )

        if args.dry_run:
            merged = merge_group(paths)
            log.info("  [dry-run] would write %d domain(s) to %s", len(merged), target.name)
            continue

        merged = merge_group(paths)

        # If a merged file already exists from a previous run of this script,
        # merge into it too (keeps first occurrence, doesn't overwrite silently).
        if target.exists():
            try:
                with open(target, "r", encoding="utf-8") as fh:
                    existing = json.load(fh)
                for k, v in merged.items():
                    existing.setdefault(k, v)
                merged = existing
            except Exception as e:
                log.warning("Could not read existing target %s (overwriting): %s", target.name, e)

        with open(target, "w", encoding="utf-8") as fh:
            json.dump(merged, fh, indent=2)

        total_domains += len(merged)
        log.info("  Wrote %d domain(s) → %s", len(merged), target.name)

        if not args.keep_chunks:
            for p in paths:
                try:
                    p.unlink()
                except OSError as e:
                    log.warning("Could not delete chunk file %s: %s", p.name, e)

    if args.dry_run:
        log.info("Dry-run complete — no files were written or deleted.")
    else:
        log.info(
            "Done. %d merged file(s) written to %s (%d total domain entries).",
            len(groups), final_out_dir, total_domains,
        )
        if not args.keep_chunks:
            log.info("Original per-chunk files were deleted from %s.", chunk_out_dir)


if __name__ == "__main__":
    main()
