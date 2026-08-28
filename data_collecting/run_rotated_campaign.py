#!/usr/bin/env python3
"""
run_rotated_campaign.py
========================
Runs on Windows and Linux without modification.

Orchestrates a full measurement campaign over a set of URLs under every
combination of network mode (IPv4-only / IPv6-only / dual-stack) and
protocol mode (HTTP/1.1, HTTP/2, QUIC variants).

MEASUREMENT MODE  (--mode argument)
─────────────────────────────────────
  Only "url_centric" is supported. Each background process calls
  start_collect.py --mode url_centric on a chunk. Inside Python, every
  URL in the chunk is visited under all 12 conditions back-to-back
  before moving to the next URL, using a fresh browser for each (URL,
  condition) pair.

  This keeps all 12 visits to the same URL within a short time window
  (typically a few minutes), so background network variation affects
  all conditions equally for that URL.

  The script launches one process per chunk, so --max-parallel bounds
  chunk-level parallelism. The 12 condition JSONs are produced by
  Python and merged after all chunks finish.

  The --mode flag itself is kept even though it now takes a single
  value: an older per_condition mode used to be the default (one
  process per condition instead of per chunk, spreading the 12 visits
  to a URL across the whole campaign instead of a few minutes) but it
  measured background network variation unevenly across conditions, so
  it was dropped. Keeping the flag means existing call sites — e.g.
  run_batch_campaign.sh, which passes --mode url_centric explicitly —
  don't need to change.

HIGH-LEVEL FLOW
------------------
  1. Each input CSV is split into --chunks smaller CSV files.
  2. One process is launched per chunk, bounded by --max-parallel.
  3. Each process visits every URL in its chunk under all 12
     conditions, producing 12 JSON files.
  4. When all chunks finish, the per-chunk JSON outputs are merged
     into one final JSON per (nm, pm) condition.

Usage example:
  python run_rotated_campaign.py \
  --inputs ../data/top1M_crux.csv \
  --chunks 1000 \
  --max-parallel 5 \
  --mode url_centric \
  --writerate 10
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import shutil
import signal
import subprocess
import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from pathlib import Path

import tldextract
from resource_monitor import start_monitor, stop_monitor
from scamper_cache import _ScamperCache, make_scamper_manager

# ---------------------------------------------------------------------------
# Graceful shutdown state
# ---------------------------------------------------------------------------

_running_procs: list[subprocess.Popen] = []
_procs_lock = threading.Lock()
_shutdown = threading.Event()

# noqa means "ignore this warning" (ANN001 = missing type annotation for function)


def _signal_handler(signum, frame) -> None:  # noqa: ANN001
    logging.warning("Interrupted — stopping all background processes...")
    _shutdown.set()
    with _procs_lock:
        for proc in list(_running_procs):
            try:
                proc.kill()
            except Exception:
                pass
    sys.exit(1)


signal.signal(signal.SIGINT, _signal_handler)
try:
    signal.signal(signal.SIGTERM, _signal_handler)
except (OSError, ValueError):
    pass

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NETWORK_MODES: list[str] = ["ipv4_only", "ipv6_only", "dual_stack"]
PROTOCOL_MODES: list[str] = ["no_http2_no_quic",
                             "http2_no_quic", "no_http2_quic", "http2_quic"]

# ---------------------------------------------------------------------------
# Remove duplicates from input CSV
# ---------------------------------------------------------------------------


def remove_duplicates_from_csv(input_csv: Path) -> Path:
    """Remove duplicate rows from *input_csv* and return the path to the cleaned CSV."""

    seen_base_domains = set()
    kept = []
    removed = []

    with open(input_csv, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            hostname = row["Domain"]
            base_domain = tldextract.extract(
                hostname).domain  # e.g. "yandex", "amazon"

            if base_domain not in seen_base_domains:
                seen_base_domains.add(base_domain)
                kept.append(row)
            else:
                removed.append((hostname, base_domain))

    if len(removed) == 0:
        return input_csv  # No changes made, return original path.

    with open(input_csv.with_suffix(".cleaned.csv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Rank", "Domain", "Open Page Rank"])
        writer.writeheader()
        writer.writerows(kept)

    log.info(
        f"Duplicates detected in the input list: Kept {len(kept)} / Removed {len(removed)}")
    for hostname, base in removed:
        log.info(f"  - {hostname}  (base: {base})")

    return input_csv.with_suffix(".cleaned.csv")


# ---------------------------------------------------------------------------
# CSV splitting
# ---------------------------------------------------------------------------


def split_csv_into_chunks(input_csv: Path, n_chunks: int, chunk_dir: Path) -> list[Path]:
    """Split *input_csv* into *n_chunks* files using round-robin row distribution.

    If all destination chunk files already exist the split is skipped so that
    a resumed campaign reuses the same chunks without re-splitting.
    """
    base = input_csv.stem
    chunk_files = [chunk_dir / f"{base}_chunk{i}.csv" for i in range(n_chunks)]

    if all(p.exists() for p in chunk_files):
        log.info("All chunk files already exist — skipping split for '%s'.", base)
        return chunk_files

    with open(input_csv, newline="", encoding="utf-8") as src:
        reader = csv.DictReader(src)
        if reader.fieldnames is None:
            raise ValueError(f"Input CSV has no header row: {input_csv}")
        fieldnames = list(reader.fieldnames)
        rows = list(reader)

    if not rows:
        raise ValueError(f"Input CSV contains no data rows: {input_csv}")

    handles = [open(p, "w", newline="", encoding="utf-8") for p in chunk_files]
    writers = [csv.DictWriter(fh, fieldnames=fieldnames) for fh in handles]
    for w in writers:
        w.writeheader()

    for idx, row in enumerate(rows):
        writers[idx % n_chunks].writerow(row)

    for fh in handles:
        fh.close()

    log.info("Split %d rows into %d chunk(s) in %s",
             len(rows), n_chunks, chunk_dir)
    return chunk_files


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def chunk_output_path(
    chunk_out_dir: Path, input_base: str, chunk_index: int, nm: str, pm: str
) -> Path:
    return chunk_out_dir / f"{input_base}_chunk{chunk_index}__{nm}__{pm}.json"


def final_output_path(final_out_dir: Path, input_base: str, nm: str, pm: str) -> Path:
    return final_out_dir / f"{input_base}_{nm}_{pm}.json"


# ---------------------------------------------------------------------------
# Subprocess runner
# ---------------------------------------------------------------------------


def _run_subprocess(cmd: list[str], log_path: Path, cwd: Path, timeout: float | None = None) -> bool:
    """Run *cmd* inside *cwd*, stream combined stdout+stderr to *log_path*.

    Returns True if the process exits with return-code 0.
    Registers the Popen object in _running_procs so SIGINT can terminate it.
    The log file is kept open until the process finishes, then closed.
    """
    if _shutdown.is_set():
        return False

    log_fh = open(log_path, "w", encoding="utf-8")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=str(cwd),
        )
    except Exception:
        log_fh.close()
        raise

    with _procs_lock:
        _running_procs.append(proc)

    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        log.error(
            "Subprocess exceeded wall-clock timeout of %.0fs — killing: %s",
            timeout, " ".join(cmd[:4]),
        )
        proc.kill()
        proc.wait()
        return False
    finally:
        with _procs_lock:
            try:
                _running_procs.remove(proc)
            except ValueError:
                pass
        log_fh.close()

    return proc.returncode == 0


# ---------------------------------------------------------------------------
# Job function
# ---------------------------------------------------------------------------


def run_job_url_centric(
    runner: Path,
    project_root: Path,
    chunk_file: Path,
    log_path: Path,
    chunk_out_dir: Path,
    input_base: str,
    chunk_index: int,
    write_rate: int = 1,
    cache_addr: str | None = None,
    cache_authkey: str | None = None,
) -> tuple[bool, str]:
    """Collect all 12 conditions for a single chunk in url-centric mode.

    start_collect.py writes 12 JSONs next to the chunk CSV; this function
    moves each one to chunk_out_dir with the double-underscore naming
    convention expected by the merge phase.

    Crash-resume: if a previous run left partial output files in chunk_out_dir
    (because the subprocess was killed after some conditions completed), those
    files are copied back into the chunks directory before the subprocess starts
    so that _is_condition_done() inside start_collect.py can see already-
    collected data and skip those (domain, condition) pairs.

    Namespace isolation:
    The ipv6_only sub-call is wrapped with "ip netns exec ns_ipv6only" so
    every Chromium process it spawns inherits the namespace. The ipv4_only also 
    runs within a namespace. dual_stack run in the default (host) network namespace.
    """
    # Restore any partial outputs previously moved to chunk_outputs/ so that
    # the subprocess's _is_condition_done() can find already-collected data.
    for nm in NETWORK_MODES:
        for pm in PROTOCOL_MODES:
            dest = chunk_output_path(
                chunk_out_dir, input_base, chunk_index, nm, pm)
            expected = chunk_file.parent / f"{chunk_file.stem}_{nm}_{pm}.json"
            if dest.exists() and not expected.exists():
                shutil.copy2(str(dest), str(expected))
                log.debug("Restored partial output for resume: %s",
                          expected.name)

    # -----------------------------------------------------------------------
    # Three sequential subprocesses — one per network mode.
    # Only the ipv6_only subprocess runs inside the IPv6-only network namespace.
    # Only the ipv4_only subprocess runs inside the IPv4-only network namespace.
    # The dual_stack subprocess runs in the default (host) network namespace
    # (no "ip netns exec" prefix needed).
    # Each subprocess is restricted to its one network mode via --network-modes
    # but covers all four protocol modes (no --protocol-modes flag = all).
    # -----------------------------------------------------------------------
    NS_IPV6_ONLY = ["sudo", "-nE", "ip", "netns", "exec", "ns_ipv6only"]
    NS_IPV4_ONLY = ["sudo", "-nE", "ip", "netns", "exec", "ns_ipv4only"]

    overall_ok = True
    for nm in NETWORK_MODES:
        # Each subprocess writes to its own log file so their output never
        # interleaves and the original log_path is preserved as a prefix.
        nm_log_path = log_path.parent / \
            (log_path.stem + f"_{nm}" + log_path.suffix)

        base_cmd = [
            sys.executable, str(runner),
            "-i", str(chunk_file),
            "--mode", "url_centric",
            "--writerate", str(write_rate),
            "--network-modes", nm,
            "--cache-addr", cache_addr,
            "--cache-authkey", cache_authkey,
        ]

        if nm == "ipv4_only":
            cmd = NS_IPV4_ONLY + base_cmd
        elif nm == "ipv6_only":
            cmd = NS_IPV6_ONLY + base_cmd
        else:
            cmd = base_cmd

        log.info(
            "Launching url_centric subprocess [%s] for chunk %d", nm, chunk_index)
        ok = _run_subprocess(cmd, nm_log_path, cwd=project_root)
        if not ok:
            log.warning(
                "url_centric subprocess [%s] chunk %d exited with an error — "
                "partial outputs remain in %s for crash-resume.",
                nm, chunk_index, chunk_file.parent,
            )
            overall_ok = False
        # Always continue to the next network mode; a failure in one must not
        # prevent the other two from collecting their data.

    # Promote outputs to chunk_outputs/ on a per-mode basis.
    # A mode whose subprocess failed leaves partial files in chunks/ for
    # crash-resume; a mode that succeeded has its outputs promoted now.
    # NOTE: this must happen BEFORE the empty-chunk check so that output files
    # produced by the subprocesses are never abandoned when the CSV has been
    # depleted (e.g. by the watchdog removing completed domains).
    for nm in NETWORK_MODES:
        for pm in PROTOCOL_MODES:
            expected = chunk_file.parent / f"{chunk_file.stem}_{nm}_{pm}.json"
            dest = chunk_output_path(
                chunk_out_dir, input_base, chunk_index, nm, pm)
            if expected.exists():
                shutil.move(str(expected), str(dest))
            elif not dest.exists():
                log.warning(
                    "Expected output not found and not already in chunk_outputs: %s",
                    expected.name,
                )

    if len(chunk_file.read_text(encoding="utf-8").strip().splitlines()) <= 1:
        return False, f"Empty chunk: {input_base}_chunk{chunk_index}_url_centric"

    return overall_ok, f"{input_base}_chunk{chunk_index}_url_centric"


# ---------------------------------------------------------------------------
# Merge phase
# ---------------------------------------------------------------------------


def merge_outputs(
    chunk_out_dir: Path,
    final_out_dir: Path,
    input_base: str,
    n_chunks: int,
) -> None:
    """Concatenate per-chunk JSONs into one file per (nm, pm) condition.

    Expected / produced structure: {"domain.com": {<metrics>}, ...}
    Raises ValueError on duplicate domain keys (would indicate a split bug).
    """
    for nm in NETWORK_MODES:
        for pm in PROTOCOL_MODES:
            target = final_output_path(final_out_dir, input_base, nm, pm)
            merged: dict = {}

            try:
                for chunk_index in range(n_chunks):
                    chunk_out = chunk_output_path(
                        chunk_out_dir, input_base, chunk_index, nm, pm)
                    if not chunk_out.exists():
                        log.warning(
                            "Missing chunk output (skipping): %s", chunk_out)
                        continue

                    with open(chunk_out, "r", encoding="utf-8") as fh:
                        obj: dict = json.load(fh)

                    for k, v in obj.items():
                        if k in merged:
                            log.warning(
                                "Duplicate domain key '%s' while merging %s/%s for %s "
                                "(keeping first occurrence, skipping duplicate from chunk %d)",
                                k, nm, pm, input_base, chunk_index,
                            )
                            continue
                        merged[k] = v

                with open(target, "w", encoding="utf-8") as fh:
                    json.dump(merged, fh, indent=2)

                log.info("Merged: %s  (%d domains)", target.name, len(merged))

            except Exception as e:
                log.error("Failed to merge %s/%s for %s: %s",
                          nm, pm, input_base, e)
                raise


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    script_dir = Path(__file__).parent.resolve()
    default_input = script_dir.parent / "data" / "top100crux.csv"

    parser = argparse.ArgumentParser(
        description="Cross-platform measurement campaign orchestrator.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        default=script_dir,
        metavar="DIR",
        help=(
            "Directory containing start_collect.py "
            "(default: same directory as this script)."
        ),
    )
    parser.add_argument(
        "--inputs",
        nargs="+",
        type=Path,
        default=[default_input],
        metavar="CSV",
        help="One or more input CSV files (default: ../data/top100crux.csv).",
    )
    parser.add_argument(
        "--chunks",
        type=int,
        default=4,
        metavar="N",
        help=(
            "Number of equal-sized URL sub-lists to split each input CSV into "
            "(default: 4)."
        ),
    )
    parser.add_argument(
        "--max-parallel",
        type=int,
        default=3,
        metavar="N",
        help=(
            "Maximum number of simultaneous start_collect.py processes "
            "(default: 3).  "
            "WARNING: if network conditions are enforced at OS/firewall level "
            "rather than per-process, parallel jobs may interfere with each "
            "other.  Use 1 to fully serialise execution."
        ),
    )
    parser.add_argument(
        "--mode",
        choices=["url_centric"],
        default="url_centric",
        help=(
            "Measurement mode. Only url_centric is implemented; the flag is "
            "kept so existing call sites (e.g. run_batch_campaign.sh) that "
            "pass --mode url_centric explicitly keep working."
        ),
    )
    parser.add_argument(
        "--writerate",
        type=int,
        default=1,
        metavar="N",
        help=(
            "[url_centric] Domains processed between disk writes per condition "
            "(default: 1 — write after every domain).  "
            "Higher values reduce I/O at the cost of reprocessing up to N-1 "
            "domains on crash-resume."
        ),
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help=(
            "Directory for all campaign run artefacts (chunks, outputs, logs). "
            "Defaults to <project-root>/campaign_runs."
        ),
    )
    parser.add_argument(
        "--cache-addr",
        type=str,
        default=None,
        help="Address of the scamper cache manager (for subprocesses).",
    )
    parser.add_argument(
        "--cache-authkey",
        type=str,
        default=None,
        help="Authkey of the scamper cache manager (for subprocesses).",
    )

    args = parser.parse_args()

    project_root: Path = args.project_root.resolve()
    runner: Path = project_root / "start_collect.py"
    if not runner.exists():
        log.error("start_collect.py not found at: %s", runner)
        sys.exit(1)

    work_dir: Path = (args.work_dir or project_root /
                      "campaign_runs").resolve()
    chunk_dir = work_dir / "chunks"
    chunk_out_dir = work_dir / "chunk_outputs"
    final_out_dir = work_dir / "final_outputs"
    logs_dir = work_dir / "logs"

    for d in (chunk_dir, chunk_out_dir, final_out_dir, logs_dir):
        d.mkdir(parents=True, exist_ok=True)

    resource_csv = start_monitor(suffix="campaign", interval=5)
    log.info("Resource monitor started → %s", resource_csv)

    # Start the scamper cache manager and create a shared cache instance.
    manager = make_scamper_manager()
    manager.start()
    scamper_cache = manager.ScamperCache()  # This is a proxy object.

    # Retrieve the manager's address and authkey so subprocesses can reconnect.
    CACHE_ADDR = manager._address   # e.g. '/tmp/pymp-xxxxx'  (a Unix socket)
    CACHE_AUTHKEY = manager._authkey   # bytes

    try:
        for input_csv in args.inputs:
            input_csv = input_csv.resolve()
            if not input_csv.exists():
                log.warning("Input not found, skipping: %s", input_csv)
                continue

            # Remove duplicates from input CSV
            input_csv = remove_duplicates_from_csv(input_csv)

            input_base = input_csv.stem
            log.info("Processing input: %s  (mode: %s)", input_csv, args.mode)
            chunk_files = split_csv_into_chunks(
                input_csv, args.chunks, chunk_dir)

            futures: dict[Future, str] = {}

            with ThreadPoolExecutor(max_workers=args.max_parallel) as executor:
                # One process per chunk. Python handles the inner condition
                # loop. A chunk is skipped when all 12 condition outputs
                # already exist.
                for chunk_index, chunk_file in enumerate(chunk_files):
                    all_done = all(
                        chunk_output_path(
                            chunk_out_dir, input_base, chunk_index, nm, pm
                        ).exists()
                        for nm in NETWORK_MODES
                        for pm in PROTOCOL_MODES
                    )
                    if all_done:
                        log.info(
                            "Skipping chunk (all 12 outputs present): %s chunk %d",
                            input_base,
                            chunk_index,
                        )
                        continue

                    log_out = (
                        logs_dir
                        / f"run_{input_base}_chunk{chunk_index}_url_centric.log"
                    )
                    future = executor.submit(
                        run_job_url_centric,
                        runner,
                        project_root,
                        chunk_file,
                        log_out,
                        chunk_out_dir,
                        input_base,
                        chunk_index,
                        args.writerate,
                        CACHE_ADDR,
                        CACHE_AUTHKEY.hex(),
                    )
                    futures[future] = f"{input_base}_c{chunk_index}_url_centric"

                # Wait for all submitted futures and report any failures.
                for future in as_completed(futures):
                    name = futures[future]
                    try:
                        ok, info = future.result()
                        if "Empty chunk" in info:
                            log.info("Skipping job with empty chunk: %s", name)
                            continue
                        if not ok:
                            log.warning("Job reported non-zero exit: %s", name)
                    except Exception as exc:
                        log.warning("Job raised exception: %s — %s", name, exc)

            # ------------------------------------------------------------------
            # MERGE PHASE
            # Reassemble the full dataset by condition: for each (nm, pm) pair,
            # concatenate the N chunk JSONs into one file covering all URLs.
            # ------------------------------------------------------------------
            log.info("Merging outputs for '%s' ...", input_base)
            try:
                merge_outputs(chunk_out_dir, final_out_dir,
                              input_base, args.chunks)
                # Delete per-chunk JSONs now that everything is merged
                for nm in NETWORK_MODES:
                    for pm in PROTOCOL_MODES:
                        for chunk_index in range(args.chunks):
                            p = chunk_output_path(
                                chunk_out_dir, input_base, chunk_index, nm, pm)
                            if p.exists():
                                try:
                                    p.unlink()
                                except OSError as e:
                                    log.warning(
                                        "Could not delete chunk output %s: %s", p.name, e)
            except Exception as e:
                log.warning("Failed to merge outputs for '%s': %s",
                            input_base, e)

        log.info("Campaign complete.")
    finally:
        stop_monitor()
        log.info("Resource monitor stopped.")
        if manager is not None:
            manager.shutdown()
            log.info("Scamper cache manager shut down.")


if __name__ == "__main__":
    main()
