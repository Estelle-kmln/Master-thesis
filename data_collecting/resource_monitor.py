"""
resource_monitor.py
===================
Background system-resource monitor for Netquartz measurement campaigns.

Periodically samples OS metrics and appends them to a dedicated CSV log
file so you can correlate resource pressure with measurement artefacts
after a long run.

Metrics recorded
----------------
  timestamp               ISO-8601 wall-clock time of the sample
  cpu_percent             System-wide CPU utilisation (all cores, %)
  cpu_per_core            Per-core utilisation list, e.g. "[12.5, 8.0, ...]"
  ram_used_mb             Physical RAM currently in use (MiB)
  ram_available_mb        Physical RAM still available to processes (MiB)
  ram_percent             RAM utilisation (%)
  swap_used_mb            Swap / page-file used (MiB)
  swap_percent            Swap utilisation (%)
  net_bytes_sent_per_s    Network bytes sent since last sample (bytes/s)
  net_bytes_recv_per_s    Network bytes received since last sample (bytes/s)
  disk_read_per_s         Disk bytes read since last sample (bytes/s)
  disk_write_per_s        Disk bytes written since last sample (bytes/s)
  active_tcp_connections  Number of ESTABLISHED TCP connections on the host
  child_process_count     Direct children of the current Python process

Why these metrics?
  - CPU / RAM / Swap     → detect browser saturation and memory leaks
                            across hundreds of page-loads
  - Network I/O          → correlate NIC load with measured download times
  - Disk I/O             → Chromium netlogs and JSON outputs can be large;
                            slow writes stall the campaign
  - TCP connections      → detect connection leaks between conditions
  - Child process count  → detect zombie Playwright/Chromium processes

Usage
-----
    from resource_monitor import start_monitor, stop_monitor

    # Start sampling every 5 s; suffix is appended to the CSV filename.
    start_monitor("ipv4_only_http2_quic", interval=5)

    # ... run your campaign ...

    stop_monitor()          # graceful stop; waits for the thread to finish

The CSV is written to the same LOG_DIR as logger_module.py:
    <LOG_DIR>/resource_<YYYY-MM-DD>_<suffix>.csv

If start_monitor() is called while a monitor is already running the old
one is stopped first, so the function is safe to call multiple times.
"""

from __future__ import annotations

import csv
import os
import threading
from datetime import datetime
from pathlib import Path

try:
    import psutil
    _PSUTIL_AVAILABLE = True
except ImportError:
    _PSUTIL_AVAILABLE = False

# Mirror the LOG_DIR used by logger_module so all logs land in the same place.
LOG_DIR = "../logs"

# ---------------------------------------------------------------------------
# Module-level state (one monitor at a time)
# ---------------------------------------------------------------------------

_monitor_thread: threading.Thread | None = None
_stop_event: threading.Event = threading.Event()


# ---------------------------------------------------------------------------
# Internal sampling loop
# ---------------------------------------------------------------------------

def _monitor_loop(csv_path: str, interval: float) -> None:
    """Background thread: sample metrics every *interval* seconds."""
    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)

    # Write header only when creating the file for the first time.
    write_header = not os.path.exists(csv_path)

    fieldnames = [
        "timestamp",
        "cpu_percent",
        "cpu_per_core",
        "ram_used_mb",
        "ram_available_mb",
        "ram_percent",
        "swap_used_mb",
        "swap_percent",
        "net_bytes_sent_per_s",
        "net_bytes_recv_per_s",
        "disk_read_per_s",
        "disk_write_per_s",
        "active_tcp_connections",
        "child_process_count",
    ]

    with open(csv_path, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
            fh.flush()

        # Baseline counters for delta calculations.
        prev_net = psutil.net_io_counters()
        prev_disk = psutil.disk_io_counters()
        prev_time = datetime.now().timestamp()

        # First cpu_percent call primes the internal interval; discard result.
        psutil.cpu_percent(interval=None, percpu=False)
        psutil.cpu_percent(interval=None, percpu=True)

        while not _stop_event.wait(timeout=interval):
            now = datetime.now()
            now_ts = now.timestamp()
            elapsed = now_ts - prev_time or 1.0  # guard against division by zero

            # --- CPU ---
            cpu_total = psutil.cpu_percent(interval=None, percpu=False)
            cpu_cores = psutil.cpu_percent(interval=None, percpu=True)

            # --- RAM ---
            vm = psutil.virtual_memory()
            ram_used_mb = vm.used / 1024 / 1024
            ram_avail_mb = vm.available / 1024 / 1024
            ram_pct = vm.percent

            # --- Swap ---
            sw = psutil.swap_memory()
            swap_used_mb = sw.used / 1024 / 1024
            swap_pct = sw.percent

            # --- Network I/O (delta) ---
            cur_net = psutil.net_io_counters()
            net_sent_ps = (cur_net.bytes_sent - prev_net.bytes_sent) / elapsed
            net_recv_ps = (cur_net.bytes_recv - prev_net.bytes_recv) / elapsed
            prev_net = cur_net

            # --- Disk I/O (delta) ---
            cur_disk = psutil.disk_io_counters()
            if cur_disk and prev_disk:
                disk_read_ps = (cur_disk.read_bytes -
                                prev_disk.read_bytes) / elapsed
                disk_write_ps = (cur_disk.write_bytes -
                                 prev_disk.write_bytes) / elapsed
            else:
                disk_read_ps = disk_write_ps = 0.0
            prev_disk = cur_disk

            # --- TCP connections ---
            try:
                tcp_conns = len([
                    c for c in psutil.net_connections(kind="tcp")
                    if c.status == "ESTABLISHED"
                ])
            except (psutil.AccessDenied, PermissionError):
                tcp_conns = -1  # insufficient privileges

            # --- Child processes ---
            try:
                child_count = len(psutil.Process().children(recursive=True))
            except psutil.NoSuchProcess:
                child_count = 0

            prev_time = now_ts

            row = {
                "timestamp":              now.strftime("%Y-%m-%dT%H:%M:%S"),
                "cpu_percent":            round(cpu_total, 1),
                "cpu_per_core":           str([round(x, 1) for x in cpu_cores]),
                "ram_used_mb":            round(ram_used_mb, 1),
                "ram_available_mb":       round(ram_avail_mb, 1),
                "ram_percent":            round(ram_pct, 1),
                "swap_used_mb":           round(swap_used_mb, 1),
                "swap_percent":           round(swap_pct, 1),
                "net_bytes_sent_per_s":   round(net_sent_ps, 1),
                "net_bytes_recv_per_s":   round(net_recv_ps, 1),
                "disk_read_per_s":        round(disk_read_ps, 1),
                "disk_write_per_s":       round(disk_write_ps, 1),
                "active_tcp_connections": tcp_conns,
                "child_process_count":    child_count,
            }
            writer.writerow(row)
            fh.flush()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def start_monitor(suffix: str = "", interval: float = 5.0) -> str | None:
    """Start the background resource-monitor thread.

    If a monitor is already running it is stopped before the new one starts.

    Args:
        suffix:   Identifier appended to the CSV filename, e.g.
                  ``"ipv4_only_http2_quic"`` or ``"chunk0_url_centric"``.
                  Leave empty for a generic filename.
        interval: Sampling interval in seconds (default: 5).

    Returns:
        Absolute path to the CSV log file, or None if psutil is unavailable.
    """
    if not _PSUTIL_AVAILABLE:
        return None

    # Stop any existing monitor first.
    stop_monitor()

    date_str = datetime.now().strftime("%Y-%m-%d")
    filename = f"resource_{date_str}_{suffix}.csv" if suffix else f"resource_{date_str}.csv"
    csv_path = os.path.join(LOG_DIR, filename)

    global _monitor_thread
    _stop_event.clear()
    _monitor_thread = threading.Thread(
        target=_monitor_loop,
        args=(csv_path, interval),
        name="ResourceMonitor",
        daemon=True,          # thread will not block process exit
    )
    _monitor_thread.start()
    return os.path.abspath(csv_path)


def stop_monitor(timeout: float = 15.0) -> None:
    """Signal the monitor thread to stop and wait for it to finish.

    Args:
        timeout: Maximum seconds to wait for the thread (default: 15).
    """
    global _monitor_thread
    _stop_event.set()
    if _monitor_thread is not None and _monitor_thread.is_alive():
        _monitor_thread.join(timeout=timeout)
    _monitor_thread = None
