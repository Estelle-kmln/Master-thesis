# Enter the Stack: Large-Scale Measures of Dual-Stack Web Delivery in 2026

## Description

This repository contains the data collection component of a master's thesis on a comprehensive analysis of server performance and content delivery mechanisms over IPv4 and IPv6 protocols. It examines the impact of these protocols on server efficiency, focusing on speed, content size, scalability, and reliability — and in particular how much content is delivered over each IP address family.

NetQuartz drives a headless Chromium browser (via Playwright) to load websites under every combination of network mode (IPv4-only, IPv6-only, dual-stack) and protocol mode (HTTP/1.1, HTTP/2, QUIC). Per-resource timing, DNS answers, connected IP addresses, TLS certificates, and ping latency are captured for each visit and saved to JSON.

---

## Campaign architecture

### Measurement conditions (12 total)

Every URL is visited under the full matrix of:

| Network mode | Protocol mode |
|---|---|
| `ipv4_only` | `no_http2_no_quic` |
| `ipv6_only` | `http2_no_quic` |
| `dual_stack` | `no_http2_quic` |
| | `http2_quic` (default) |

IPv4-only and IPv6-only isolation is enforced at OS level using Linux network namespaces (see [Network namespace setup](#network-namespace-setup) below). Chromium's `--disable-http2` / `--disable-quic` flags enforce the protocol constraints.

### URL-centric mode (recommended)

All 12 conditions for a given URL are visited in immediate succession, using a fresh Chromium process for each (URL, condition) pair. This keeps all 12 measurements within a narrow time window (typically a few minutes), making background network variation affect all conditions equally for that URL.

### Campaign scripts

```
run_batch_campaign.sh               # Outer loop: splits a 1 M-row list into 10 K batches
  └─ run_rotated_campaign.py        # Splits each batch into chunks; launches subprocesses
       └─ start_collect.py          # Per-chunk process: url_centric campaign, crash-resume
            └─ netquartz.py         # Core engine: Playwright browser, metrics, JSON output
```

- `parser.py` — Parses Chromium netlogs to recover browser-side DNS answers and QUIC/HTTP version per resource.
- `watchdog.py` — Monitors log files during a long campaign and restarts stuck processes.
- `resource_monitor.py` — Background thread that samples CPU/RAM/network metrics into a CSV during a campaign.
- `scamper_cache.py` — Shared inter-process cache for scamper traceroute results (deduplication across conditions).
- `logger_module.py` — Centralised logging; `configure_logger(suffix)` creates per-(chunk, condition) log files.

---

## Input data

The input is a CSV file with at minimum a `Domain` column (and optionally `Rank` and `Open Page Rank`). The campaign scripts accept any CSV in this format; `../data/top1M_crux.csv` is the primary input for the full 1 M-domain campaign.

`run_rotated_campaign.py` deduplicates the input by registrable domain (via `tldextract`) before splitting, so sibling subdomains of the same site are not double-counted.

---

## Prerequisites

### 1. Python environment

```bash
pip install playwright aiohttp pyOpenSSL dnspython pandas tldextract psutil
python -m playwright install chromium
```

### 2. Scamper (optional — traceroute enrichment)

Scamper is used to trace routes to each server IP. Install it from your package manager:

```bash
# Debian / Ubuntu
apt install scamper
```

If scamper is not installed, traceroute fields in the output will be `null`.

### 3. Network namespace setup (required for IPv4-only and IPv6-only conditions)

Run the provided setup script as root once per machine reboot:

```bash
sudo bash create_namespaces_veth.sh
```

This creates two network namespaces (`ns_ipv4only` and `ns_ipv6only`) connected to the host via veth pairs and NAT. Edit the `PARENT_IFACE` variable at the top of the script to match your host's internet-facing NIC (check with `ip a`). IPv6 NAT can be disabled by setting `HAVE_IPV6=0` if your machine has no global IPv6 address.

After setup, verify with:

```bash
ip netns exec ns_ipv4only  ping -c1 8.8.8.8         # must succeed
ip netns exec ns_ipv4only  ping6 -c1 2001:4860::     # must fail
ip netns exec ns_ipv6only  ping6 -c1 2606:4700::     # must succeed
ip netns exec ns_ipv6only  ping -c1 8.8.8.8          # must fail
```

---

## Running the campaign

### Quick test — single domain

```bash
python netquartz.py -i ../data/top10domains.csv -nm ipv4_only -pm http2_quic
```

Use `-dp` / `--disableping` to skip ping measurements (faster, useful for debugging).  
Use `-h` to print the full option reference.

### Single-chunk campaign — all 12 conditions

`start_collect.py` visits every URL in the input CSV under all 12 conditions in url-centric mode and writes one output JSON per condition:

```bash
python start_collect.py -i ../data/top100crux.csv --mode url_centric --writerate 10
```

Output files are written next to the input CSV, one per (nm, pm) pair:
`top100crux_ipv4_only_http2_quic.json`, `top100crux_ipv6_only_no_http2_no_quic.json`, …

### Full campaign — parallel chunks

`run_rotated_campaign.py` orchestrates a full campaign:

1. Deduplicates and splits the input CSV into `--chunks` equal sub-lists.
2. Launches one `start_collect.py` subprocess per chunk (bounded by `--max-parallel`).
3. Each subprocess runs all 12 conditions for its chunk in url-centric mode. The `ipv4_only` and `ipv6_only` subprocesses run inside their respective network namespaces automatically.
4. After all chunks finish, per-chunk JSONs are merged into one file per condition under `campaign_runs/final_outputs/`.

```bash
python run_rotated_campaign.py \
  --inputs ../data/top1M_crux.csv \
  --chunks 1000 \
  --max-parallel 5 \
  --mode url_centric \
  --writerate 10
```

`--chunks 1000` with 1 M domains means ~1 000 URLs per chunk. Setting `--chunks` equal to the number of parallel workers (`--max-parallel`) means all chunks run simultaneously with no queuing.

### Very large campaign — batched execution

For lists too large to hold in memory or to resume easily after a machine reboot, `run_batch_campaign.sh` wraps `run_rotated_campaign.py`:

```bash
# edit PARENT_IFACE and optionally BATCH_SIZE, CHUNKS_PER_BATCH, MAX_PARALLEL at the top
bash run_batch_campaign.sh
```

The script splits the full 1 M-row list into batches of `BATCH_SIZE` rows (default: 10 000), runs `run_rotated_campaign.py` on each batch, and moves the results to `all_results/results_10K/`, `all_results/results_20K/`, …  
Batches whose result directory already exists are skipped, making the script fully resume-safe across reboots.

### Monitoring long campaigns

`watchdog.py` monitors the campaign log files and restarts stuck or looping processes:

```bash
python watchdog.py --work-dir campaign_runs --stuck-threshold 8
```

It detects logs with no new output for `--stuck-threshold` minutes and kills/restarts the corresponding campaign process. Run it in a separate terminal alongside the campaign.

---

## Crash-resume

The campaign is designed to survive crashes and interruptions at every level:

- **Chunk level**: `run_rotated_campaign.py` skips any chunk whose 12 output JSONs are already present in `campaign_runs/chunk_outputs/`.
- **Domain level**: inside each chunk, `start_collect.py` skips domains that already have a non-`null` `time_taken` in the output JSON (checked at startup via an in-memory cache of all 12 condition files).
- **Batch level**: `run_batch_campaign.sh` skips batches whose `all_results/<label>/` directory already exists.
- On restart, partial output files are copied back from `chunk_outputs/` into `chunks/` so that `start_collect.py` can see already-collected data.

---

## Output structure

After a full campaign the working directory contains:

```
campaign_runs/
  chunks/                         Split input CSV files (one per chunk)
  chunk_outputs/                  Per-chunk JSONs: <base>_chunk<N>__<nm>__<pm>.json
  final_outputs/                  Merged JSONs, one per condition: <base>_<nm>_<pm>.json
  logs/                           Per-chunk, per-condition log files
```

The 12 final output files in `final_outputs/` are the primary deliverables for downstream analysis.

---

## NetQuartz output format

Field-by-field metric definitions are documented in `METRICS.md`.

Each output JSON maps domain names to a domain-level object containing domain metadata and a `resources` list with one entry per captured HTTP request:

```json
{
  "facebook.com": {
    "main_page": "https://www.facebook.com/",
    "page_load_time": 1.207,
    "status": 200,
    "network_mode": "dual_stack",
    "protocol_mode": "http2_quic",
    "a_service": 1,
    "aaaa_service": 1,
    "a_mainPage": 1,
    "aaaa_mainPage": 1,
    "ping_avg_v4": 27.307,
    "ping_avg_v6": 31.864,
    "std_ping_v4": 0.005,
    "std_ping_v6": 0.029,
    "cert_info": {
      "notBefore": "20231125000000Z",
      "notAfter": "20240223235959Z",
      "fetch_time": 1708021401.6
    },
    "time_taken": 9.799,
    "resources": [
      {
        "url": "https://www.facebook.com/",
        "connected_ip": "31.13.81.36",
        "connected_ip_version": "ipv4",
        "http_version": "h2",
        "using_quic": false,
        "quic_availability": true,
        "http2_availability": true,
        "dns_time": 12.3,
        "tcp_time": 25.1,
        "ssl_time": 41.0,
        "ttfb": 120.5,
        "download_time": 55.2,
        "total_time": 254.1,
        "encoded_body_size": 48210,
        "content_encoding": "br",
        "content_type": "text/html; charset=\"utf-8\"",
        "type": "Document",
        "Chromium_DNS_addr_list": ["31.13.81.36", "2a03:2880:f116:83:face:b00c:0:25de"],
        "Scamper_traceroute_path": ["10.0.0.1", "192.168.1.1", "31.13.81.36"]
      }
    ]
  }
}
```

- Timing fields (`dns_time`, `tcp_time`, …, `total_time`, `page_load_time`, `time_taken`) are in **milliseconds** except `page_load_time` and `time_taken` which are in **seconds**.
- Ping fields (`ping_avg_v4/v6`, `std_ping_v4/v6`) are in **milliseconds**.
- `null` means the metric was not available for this resource or domain.
- `status` uses custom negative codes for failure modes (see `METRICS.md`).

---

## Side tools

- `parser.py` — Can also be run as a CLI tool to inspect a Chromium netlog file independently:
  ```bash
  python parser.py -i chromium_netlog_*.json -o enrichment.json
  ```