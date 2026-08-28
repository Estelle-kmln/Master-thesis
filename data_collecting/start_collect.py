"""
Script used to launch the measurements campaign.

Two measurement modes are available:

  per_condition (default)
    The original mode. All URLs are visited sequentially under one fixed
    (network_mode, protocol_mode) pair. To cover all 12 conditions, you
    run start_collect.py 12 times (or rely on run_rotated_campaign.ps1).
    Time between two visits to the same URL under different conditions
    can be hours → susceptible to long-term network variation.

  url_centric
    For every URL in the list, all (network_mode, protocol_mode)
    combinations are visited in immediate succession using a fresh
    browser for each combination. The browser is fully destroyed between
    conditions so no state, cache, or connection leaks across them.
    All 12 measurements for one URL are taken within a few minutes →
    background network conditions are as comparable as possible.
    One output JSON per condition is still produced, identical in format
    to per_condition mode, so downstream analysis is unchanged.

    In this mode -nm / -pm are ignored; use --network-modes and
    --protocol-modes to restrict which conditions are run.

Example of use:
  python3 start_collect.py -i ../data/top10domains.csv
  python3 start_collect.py -i ../data/top10domains.csv --mode url_centric
"""

import argparse
import asyncio
import aiohttp
import socket
import os
from netquartz import *
from logger_module import logger as netquartz_logger, log_info, log_error, log_exception, configure_logger


# All supported conditions.  Used as defaults for url_centric mode.
NETWORK_MODES_ALL = ["ipv4_only", "ipv6_only", "dual_stack"]
PROTOCOL_MODES_ALL = ["no_http2_no_quic",
                      "http2_no_quic", "no_http2_quic", "http2_quic"]


async def _wait_for_internet(poll_interval: int = 30, network_mode: str = "dual_stack") -> None:
    """
    Suspend until a TCP connect to 1.1.1.1:53 succeeds.
    """
    while True:
        try:
            if network_mode != "ipv6_only":
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection("1.1.1.1", 53), timeout=5
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception as e:
                    log.debug(
                        "Error while probing IPv4 connectivity: %s", str(e))
                    if network_mode == "ipv4_only":
                        # Will be caught by the outer except.
                        raise OSError("No IPv4 connectivity")
                    pass
            if network_mode == "ipv6_only" or network_mode == "dual_stack":
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection("2606:4700:4700::1111", 53), timeout=5
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    # Will be caught by the outer except.
                    raise OSError("No IPv6 connectivity")
            return
        except (OSError, asyncio.TimeoutError):
            log_info(f"No internet — retrying in {poll_interval}s…")
            await asyncio.sleep(poll_interval)


def _remove_done_domains_from_csv(csv_path: str, fully_done: set) -> int:
    """
    Rewrite *csv_path* in-place, removing rows whose domain is in *fully_done*.

    Uses an atomic write (temp file + os.replace) so a crash mid-write never
    leaves the CSV in a corrupted state.  The file is left untouched when
    *fully_done* is empty or no rows match.

    Args:
        csv_path (str): path to the chunk CSV to rewrite
        fully_done (set): domain names that have been fully collected

    Returns:
        int: number of rows removed
    """
    if not fully_done:
        return 0

    rows_kept = []
    fieldnames = None
    rows_removed = 0

    with open(csv_path, 'r', encoding='utf-8', newline='') as fh:
        reader = csv.DictReader(fh)
        fieldnames = list(reader.fieldnames or [])
        for row in reader:
            if row.get('Domain', '').strip() in fully_done:
                rows_removed += 1
            else:
                rows_kept.append(row)

    if rows_removed == 0:
        return 0

    tmp_path = csv_path + '.tmp'
    with open(tmp_path, 'w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows_kept)
    os.replace(tmp_path, csv_path)

    log_info(
        f"Removed {rows_removed} fully-collected domain(s) from "
        f"{os.path.basename(csv_path)} — {len(rows_kept)} remaining."
    )
    return rows_removed


def _is_condition_done(output_json: str, domain: str) -> bool:
    """Return True if *domain* has a non-None time_taken in *output_json* (= fully collected)."""
    if not os.path.exists(output_json):
        return False
    try:
        with open(output_json, 'r', encoding='utf-8') as fh:
            data = json.load(fh)
        return data.get(domain, {}).get('time_taken') is not None
    except Exception:
        return False


async def _probe_domain(domain: str, network_mode: str = "dual_stack", max_retries: int = 2) -> tuple[str | None, int]:
    """
    Resolve *domain*'s reachable homepage URL and HTTP status code.

    Retries up to *max_retries* times when both HTTPS and HTTP probes fail
    AND the machine has no internet (distinguishes "domain unreachable" from
    "no internet").  Returns (final_url, status_code).
    """
    log_debug(f"Probing {domain} with network mode {network_mode}")
    family = (
        socket.AF_INET if network_mode == "ipv4_only" else
        socket.AF_INET6 if network_mode == "ipv6_only" else
        0
    )
    for attempt in range(max_retries + 1):
        https_exc = None
        http_exc = None
        try:
            connector = aiohttp.TCPConnector(ssl=False, family=family)
            async with aiohttp.ClientSession(connector=connector) as session:
                try:
                    async with session.get(
                        f"https://{domain}",
                        timeout=aiohttp.ClientTimeout(total=10),
                        ssl=False
                    ) as r:
                        return str(r.url), r.status
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    https_exc = e
                try:
                    async with session.get(
                        f"http://{domain}",
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as r:
                        return str(r.url), r.status
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    http_exc = e
        except asyncio.CancelledError:
            raise
        except Exception as e:
            # Connector-level failure (e.g. import error, OS error before connect)
            log_debug(
                f"Connector error probing {domain} [{network_mode}]: {type(e).__name__}: {e}")
            https_exc = e

        log_debug(
            f"Both probes failed for {domain} [{network_mode}] attempt {attempt}: "
            f"https={type(https_exc).__name__}: {https_exc} | "
            f"http={type(http_exc).__name__}: {http_exc}"
        )

        # Both probes failed — check whether internet is available at all.
        if attempt < max_retries:
            try:
                if network_mode != "ipv6_only":
                    try:
                        _, writer = await asyncio.wait_for(
                            asyncio.open_connection("1.1.1.1", 53), timeout=5
                        )
                        writer.close()
                        await writer.wait_closed()
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        if network_mode == "ipv4_only":
                            raise OSError(f"No IPv4 connectivity: {e}")
                        log_debug(
                            f"Error while probing IPv4 connectivity for {domain}: {e}")

                if network_mode != "ipv4_only":
                    try:
                        _, writer = await asyncio.wait_for(
                            asyncio.open_connection("2606:4700:4700::1111", 53), timeout=5
                        )
                        writer.close()
                        await writer.wait_closed()
                        log_debug(
                            f"IPv6 connectivity confirmed while probing {domain}")
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        raise OSError(f"No IPv6 connectivity: {e}")

                # Internet confirmed up — domain is genuinely unreachable in this mode.
                log_info(
                    f"Internet up but {domain} unreachable in {network_mode} — skipping.")
                break

            except asyncio.CancelledError:
                raise
            except (OSError, asyncio.TimeoutError) as e:
                log_info(
                    f"No internet while probing {domain} [{network_mode}]: {e} — waiting 30s (attempt {attempt + 1})")
                await asyncio.sleep(30)

    return None, -1


async def run_netquartz(csv_input, json_output, logger, network_mode, protocol_mode, write_rate, shared_cache=None):
    """
    Launch the netquartz simulation (async version).

    Args:
        csv_input (string): the input csv file path
        json_output (string): the output json filepath
        logger (Logger): the logger
        network_mode (string): the network mode (dual_stack, ipv4_only, ipv6_only)
        protocol_mode (string): the protocol mode (no_http2_no_quic, http2_no_quic, http2_quic)
        write_rate (int): number of processed domains between two disk writes
    """
    try:
        start_time = time.time()
        log_info(f"Initializing DataHandler and Netquartz for {csv_input}")
        data_handler = DataHandler()
        netquartz = Netquartz(data_handler, disable_ping=False, write_threshold=write_rate,
                              page_timeout=PAGE_TIMEOUT, requests_timeout=MAX_TIMEOUT,
                              logger=logger, network_mode=network_mode, protocol_mode=protocol_mode,
                              shared_cache=shared_cache)
        log_info("Starting domain processing...")
        await netquartz.process_domains(csv_input, json_output)
        log_info("Saving data to JSON...")
        await data_handler.save_to_json(json_output)
        end_time = time.time()
        total_time = end_time - start_time
        log_info(f"Time taken: {total_time:.2f} seconds")
        log_info("Measurement campaign Finished!")
    except asyncio.CancelledError:
        raise
    except Exception as e:
        log_exception(f"Error in run_netquartz: {str(e)}")


async def run_url_centric_campaign(csv_input, network_modes, protocol_modes, write_rate, shared_cache=None):
    """
    URL-centric measurement campaign.

    For every URL in csv_input, all (network_mode, protocol_mode) combinations
    are visited in immediate succession with a dedicated fresh browser per pair:

        URL 1 → ipv4/no_http2  (browser A launched, URL visited, browser A destroyed)
              → ipv4/http2     (browser B launched, URL visited, browser B destroyed)
              → ...            (repeat for all 12 conditions)
        URL 2 → ipv4/no_http2  (browser C launched, ...)
              → ...

    This guarantees that all 12 measurements for one URL happen within a narrow
    time window (typically a few minutes), making background network conditions
    as comparable as possible across conditions for that URL.

    Key properties:
      - A fresh browser is created and fully destroyed for every (URL, condition)
        pair.  No browser state, DNS cache, TCP connection, or HTTP/2 session
        can leak from one condition to the next.
      - The Chromium netlog is flushed and parsed after each browser close so
        that DNS enrichment is accurate and per-condition netlogs never collide.
      - Data is flushed to disk every write_rate domains per condition to reduce
        I/O overhead.  A final flush covers the last partial batch.

    Args:
        csv_input (str): path to the input CSV file
        network_modes (list[str]): network modes to test
        protocol_modes (list[str]): protocol modes to test
        write_rate (int): domains processed between disk writes per condition
    """
    # Maps (nm, pm) → (playwright_instance, browser_instance, netlog_file, output_json_path).
    # Browsers are launched once per condition (on the first URL) and reused for all subsequent
    # URLs under that condition.  The browser is closed in the outer finally block after all URLs
    # have been visited, at which point the netlog is fully flushed and DNS enrichment is run.
    _browser_pool: dict = {}
    # Initialised here (before try:) so the outer finally: can always reference them
    # even if an early exception fires before the full initialisation inside try:.
    chunk_stem = os.path.splitext(os.path.basename(csv_input))[0]
    data_handlers: dict = {}
    # Stable path for the QUIC-domains cache: one file per chunk CSV, shared
    # across all (nm, pm) conditions and all URL iterations.  Written every time
    # the warming pass confirms a new domain supports QUIC; loaded into each
    # fresh Netquartz instance so the early-return guard and crash-resume work.
    quic_domains_file = os.path.splitext(csv_input)[0] + '_quic_domains.json'

    try:
        domains = DataHandler.read_domains_from_csv(csv_input)
        nb_conditions = len(network_modes) * len(protocol_modes)

        # Output JSON path for each condition — same naming as per_condition mode.
        output_paths = {
            (nm, pm): csv_input.replace('.csv', f'_{nm}_{pm}.json')
            for nm in network_modes
            for pm in protocol_modes
        }

        # ------------------------------------------------------------------
        # Resume optimisation: read each output JSON once at startup so that
        # fully-done domains can be skipped before probing or DNS lookups.
        # This replaces the per-(domain, condition) file reads done by
        # _is_condition_done() inside the inner loop.
        # ------------------------------------------------------------------
        RETRY_STATUSES = {-2, -3, -4}
        cached_outputs: dict[tuple, dict] = {}
        for nm in network_modes:
            for pm in protocol_modes:
                path = output_paths[(nm, pm)]
                if os.path.exists(path):
                    try:
                        with open(path, 'r', encoding='utf-8') as fh:
                            cached_outputs[(nm, pm)] = json.load(fh)
                    except Exception:
                        cached_outputs[(nm, pm)] = {}
                else:
                    cached_outputs[(nm, pm)] = {}

        # A domain is "fully done" when every (nm, pm) condition has been
        # attempted (has any entry in the JSON) AND the result is not a
        # transient network error that warrants a retry.
        # This covers successfully measured domains (time_taken set), HTTP
        # errors (403, etc.), Anti-bot challenge (-9), Playwright errors (-7), timeouts (-1), and
        # any other permanent failure — while still retrying disconnection
        # (-2), DNS failure (-3), and network-change (-4) results.
        fully_done: set = {
            entry['Domain'] for entry in domains
            if all(
                entry['Domain'] in cached_outputs.get((nm, pm), {})
                and cached_outputs.get((nm, pm), {})
                                  .get(entry['Domain'], {})
                                  .get('status') not in RETRY_STATUSES
                for nm in network_modes
                for pm in protocol_modes
            )
        }

        nb_to_process = len(domains) - len(fully_done)
        if fully_done:
            log_info(
                f"Resuming: {len(fully_done)}/{len(domains)} domains fully collected "
                f"— skipping them. {nb_to_process} remaining."
            )
            _remove_done_domains_from_csv(csv_input, fully_done)

        if nb_to_process == 0:
            log_info(
                "All domains in this chunk have already been fully collected — nothing to do!")
            return

        log_info(
            f"URL-centric campaign: {nb_to_process} URLs × "
            f"{nb_conditions} conditions = {nb_to_process * nb_conditions} total visits"
        )

        # Shared DataHandler per condition — accumulates results across write_rate
        # domains before flushing, reducing I/O overhead vs. saving after every URL.
        data_handlers = {
            (nm, pm): DataHandler()
            for nm in network_modes
            for pm in protocol_modes
        }
        # Per-condition counter of domains processed since last flush to disk.
        domains_since_save: dict[tuple, int] = {k: 0 for k in data_handlers}

        url_idx = 0
        for entry in domains:
            if not entry.get('Domain'):
                print(
                    f"Skipping malformed CSV row with missing 'Domain': {entry}")
                continue
            domain = entry['Domain']

            # Skip domains already fully collected in a previous run.
            if domain in fully_done:
                continue

            url_idx += 1
            final_url = entry.get('Final URL')
            status_code = entry.get('Status Code')

            # Probe once per URL (no browser, just requests) to resolve the
            # final URL and confirm reachability.  This result is reused for
            # all 12 condition visits so we don't waste time re-probing.
            # The probe uses dual_stack / requests so is independent of any
            # network-mode filter.
            if final_url is None or status_code is None:
                final_url, status_code = await _probe_domain(domain, network_mode=network_modes[0])

            if status_code != 200 or not final_url:
                log_info(
                    f"[{url_idx}/{nb_to_process}] Skipping {domain}: probe status={status_code}")
                # Remove this domain from the chunk CSV immediately so that
                # subsequent restarts skip the HTTP probe entirely.
                # Probe has first tried IPv4 and now we know the domain is unreachable in IPv6 mode, so we can skip it in all conditions.
                if network_modes[0] == "ipv6_only":
                    log_debug(
                        f"Removing {domain} from CSV since it's unreachable in IPv6 mode")
                    _remove_done_domains_from_csv(csv_input, {domain})
                continue

            domain_tuple = (domain, final_url)
            log_info(
                f"[{url_idx}/{nb_to_process}] {domain}: "
                f"visiting under all {nb_conditions} conditions..."
            )

            # CDN warming: load the page once before the first condition that
            # actually runs, so that CDN edge caches are populated and all 12
            # conditions see a warm CDN.  Only the very first Netquartz for this
            # URL gets warm_cdn=True; all subsequent ones get False.
            #
            # If any condition was already collected in a previous (crashed) run,
            # or is already accumulated in the current-run in-memory buffer,
            # the CDN was warmed then — skip warming now to avoid double cost.
            cdn_warmed = any(
                (
                    cached_outputs.get((nm2, pm2), {}).get(
                        domain, {}).get('time_taken') is not None
                    or data_handlers[(nm2, pm2)].data_log.get(domain, {}).get('time_taken') is not None
                )
                for nm2 in network_modes
                for pm2 in protocol_modes
            )

            for nm in network_modes:
                for pm in protocol_modes:
                    # Redirect the logger to a chunk-specific + condition-specific
                    # file.  Using the chunk stem (e.g. "top100crux_chunk2") in
                    # the suffix ensures that each parallel chunk process writes
                    # to its OWN log, preventing a fast chunk from keeping the
                    # shared log's mtime fresh and masking a stuck chunk.
                    configure_logger(f"{chunk_stem}_{nm}_{pm}")
                    output_json = output_paths[(nm, pm)]
                    data_handler = data_handlers[(nm, pm)]

                    # Fast in-memory lookup: check both the file-loaded cache (for
                    # domains collected in a previous run) and the current-run buffer
                    # (for domains processed but not yet flushed due to batching).
                    existing = cached_outputs.get((nm, pm), {}).get(domain, {})
                    in_memory = data_handler.data_log.get(domain, {})
                    already_collected = (
                        existing.get('time_taken') is not None
                        and existing.get('status') not in RETRY_STATUSES
                    ) or (
                        in_memory.get('time_taken') is not None
                        and in_memory.get('status') not in RETRY_STATUSES
                    )
                    if already_collected:
                        log_info(
                            f"[{url_idx}/{nb_to_process}] Skipping {domain} "
                            f"[{nm}/{pm}]: already collected"
                        )
                        continue
                    log_debug(
                        f"{domain} [{nm}/{pm}] is not yet collected, will process now.")

                    # QUIC mode support check: only run *_quic conditions on domains that 
                    # were detected as QUIC-capable (alt-svc h3/quic) during the warming pass.  
                    # This avoids wasting time on domains that don't support QUIC, and 
                    # avoids skewing the results with failed QUIC attempts on non-QUIC domains.
                    # Domains without QUIC support are silently
                    # skipped — no entry is written to the output JSON for them.
                    #
                    # We re-read the QUIC-domains file here (inside the loop) rather
                    # than loading it once before the loop.  This is critical: the
                    # warming pass runs for the first non-*_quic condition and writes
                    # the file; subsequent *_quic conditions in the same URL iteration
                    # must see that freshly-written data.  Loading once before the loop
                    # would always see an empty set on the very first run.
                    is_quic_pm = pm in ('no_http2_quic', 'http2_quic')
                    _current_quic_domains: set = set()
                    if is_quic_pm and os.path.exists(quic_domains_file):
                        try:
                            with open(quic_domains_file, 'r', encoding='utf-8') as _qf:
                                _current_quic_domains = set(json.load(_qf))
                        except Exception:
                            pass
                    if is_quic_pm and domain not in _current_quic_domains:
                        log_info(
                            f"[{url_idx}/{nb_to_process}] Skipping {domain} "
                            f"[{nm}/{pm}]: no QUIC support detected during warming pass"
                        )
                        continue

                    # Warm the CDN on the first condition that actually runs.
                    # warm_cdn is reset to False after the first attempt so that
                    # retries of the same condition never re-warm.
                    #
                    # For *_quic conditions on QUIC-capable domains we ALWAYS run
                    # the warming pass inside this condition's own browser, even if
                    # cdn_warmed is True.  The warming pass loads the page once and
                    # receives the alt-svc header; Chromium then caches the QUIC
                    # server config at the browser-process level (shared across
                    # contexts).  Without this, the first measurement request in a
                    # fresh *_quic browser would fall back to HTTP/2 because it has
                    # not yet seen the alt-svc advertisement.
                    do_warm = not cdn_warmed or is_quic_pm

                    for _attempt in range(MAX_RECONNECT_RETRIES + 1):
                        # --- Browser pool maintenance (before each attempt) ---
                        # If the pooled browser for this condition died since the last
                        # attempt (e.g. Chromium OOM-killed), flush whatever netlog
                        # entries were written before the crash, then remove the dead
                        # entry so _ensure_browser() relaunches a fresh process below.
                        if (nm, pm) in _browser_pool:
                            _pw_chk, _br_chk, _nlog_chk, _oj_chk = _browser_pool[(
                                nm, pm)]
                            if not _br_chk.is_connected():
                                try:
                                    await asyncio.to_thread(
                                        Netquartz.enrich_json_with_chromium_dns, _oj_chk, _nlog_chk
                                    )
                                except Exception as _e:
                                    log_exception(
                                        f"Error enriching JSON for {_key}: {_e}")
                                if _nlog_chk and os.path.exists(_nlog_chk):
                                    try:
                                        os.remove(_nlog_chk)
                                    except OSError:
                                        pass
                                del _browser_pool[(nm, pm)]

                        nq = Netquartz(
                            data_handler,
                            disable_ping=False,
                            write_threshold=write_rate,
                            page_timeout=PAGE_TIMEOUT,
                            requests_timeout=MAX_TIMEOUT,
                            logger=netquartz_logger,
                            network_mode=nm,
                            protocol_mode=pm,
                            warm_cdn=do_warm,
                            shared_cache=shared_cache
                        )
                        # Inject the shared QUIC-domains cache so that:
                        #   - the warming pass can persist new detections immediately;
                        #   - the early-return guard skips domains already confirmed in
                        #     a previous URL or a previous (crashed) run.
                        nq.quic_domains_file = quic_domains_file
                        if os.path.exists(quic_domains_file):
                            try:
                                with open(quic_domains_file, 'r', encoding='utf-8') as _qf:
                                    nq.quic_domains = set(json.load(_qf))
                            except Exception:
                                pass
                        # Inject the already-running Chromium process for this condition.
                        # _ensure_browser() inside process_domain() checks self.playwright
                        # first and skips re-launching when it is already set — so the
                        # browser is reused and only one launch happens per condition.
                        if (nm, pm) in _browser_pool:
                            _pw, _br, _nlog, _ = _browser_pool[(nm, pm)]
                            nq.playwright = _pw
                            nq.browser = _br
                            nq.netlog_file = _nlog
                        # Never re-warm on retries of the same condition.
                        do_warm = False
                        try:
                            await nq.process_domain_with_timeout(domain_tuple)
                        except asyncio.TimeoutError:
                            _remove_done_domains_from_csv(csv_input, {domain})
                            # No point retrying a timeout — the domain is unreachable in this mode.
                            break
                        finally:
                            # Update the pool with this attempt's browser.  Covers:
                            #   - First URL: browser just launched by _ensure_browser().
                            #   - Retry after crash: _ensure_browser() relaunched it.
                            # The browser stays alive for the next URL so the netlog keeps
                            # accumulating.  DNS enrichment and netlog deletion are deferred
                            # to the outer finally: where the browser is closed and the
                            # netlog is fully flushed.
                            if nq.browser:
                                _browser_pool[(nm, pm)] = (
                                    nq.playwright, nq.browser, nq.netlog_file, output_json
                                )

                        # Check result from in-memory state (file not yet updated
                        # when batching — _is_condition_done reads only the file).
                        _result = data_handler.data_log.get(domain, {})
                        _is_done = (
                            _result.get('time_taken') is not None
                            and _result.get('status') not in RETRY_STATUSES
                        )
                        if _is_done or _attempt >= MAX_RECONNECT_RETRIES:
                            break
                        # Transient network error — discard this attempt's in-memory
                        # entry so the next attempt starts clean in the shared handler.
                        if _result.get('status') in RETRY_STATUSES:
                            data_handler.data_log.pop(domain, None)
                        log_info(
                            f"[{url_idx}/{nb_to_process}] {domain} [{nm}/{pm}] "
                            f"disconnection result — retrying "
                            f"(attempt {_attempt + 1}/{MAX_RECONNECT_RETRIES})"
                        )

                    # Emit a progress marker to this condition's log so the
                    # watchdog can confirm the domain was processed even when
                    # the batched disk write has not yet occurred.
                    domains_since_save[(nm, pm)] += 1
                    log_info(
                        f"Domain {domain} [{nm}/{pm}] processed "
                        f"(batch write pending, "
                        f"{domains_since_save[(nm, pm)]}/{write_rate})"
                    )

                    # Batched flush: write this condition's accumulated data every
                    # write_rate domains.  The log message ("Successfully saved
                    # data") updates the log's mtime and resets the watchdog's
                    # in-flight timer for this condition.
                    if domains_since_save[(nm, pm)] >= write_rate:
                        await asyncio.shield(data_handler.save_to_json(output_json))
                        domains_since_save[(nm, pm)] = 0

                    # CDN is warm after the first condition has run (successfully or not).
                    cdn_warmed = True

        # Final flush: write any remaining in-memory data that has not yet
        # reached the write_rate threshold (last partial batch).
        for nm in network_modes:
            for pm in protocol_modes:
                if data_handlers[(nm, pm)].data_log:
                    configure_logger(f"{chunk_stem}_{nm}_{pm}")
                    await asyncio.shield(data_handlers[(nm, pm)].save_to_json(output_paths[(nm, pm)]))

    except asyncio.CancelledError:
        raise
    except BaseException as e:
        log_exception(f"Exception in run_url_centric_campaign: {str(e)}")
    finally:
        # 1. Final flush of any in-memory data not yet written to disk.
        #    Running this here (rather than only in try:) ensures the last partial
        #    batch is persisted even when the campaign is cancelled or raises — so
        #    enrich_json_with_chromium_dns below always finds up-to-date on-disk JSONs.
        for _fkey, _dh in list(data_handlers.items()):
            if _dh.data_log:
                _fnm, _fpm = _fkey
                configure_logger(f"{chunk_stem}_{_fnm}_{_fpm}")
                try:
                    await asyncio.shield(_dh.save_to_json(output_paths[_fkey]))
                except Exception as _fe:
                    log_exception(f"Error flushing data for {_fkey}: {_fe}")
        # 2. Close every pooled browser, flush its netlog, enrich DNS, then delete the
        #    netlog file.  This block runs whether the campaign completed normally, was
        #    cancelled, or raised an exception — ensuring no orphaned Chromium processes.
        for _key, (_pw, _br, _nlog, _out_json) in list(_browser_pool.items()):
            try:
                if _br and _br.is_connected():
                    await _br.close()   # flushes the netlog to disk
                if _pw:
                    await _pw.stop()
            except Exception as _e:
                log_exception(f"Error closing pooled browser {_key}: {_e}")
            try:
                await asyncio.to_thread(
                    Netquartz.enrich_json_with_chromium_dns, _out_json, _nlog
                )
            except Exception as _e:
                log_exception(f"Error enriching JSON for {_key}: {_e}")
            if _nlog and os.path.exists(_nlog):
                try:
                    os.remove(_nlog)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Suppress Playwright orphaned futures
# ---------------------------------------------------------------------------
def _suppress_playwright_orphan_futures(loop, context):
    exc = context.get("exception")
    if exc is not None:
        msg = str(exc)
        if isinstance(exc, Exception) and (
            "No session with given id" in msg
            or "Target page, context or browser has been closed" in msg
        ):
            # Known benign race: a CDP callback future was abandoned when
            # asyncio.wait_for() cancelled an in-flight Playwright call, and
            # Playwright's connection.cleanup() later set_exception() on it.
            # asyncio.wait() does not propagate cancellation into the futures
            # it waits on, so the future is structurally unrecoverable from
            # call-site code. This is not data loss — domains affected by
            # this are already logged as TimeoutError by process_domain_with_timeout.
            return
    # Fall back to default handling for anything else (real bugs).
    loop.default_exception_handler(context)


async def async_main(csv_input, network_mode, protocol_mode, write_rate,
                     mode='per_condition', network_modes=None, protocol_modes=None, shared_cache=None):
    """
    Entry point dispatcher.

    Runs every URL under all (network_mode, protocol_mode)
    combinations in quick succession.  network_mode / protocol_mode are ignored;
    network_modes / protocol_modes lists are used instead.

    Args:
        csv_input (str): path to the input CSV file
        network_mode (str): per_condition mode — network mode for this run (dual_stack, ipv4_only, ipv6_only)
        protocol_mode (str): per_condition mode — protocol mode for this run (no_http2_no_quic, http2_no_quic, no_http2_quic, http2_quic)
        write_rate (int): domains between disk writes (per_condition mode only)
        mode (str): 'per_condition' (default) or 'url_centric'
        network_modes (list[str]|None): url_centric mode — overrides NETWORK_MODES_ALL
        protocol_modes (list[str]|None): url_centric mode — overrides PROTOCOL_MODES_ALL
        shared_cache (Any|None): optional shared cache for storing intermediate results
    """
    try:
        nms = network_modes or NETWORK_MODES_ALL
        pms = protocol_modes or PROTOCOL_MODES_ALL
        # configure_logger is called inside run_url_centric_campaign's
        # inner (nm, pm) loop so each condition gets its own log file.
        log_info(
            f"Starting url_centric campaign: {len(nms)} network modes × "
            f"{len(pms)} protocol modes"
        )
        await run_url_centric_campaign(csv_input, nms, pms, write_rate)
        return
        
    except asyncio.CancelledError:
        raise
    except BaseException as e:
        log_exception(
            f"Exception in main script of start_collect.py: {str(e)}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Netquartz measurement campaign launcher.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-i", "--input", type=str, default='',
                        help="Input CSV file path")
    parser.add_argument("-nm", "--networkmode", type=str, default='dual_stack',
                        help="[url_centric] Network mode: ipv4_only, ipv6_only, or dual_stack (default)")
    parser.add_argument("-pm", "--protocolmode", type=str, default='http2_quic',
                        help="[url_centric] Protocol mode: no_http2_no_quic, http2_no_quic, no_http2_quic, or http2_quic (default)")
    parser.add_argument("-wr", "--writerate", type=int, default=WRITE_RATE,
                        help="[url_centric] Domains processed between disk writes")
    parser.add_argument("--mode", type=str, default='url_centric',
                        choices=['url_centric'],
                        help=(
                            "Measurement mode. "
                            "'url_centric' (default): each URL visited under all conditions in quick succession "
                            "(ignores -nm/-pm, use --network-modes/--protocol-modes instead)."
                        ))
    parser.add_argument("--network-modes", type=str, nargs='+',
                        default=None, metavar='NM',
                        help=(
                            "[url_centric] Network modes to include. "
                            f"Defaults to all: {NETWORK_MODES_ALL}"
                        ))
    parser.add_argument("--protocol-modes", type=str, nargs='+',
                        default=None, metavar='PM',
                        help=(
                            "[url_centric] Protocol modes to include. "
                            f"Defaults to all: {PROTOCOL_MODES_ALL}"
                        ))
    parser.add_argument("--cache-addr", type=str, default=None,
                        help="Address of the scamper cache manager (for subprocesses)."
                        )
    parser.add_argument("--cache-authkey", type=str, default=None,
                        help="Authkey of the scamper cache manager (for subprocesses)."
                        )
    args = parser.parse_args()
    if args.writerate < 1:
        parser.error("--writerate must be >= 1")

    shared_cache = None
    if args.cache_addr and args.cache_authkey:
        from scamper_cache import ScamperCacheManager
        m = ScamperCacheManager(
            address=args.cache_addr,
            authkey=bytes.fromhex(args.cache_authkey)
        )
        m.connect()                       # no start() — we're a client
        shared_cache = m.ScamperCache()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.set_exception_handler(_suppress_playwright_orphan_futures)
    try:
        loop.run_until_complete(async_main(
            args.input,
            args.networkmode,
            args.protocolmode,
            args.writerate,
            mode=args.mode,
            network_modes=args.network_modes,
            protocol_modes=args.protocol_modes,
            shared_cache=shared_cache
        ))
    finally:
        loop.close()
