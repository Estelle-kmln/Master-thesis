import asyncio
import concurrent.futures
import aiohttp
import csv
import argparse
import json
import os
import platform
import random
import re
import sys
import threading
import pandas as pd
import tkinter as tk
import socket
import subprocess
import time
import ssl
import dns.asyncresolver
import requests
import urllib3
from urllib.parse import urlparse
from tkinter import ttk
from tkinter import filedialog, messagebox
from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeout, Error as PlaywrightError
from OpenSSL import crypto
from urllib3.exceptions import InsecureRequestWarning
from logger_module import logger, log_debug, log_info, log_warning, log_error, log_exception
try:
    from parser import parse_chromium_netlog_file
except ImportError:
    from .parser import parse_chromium_netlog_file

urllib3.disable_warnings(InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Module-level async scamper infrastructure.
# Each unique IP gets an asyncio.Task (wrapping asyncio.to_thread) the first
# time it is seen.  By the time the resource loop finishes, most traceroutes
# are already done.  The post-loop collect phase awaits any stragglers via
# asyncio.wait_for(asyncio.shield(task)).
#
# Tasks and the cache survive across process_domain() calls in the same OS
# process, so url_centric mode gets free cross-condition deduplication.
#
# _scamper_lock is initialised exactly once inside process_domains(), which
# is the single async entry-point guaranteed to run inside a live event loop.
# This avoids both the "no running event loop" DeprecationWarning that
# asyncio.Lock() raises when created at import time in Python ≥ 3.10, and
# the race condition that would arise from lazy-init inside the resource loop
# where two coroutines could both see _scamper_lock is None simultaneously.
# ---------------------------------------------------------------------------
# subnet_key -> running Task
_scamper_tasks: dict[str, "asyncio.Task[list]"] = {}
# subnet_key -> hop list
_scamper_cache: dict[str, list | None] = {}
_scamper_lock: "asyncio.Lock | None" = None             # lazy init


def _subnet_key(ip: str) -> str:
    """Return a /24-granularity cache key for IPv4, or the exact IP for IPv6.

    IPv4: '1.2.3.4'   -> '1.2.3.0/24'
    IPv6: '2001:db8::1' -> '2001:db8::1'  (exact, no /24 equivalent)
    """
    if ':' not in ip:  # IPv4
        parts = ip.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return ip  # IPv6 or malformed: use exact IP


"""
HyperParameters
"""
PAGE_TIMEOUT = 15  # seconds
WRITE_RATE = 1
PING_COUNT = '3'
MAX_TIMEOUT = 2
TOTAL_TIMEOUT = 120  # 2min max per domain, including browser timeouts and retries
MAX_RECONNECT_RETRIES = 2   # max times to retry a domain after internet reconnection

# Fidology-inspired timeout and heuristics for banner/modal handling.
TIMEOUT_COOKIE = 1000

# From Fidology config: src/configs/agents.py
USER_AGENTS_POOL = [
    {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "locale": "en-US",
        "platform": "Windows",
        "viewport": {"width": 1280, "height": 720},
        "timezone": "America/New_York"
    },
]

# From Fidology config: src/configs/selectors.py + src/configs/keywords.py
COOKIE_BANNER_SELECTOR = [
    'text="OK"', 'text="Oui"', 'text="Yes"', 'text="Si"', 'text="Ja"', 'text="Sim"',
    'text="Accepter"', 'text="Tout accepter"', 'text="J\'accepte"', 'text="Accepter les cookies"',
    'text="Accepter et continuer"', 'text="Autoriser"', 'text="Autoriser tous les cookies"',
    'text="Accept all"', 'text="Accept"', 'text="I accept"', 'text="Allow all"', 'text="Allow cookies"',
    'text="Agree"', 'text="Accept cookies"', 'text="Accept and continue"', 'text="Yes, I agree"',
    'text="Only essential"', 'text="Accept necessary"',
    'text="Aceptar todo"', 'text="Aceptar"', 'text="Estoy de acuerdo"', 'text="Aceptar cookies"',
    'text="Permitir todo"', 'text="Aceptar y continuar"', 'text="Permitir cookies"',
    'text="Accetta tutto"', 'text="Accetto"', 'text="Accetta"', 'text="Accetta i cookie"',
    'text="Accetta e continua"', 'text="Consenti tutti"', 'text="Consenti cookie"',
    'text="Alle akzeptieren"', 'text="Ich stimme zu"', 'text="Zustimmen"', 'text="Cookies akzeptieren"',
    'text="Akzeptieren"', 'text="Akzeptieren und fortfahren"', 'text="Erlauben Sie alle Cookies"',
    'text="Aceitar todos"', 'text="Aceito"', 'text="Concordo"', 'text="Permitir todos"',
    'text="Aceitar cookies"', 'text="Aceitar e continuar"', 'text="Permitir cookies"',
    'text="Alles accepteren"', 'text="Accepteren"', 'text="Ik ga akkoord"', 'text="Cookies toestaan"',
    'text="Sta alle cookies toe"', 'text="Accepteer alle cookies"',
]

# From Fidology
CONSENT_SELECTORS = [
    "button#onetrust-accept-btn-handler",
    "button.didomi-accept-button", "button.trustarc-accept",
    "button[data-testid='uc-accept-all-button']",
    "button[title='Accept all']", "button[class*='accept']",
]

# From Fidology
CONSENT_KEYWORDS = [
    "accept cookies", "cookie consent", "we use cookies", "manage cookies",
    "cookie preferences", "consent", "your privacy", "allow cookies",
    "accepter les cookies", "nous utilisons des cookies", "preferences de cookies",
    "gestion des cookies", "parametres de cookies", "votre vie privee", "autoriser les cookies",
    "aceptar cookies", "usamos cookies", "gestionar cookies", "preferencias de cookies",
    "su privacidad", "permitir cookies",
    "accetta i cookie", "utilizziamo i cookie", "gestione dei cookie", "preferenze sui cookie",
    "consenso ai cookie", "la tua privacy",
    "cookies akzeptieren", "wir verwenden cookies", "cookie einstellungen",
    "cookie richtlinie", "ihre privatsphare", "zustimmung cookies",
    "aceitar cookies", "usamos cookies", "preferencias de cookies",
    "configuracoes de cookies", "consentimento de cookies", "sua privacidade",
    "cookies accepteren", "wij gebruiken cookies", "cookie-instellingen", "cookie voorkeuren",
    "je privacy", "toestemming cookies",
]

# From Fidology
LANGUAGE_HINTS = [
    "english", "en",
    "francais", "fr",
    "deutsch", "de",
    "espanol", "es",
    "italiano", "it",
    "continue", "confirm", "ok", "language"
]

# From Fidology
NEGATIVE_ACTION_HINTS = [
    "no", "don't", "do not", "keep", "stay", "cancel",
    "non", "ne pas", "annuler"
]

# From Fidology
LOGIN_KEYWORDS = [
    "login", "log in", "logon", "sign in", "signin", "account login",
    "my account", "authenticate", "sign up", "login / sign up", "client area",
    "connexion", "se connecter", "s'identifier", "mon compte", "authentification", "espace client",
    "iniciar sesion", "acceder", "entrar", "mi cuenta",
    "anmelden", "einloggen", "mein konto",
    "accedi", "accedere", "il mio account",
    "fazer login", "iniciar sessao", "minha conta",
    "inloggen", "aanmelden",
    "logga in", "log ind", "logg inn"
]


class FidologyCompat:
    """Async Playwright adaptation of Fidology banner/context handling heuristics.
    """

    @staticmethod
    async def _safe_lower_text(element) -> str:
        try:
            text = await element.inner_text() or ""
            return text.lower().strip()
        except Exception:
            return ""

    @staticmethod
    async def handle_locale_suggestion(page) -> bool:
        try:
            buttons = await page.query_selector_all("button")
            for btn in buttons:
                text = await FidologyCompat._safe_lower_text(btn)
                if not text:
                    continue
                if any(hint in text for hint in NEGATIVE_ACTION_HINTS):
                    box = await btn.bounding_box()
                    if not box:
                        continue

                    # Avoid tiny / hidden buttons
                    if box["width"] < 60 or box["height"] < 25:
                        continue

                    await btn.click(timeout=1500)
                    await asyncio.sleep(0.8)
                    return True
        except Exception:
            return False
        return False

    @staticmethod
    async def handle_language_selector(page) -> bool:
        try:
            buttons = await page.query_selector_all("button, a, [role='button']")
            for btn in buttons:
                text = await FidologyCompat._safe_lower_text(btn)
                if not text:
                    continue
                if not any(hint in text for hint in LANGUAGE_HINTS):
                    continue
                box = await btn.bounding_box()
                if box and box.get("width", 0) > 40 and box.get("height", 0) > 20:
                    await btn.click(timeout=1500)
                    await asyncio.sleep(0.8)
                    return True
        except Exception:
            return False
        return False

    @staticmethod
    async def accept_cookie_banner(page, timeout_ms=TIMEOUT_COOKIE) -> bool:
        # Use monotonic clock so the deadline is unaffected by wall-clock jumps.
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while time.monotonic() < deadline:
            for selector in COOKIE_BANNER_SELECTOR:
                try:
                    button = await page.query_selector(selector)
                    if not button:
                        continue
                    if await button.is_visible():
                        await button.click(timeout=1200)
                        log_info(
                            f"[cookie-banner] Found and clicked: {selector}")
                        return True
                except Exception:
                    continue
            await asyncio.sleep(0.2)
        return False

    @staticmethod
    async def _detect_consent_iframes(page) -> list:
        consent_iframes = []
        for frame in page.frames:
            try:
                content = (await frame.content() or "").lower()
                if any(keyword in content for keyword in CONSENT_KEYWORDS):
                    consent_iframes.append(frame)
            except Exception:
                continue
        return consent_iframes

    @staticmethod
    async def _accept_cookie_banner_in_iframe(frame) -> bool:
        for selector in CONSENT_SELECTORS:
            try:
                button = await frame.query_selector(selector)
                if button:
                    await button.click(timeout=1200)
                    return True
            except Exception:
                continue
        return False

    @staticmethod
    async def handle_consent_banners(page) -> bool:
        try:
            iframes = await FidologyCompat._detect_consent_iframes(page)
            for frame in iframes:
                if await FidologyCompat._accept_cookie_banner_in_iframe(frame):
                    log_info("[Cookie iFrame] Consent accepted via iframe")
                    return True
        except Exception:
            return False
        return False

    @staticmethod
    def detect_active_antibot(network_requests):
        # Pure dict inspection — no Playwright I/O, stays sync.
        for req in network_requests:
            url = req.get("url", "")
            if "challenges.cloudflare.com" in url and "turnstile" in url:
                return True, "cloudflare_turnstile"
        return False, None

    @staticmethod
    async def classify_page_context(page, requests_list=None) -> dict:
        requests_list = requests_list or []
        try:
            title = await page.title() or ""
        except Exception:
            title = ""
        url = page.url or ""

        anti = FidologyCompat._detect_antibot(url, title)
        if anti.get("match"):
            return {
                "page_type": "antibot_challenge",
                "blocked": True,
                "reason": "anti_bot_patterns",
                "details": anti,
                "recommended_action": None,
            }

        active_antibot, antibot_kind = FidologyCompat.detect_active_antibot([
            {"url": req.url} for req in requests_list if getattr(req, "url", None)
        ])
        if active_antibot:
            return {
                "page_type": "antibot_challenge",
                "blocked": True,
                "reason": "active_antibot_detected",
                "details": {"provider": antibot_kind},
                "recommended_action": None,
            }

        cmp_result = await FidologyCompat._detect_cmp_blocker(page)
        if cmp_result.get("match"):
            return {
                "page_type": "cmp_blocking",
                "blocked": True,
                "reason": "cmp_fullscreen",
                "details": cmp_result,
                "recommended_action": None,
            }

        interstitial = await FidologyCompat._detect_interstitial(page)
        if interstitial.get("match"):
            return {
                "page_type": "interstitial",
                "blocked": False,
                "reason": "interstitial_detected",
                "details": interstitial,
                "recommended_action": None,
            }

        sso = FidologyCompat._detect_sso_provider(url)
        if sso.get("match"):
            return {
                "page_type": "sso_provider",
                "blocked": False,
                "reason": "external_login_domain",
                "details": sso,
                "recommended_action": None,
            }

        login = await FidologyCompat._detect_real_login(page)
        if login.get("match"):
            return {
                "page_type": "real_login_page",
                "blocked": False,
                "reason": "login_ui_detected",
                "details": login,
                "recommended_action": None,
            }

        return {
            "page_type": "content_page",
            "blocked": False,
            "reason": "no_special_patterns",
            "details": {},
            "recommended_action": None,
        }

    @staticmethod
    def _detect_antibot(url, title):
        # No Playwright calls — stays sync.
        patterns_url = [r"/cdn-cgi/challenge", r"/_sec/",
                        r"/akamai/", r"/datadome", r"/bot-detection"]
        patterns_title = ["just a moment", "checking your browser",
                          "verifying your connection", "attention required"]
        if any(re.search(p, url, re.IGNORECASE) for p in patterns_url):
            return {"match": True, "context": "url"}
        if any(p in title.lower() for p in patterns_title):
            return {"match": True, "context": "title"}
        return {"match": False}

    @staticmethod
    async def _detect_cmp_blocker(page) -> dict:
        selectors = ["[id*='cookie']", "[id*='consent']", "[class*='cookie']", "[class*='consent']",
                     "[class*='gdpr']", "[role='dialog']", "[aria-modal='true']"]
        for selector in selectors:
            try:
                loc = page.locator(selector)
                count = await loc.count()
                for i in range(count):
                    # sync — returns a Locator, no I/O
                    element = loc.nth(i)
                    if await element.is_visible():
                        box = await element.bounding_box()
                        if box and box.get("height", 0) > 50:
                            return {"match": True, "selector": selector}
            except Exception:
                continue
        return {"match": False}

    @staticmethod
    async def _detect_interstitial(page) -> dict:
        keywords = ["continue", "proceed", "enter site", "start reading"]
        for keyword in keywords:
            try:
                loc = page.locator(f"text={keyword}")
                count = await loc.count()
                for i in range(count):
                    element = loc.nth(i)
                    if await element.is_visible():
                        box = await element.bounding_box()
                        if box and box.get("height", 0) > 50:
                            return {"match": True, "keyword": keyword}
            except Exception:
                continue
        return {"match": False}

    @staticmethod
    def _detect_sso_provider(url) -> dict:
        # Pure string matching — stays sync.
        sso_domains = [
            "auth0.com", "okta.com", "login.microsoftonline.com", "accounts.google.com",
            "appleid.apple.com", "secure.login.gov", "cognito.amazonaws.com"
        ]
        for domain in sso_domains:
            if domain in url:
                return {"match": True, "domain": domain}
        return {"match": False}

    @staticmethod
    async def _detect_real_login(page) -> dict:
        try:
            if await page.query_selector("input[type=password]"):
                return {"match": True, "detect": "password_field"}
            html = (await page.content() or "").lower()
            for keyword in LOGIN_KEYWORDS:
                if keyword in html:
                    return {"match": True, "detect": "keyword", "keyword": keyword}
        except Exception:
            return {"match": False}
        return {"match": False}


class DataHandler:
    """
    Data handling component for csv and json files.

    Attributes:
        data_log (dict): Dictionnary of data
    """

    def __init__(self):
        """
        Constructor for DataHandler component.
        """
        self.data_log = {}

    @staticmethod
    def create_resource_dic(
            resource_url=None,
            status_v4Sess=None,
            status_v6Sess=None,
            ip_v4Sess=None,
            ip_v6Sess=None,
            load_time_v4Sess=None,
            load_time_v6Sess=None,
            size_v4Sess=None,
            size_v6Sess=None,
            content_length_header_size=None,
            uri_info=None,
            info_v4Sess=None,
            info_v6Sess=None,
            resource_type=None,
            content_type=None,
            connection_reused=None,
            connection_id=None,
            dns_time=None,
            tcp_time=None,
            ssl_time=None,
            ttfb=None,
            download_time=None,
            total_time=None,
            server_timing=None,
            encoded_body_size=None,
            protocol=None,
            content_encoding=None,
            external_dns_answers=None,
            Chromium_DNS_addr_list=None,
            connected_ip=None,
            connected_ip_version=None,
            using_quic=None,
            quic_availability=None,
            http_version=None,
            http2_availability=None,
            http2_used=None,
            http1_used=None,
            Scamper_traceroute_path=None,):
        """
        Create dictionnary of domain-related metadata

        Args:
            connection_reused: boolean indicating if the connection was reused (from CDP response)
            connection_id: unique identifier for the connection (from CDP response)
            dns_time: DNS lookup time in milliseconds
            tcp_time: TCP connection time in milliseconds
            ssl_time: SSL/TLS handshake time in milliseconds
            ttfb: Time to first byte in milliseconds
            download_time: Content download time in milliseconds
            total_time: Total request time in milliseconds
            server_timing: Server-Timing header data if available
            protocol: Protocol used for the request (e.g., h2, http/1.1, h3, etc.)
            connected_ip: IP address of the server that served the resource 
            connected_ip_version: IP version of the connected IP address (4 or 6)
            Chromium_DNS_addr_list: list of IP addresses resolved by Chromium for the resource URL, extracted from netlog
            using_quic: True if the resource was fetched over QUIC/HTTP3, False if not, None if undetermined
            quic_availability: True if the origin advertises QUIC/HTTP3 support (Alt-Svc), False if broken, None if unknown
            http_version: actual protocol used ("h3", "h2", "http/1.1", or None if undetermined)
            http2_availability: True if Chromium opened an H2 session to this origin, None if not observed
            http2_used: True if http_version == "h2", False if a different protocol was used, None if undetermined
            http1_used: True if http_version == "http/1.1", False if a different protocol was used, None if undetermined
            Scamper_traceroute_path: list of hops (IP addresses) from the traceroute to the resource URL, if performed
            encoded_body_size: Number of encoded bytes received (from CDP Network.loadingFinished) (compressed size)
            content_encoding: content encoding used for the resource (e.g., gzip, br, etc.)
        Returns:
            dict: the dictionnary completed
        """

        resource_data = {
            "url": resource_url,
            "status_v4Sess": status_v4Sess,
            "status_v6Sess": status_v6Sess,
            "ip_v4Sess": ip_v4Sess,
            "ip_v6Sess": ip_v6Sess,
            "load_time_v4Sess": load_time_v4Sess,
            "load_time_v6Sess": load_time_v6Sess,
            "size_v4Sess": size_v4Sess,
            "size_v6Sess": size_v6Sess,
            "content_length_header_size": content_length_header_size,
            "uri_info": uri_info,
            "info_v4Sess": info_v4Sess,
            "info_v6Sess": info_v6Sess,
            "content_type": content_type,
            "type": resource_type,
            "connection_reused": connection_reused,
            "connection_id": connection_id,
            "dns_time": dns_time,
            "tcp_time": tcp_time,
            "ssl_time": ssl_time,
            "ttfb": ttfb,
            "download_time": download_time,
            "total_time": total_time,
            "server_timing": server_timing,
            "encoded_body_size": encoded_body_size,
            "protocol": protocol,
            "content_encoding": content_encoding,
            "external_dns_answers": external_dns_answers,
            "Chromium_DNS_addr_list": Chromium_DNS_addr_list,
            "connected_ip": connected_ip,
            "connected_ip_version": connected_ip_version,
            "using_quic": using_quic,
            "quic_availability": quic_availability,
            "http_version": http_version,
            "http2_availability": http2_availability,
            "http2_used": http2_used,
            "http1_used": http1_used,
            "Scamper_traceroute_path": Scamper_traceroute_path,
        }
        return resource_data

    @staticmethod
    def create_main_dic(
            homepage=None,
            page_load_time=None,
            status=None,
            a_service=None,
            a_mainPage=0,
            aaaa_mainPage=0,
            aaaa_service=None,
            ping_avg_v4=None,
            ping_avg_v6=None,
            std_ping_v4=None,
            std_ping_v6=None,
            cert_info=None,
            time_taken=None,
            resources=None,
            network_mode=None,
            protocol_mode=None,
            user_agent_profile=None,
            page_context_before=None,
            page_context_after=None,
            context_actions=None):
        """
        Create dictionnary of domain-related metadata

        Args:
            main_page: Final URL used to load the site for this domain. 
            page_load_time: Time for page navigation until browser load event.
            status: Outcome code.
            network_mode: Address-family mode used during collection. Values: dual_stack, ipv4_only, ipv6_only.
            protocol_mode: Protocol mode used during collection. Values: no_http2_no_quic, http2_no_quic, no_http2_quic, http2_quic.
            a_service: Number of IPv4 DNS A records for the input domain.
            aaaa_service: Number of IPv6 DNS AAAA records for the input domain.
            a_mainPage: Number of IPv4 DNS A records for the domain pointing towards the main HTML’s hosting server.
            aaaa_mainPage: Number of IPv6 DNS AAAA records for the domain pointing towards the main HTML’s hosting server.
            ping_avg_v4: Mean ping RTT (ms) to the first resolved IPv4 address. null if unavailable.
            ping_avg_v6: Mean ping RTT (ms) to the first resolved IPv6 address. null if unavailable.
            std_ping_v4: Standard deviation of IPv4 RTTs in ms (jitter).
            std_ping_v6: Standard deviation of IPv6 RTTs in ms (jitter).
            cert_info: notBefore (certificate validity start date), notAfter (certificate validity end date)) and time (Unix timestamp when certificate info was fetched). null on failure.
            time_taken: End-to-end processing time for this domain (navigation + resource processing + overhead). null if interrupted mid-run.
            resources: List of resource metric objects collected for this domain.
            user_agent_profile: Browser profile used for this run (UA, locale, platform, viewport, timezone).
            page_context_before: Page context classification before CMP dismissal.
            page_context_after: Page context classification after CMP dismissal.
            context_actions: Actions taken during page context handling (e.g., "accept_cookie_banner").

        Returns:
            dict: the dictionnary completed
        """

        main_dic = {
            "main_page": homepage,
            "page_load_time": page_load_time,
            "status": status,
            "a_service": a_service,
            "aaaa_service": aaaa_service,
            "a_mainPage": a_mainPage,
            "aaaa_mainPage": aaaa_mainPage,
            "ping_avg_v4": ping_avg_v4,
            "ping_avg_v6": ping_avg_v6,
            "std_ping_v4": std_ping_v4,
            "std_ping_v6": std_ping_v6,
            "cert_info": cert_info,
            "time_taken": time_taken,
            "resources": resources,
            "network_mode": network_mode,
            "protocol_mode": protocol_mode,
            "user_agent_profile": user_agent_profile,
            "page_context_before": page_context_before,
            "page_context_after": page_context_after,
            "context_actions": context_actions,
        }
        return main_dic

    def log_data(self, domain, full_dic):
        """
        Logs data for the given domain. If the domain is not already in the log, initializes
        its entry. If resource details are provided, logs them under the domain.

        Args:
            domain (str): the domain of interest
            full_dic (dict): the data dictionnary to log
        """
        if domain not in self.data_log:
            self.data_log[domain] = full_dic
            log_debug(
                f"Logged data for domain: {domain} (Status: {full_dic.get('status', 'N/A')})")
        else:
            self.data_log[domain] = full_dic
            log_debug(
                f"Updated existing data for domain: {domain} (Time taken: {full_dic.get('time_taken', 'N/A')}, Status: {full_dic.get('status', 'N/A')})")

    @staticmethod
    def read_domains_from_csv(csv_input):
        """
        Reads domains from CSV and supports both input formats:
        1) preprocessed rows with "Domain", "Final URL", and "Status Code"
        2) raw rows with only "Domain"

        Args:
            csv_input (str): path of the csv file being read

        Returns:
            dict: list of domains with optional reachability metadata
        """
        domains = []
        with open(csv_input, mode='r') as file:
            reader = csv.DictReader(file)
            fieldnames = reader.fieldnames or []

            if 'Domain' not in fieldnames:
                raise KeyError(
                    "CSV file format error: 'Domain' column not found.")

            has_preprocessed_columns = (
                'Final URL' in fieldnames and 'Status Code' in fieldnames
            )

            for row in reader:
                domain = (row.get('Domain') or '').strip()
                if not domain:
                    continue

                final_url = None
                status_code = None

                if has_preprocessed_columns:
                    final_url = (row.get('Final URL') or '').strip() or None
                    raw_status = (row.get('Status Code') or '').strip()
                    if raw_status:
                        try:
                            status_code = float(raw_status)
                        except ValueError:
                            status_code = None

                domains.append({
                    'Domain': domain,
                    'Final URL': final_url,
                    'Status Code': status_code
                })
        return domains

    @staticmethod
    def take_n_random_csv(csv_input, csv_output, n):
        """
        Takes randomly n rows from the input csv and saves them into the output file

        Args:
            csv_input (str): path of the csv file being read
            csv_output (str): path of the output csv file to create
            n (int): number of rows to extract
        """
        df = pd.read_csv(csv_input)
        if n > len(df):
            raise ValueError("n is larger than the csv's length")
        random_rows = df.sample(n=n)
        random_rows.to_csv(csv_output, index=False)

    async def save_to_json(self, json_output):
        """
        Saves local data on disk and/or update current data on disk.

        Args:
            json_output (str): file path of the result json

        Returns:
            float: the time spent doing I/O
        """
        def _sync_write():
            try:
                start_time = time.time()
                log_info(
                    f"Saving {len(self.data_log)} domains to {json_output}")

                if os.path.exists(json_output):
                    log_debug(f"Merging with existing data at {json_output}")
                    with open(json_output, 'r') as file:
                        data = json.load(file)
                    merged_data = {**data, **self.data_log}
                else:
                    log_debug(f"Creating new JSON file at {json_output}")
                    merged_data = self.data_log

                # Write to a sibling temp file first, then atomically rename it over the
                # target.  os.replace() is atomic, so a VM shutdown or crash
                # mid-write can never leave the output JSON in a corrupted state — the
                # reader always sees either the previous complete version or the new one.
                tmp_path = json_output + ".tmp"
                with open(tmp_path, 'w') as file:
                    json.dump(merged_data, file, indent=1)
                os.replace(tmp_path, json_output)

                self.data_log.clear()
                end_time = time.time()
                elapsed = end_time - start_time
                log_info(f"Successfully saved data in {elapsed:.2f}s")
                return elapsed
            except json.JSONDecodeError:
                log_error(
                    f"JSON decode error: The file {json_output} is not valid or is corrupted.")
                end_time = time.time()
                return end_time - start_time
            except Exception as e:
                log_exception(
                    f"Unexpected error while saving to JSON: {str(e)}")
                end_time = time.time()
                return end_time - start_time
        return await asyncio.to_thread(_sync_write)

    @staticmethod
    def bytes_to_str(cert_dict):
        """
        Converts the keys and values in a dictionary from bytes to strings when applicable.

        Args:
            cert_dict (dict): A dictionary containing keys and values that may be of bytes type.

        Returns:
            dict: A new dictionary with keys and values converted from bytes to strings if applicable.
        """
        return {key.decode('utf-8'): (value.decode('utf-8') if isinstance(
            value, bytes) else value) for key, value in cert_dict.items()}

class Netquartz:
    """
    Netquartz component

    Attributes:
        playwright (Playwright): Playwright instance to launch the browser and collect data
        browser (Browser): Playwright Browser instance to launch the browser and collect data
        browser_args (list): list of arguments to launch the browser with
        data_handler (DatHandler): instance of DataHandler
        disable_ping (bool): boolean to know if the ping is to be disable
        nb_dom_processed (int): total number of domains currently processed
        write_threshold (int): write rate at which we write data on disk
        page_timeout(int): timeout used for page loading
        total_timeout (int): total timeout to restrict the time taken by the whole processing of 1 domain
        metric_tool (MetricsTool): used for gathering metrics: ping, loadtimes, etc
        io_time (int): total io time spent to write data on disk
        logger (Logger): logger instance used to write log messages
    """

    def __init__(
            self,
            data_handler,
            disable_ping=False,
            write_threshold=WRITE_RATE,
            page_timeout=PAGE_TIMEOUT,
            requests_timeout=MAX_TIMEOUT,
            ping_count=PING_COUNT,
            logger=None,
            network_mode='dual_stack',
            protocol_mode='http2_quic',
            warm_cdn=False,
            shared_cache=None):
        """
        Constructor of the Headless Browser component

        Args:
            data_handler (DataHandler): instance of DataHandler
            disable_ping (int): boolean to know if the ping is to be disable *set to False by default*
            write_threshold (int): write rate at which we write data on disk
            page_timeout (int): timeout used for page loading
            requests_timeout (int): used to instantiate MetricTools
            ping_count (int): used to instantiate MetricTools
            logger (Logger): logger instance used to write log messages
            network_mode (str): network mode - 'ipv4_only', 'ipv6_only', or 'dual_stack'
            protocol_mode (str): protocol mode - 'no_http2_no_quic', 'http2_no_quic', or 'http2_quic' (default)
            warm_cdn (bool): if True, load each page once before measurement to warm CDN edge caches.
                             Pass this flag only on the first condition run of a multi-condition campaign.
        """
        # Playwright/Chromium launch flags.
        # Include network+protocol mode in the filename so that two Netquartz
        # instances created within the same second (url_centric mode) never
        # share the same netlog file path.
        netlog_filename = f"chromium_netlog_{os.getpid()}_{int(time.time())}_{network_mode}_{protocol_mode}.json"
        self.netlog_file = os.path.abspath(netlog_filename)
        self.browser_args = [
            # Capture Chromium network events, parsed later to recover
            # browser-side DNS answers.
            f"--log-net-log={self.netlog_file}",
            "--net-log-capture-mode=Everything",
            "--disable-gpu",
            "--disable-application-cache",
            "--disable-dev-shm-usage",
            "--ignore-certificate-errors",
            "--log-level=3",
            # Additional cache disabling for fresh connections
            "--disk-cache-size=0",
            "--disable-cache",
            "--disable-http-cache",
            "--disable-offline-load-stale-cache",
            "--aggressive-cache-discard"
        ]

        # Configure network mode (IPv4/IPv6)
        if network_mode == 'ipv4_only':
            self.browser_args.append('--disable-ipv6')
        elif network_mode == 'ipv6_only':
            # Namespace enforcement is the primary isolation mechanism.
            # --enable-ipv6 is a secondary Chromium hint (no-op on most builds).
            self.browser_args.append('--enable-ipv6')

        # Configure protocol mode (HTTP2/QUIC)
        if protocol_mode == 'no_http2_no_quic':
            self.browser_args.append('--disable-http2')
            self.browser_args.append('--disable-quic')
        elif protocol_mode == 'http2_no_quic':
            self.browser_args.append('--disable-quic')
        elif protocol_mode == 'no_http2_quic':
            self.browser_args.append('--disable-http2')
        # elif protocol_mode == 'http2_quic': default, no flags needed

        # Playwright instances, created lazily by _ensure_browser().
        self.playwright = None
        self.browser = None

        self.data_handler = data_handler
        self.disable_ping = disable_ping
        self.nb_dom_processed = 0
        self.write_threshold = write_threshold
        self.page_timeout = page_timeout
        self.total_timeout = TOTAL_TIMEOUT
        self.metric_tool = MetricsTool(requests_timeout, ping_count)
        self.io_time = 0
        self.logger = logger
        self.network_mode = network_mode
        self.protocol_mode = protocol_mode
        self.warm_cdn = warm_cdn
        self.shared_cache = shared_cache  # None = fallback to module-level dict
        self.selected_ua_profile = None
        # Domains for which at least one response during the CDN warming pass
        # advertised QUIC/HTTP3 support via the alt-svc header.
        self.quic_domains: set = set()
        # Path to the JSON file used to persist quic_domains across crashes.
        # Set by process_domains() once the output path is known.
        self.quic_domains_file: str | None = None

        log_info(
            f"Netquartz initialized: network_mode={network_mode}, protocol_mode={protocol_mode}, warm_cdn={warm_cdn}")
        log_debug(
            f"Configuration: page_timeout={page_timeout}s, write_threshold={write_threshold}, ping_enabled={not disable_ping}")

    async def _ensure_browser(self):
        """
        Ensure that the async Playwright browser instance is initialized.
        """
        if not self.playwright:
            log_info("Launching Playwright browser instance...")
            self.playwright = await async_playwright().start()
            log_info(
                "Starting Chromium browser with network/protocol configuration...")
            self.browser = await self.playwright.chromium.launch(headless=True, args=self.browser_args)
            log_info("Browser initialized successfully")

    async def _close_browser(self):
        """
        Close the Playwright browser and stop the Playwright runtime.
        This method intentionally does NOT enrich the output JSON from the netlog
        and does NOT delete the netlog file.  The caller is responsible for those
        steps (call Netquartz.enrich_json_with_chromium_dns then os.remove on
        self.netlog_file) so that the netlog is read only after Chromium has
        fully flushed it on exit.

        Used in url_centric mode where a fresh browser is created and destroyed
        for every (URL, condition) pair.
        """
        try:
            if self.browser:
                await self.browser.close()
            if self.playwright:
                await self.playwright.stop()
            log_info("Browser closed (url_centric teardown)")
        except BaseException as e:
            log_error(f"Browser cleanup failed in _close_browser: {str(e)}")
        finally:
            self.browser = None
            self.playwright = None

    async def get_final_url_and_status(self, domain):
        """
        Resolve a domain to its reachable homepage URL and HTTP status code.

        Args:
            domain (str): domain name (e.g., google.com)

        Returns:
            tuple[str, str | None, int]: domain, final URL (or None), HTTP status (or -1)
        """
        try:
            connector = aiohttp.TCPConnector(ssl=False)
            async with aiohttp.ClientSession(connector=connector) as session:
                try:
                    async with session.get(
                        f"https://{domain}",
                        timeout=aiohttp.ClientTimeout(total=10),
                        ssl=False
                    ) as resp:
                        log_debug(
                            f"HTTPS probe for {domain} returned status {resp.status}")
                        return domain, str(resp.url), resp.status
                except Exception as https_error:
                    log_debug(
                        f"HTTPS probe failed for {domain}: {https_error}")
                try:
                    async with session.get(
                        f"http://{domain}",
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        log_debug(
                            f"HTTP fallback for {domain} returned status {resp.status}")
                        return domain, str(resp.url), resp.status
                except Exception as http_error:
                    log_warning(
                        f"Both HTTPS and HTTP probes failed for {domain}")
        except Exception:
            pass
        return domain, None, -1

    @staticmethod
    async def _scamper_single_async(ip: str) -> list:
        """Async wrapper for a single-IP scamper traceroute.
        """
        result = await asyncio.to_thread(Netquartz.scamper_traceroute_batch, [ip])
        return result.get(ip, [])

    @staticmethod
    def scamper_traceroute_batch(ips):
        """Run scamper for all *ips* in a single invocation and return results.

        Flags used:
          -f 2              start at TTL 2 (skip the local router)
          -g 3              stop after 3 consecutive non-responding hops
          -P ICMP-Paris     ICMP Paris-traceroute (avoids per-flow ECMP bias)
          -q 1              one probe per TTL (faster)
          -w 1              1-second reply timeout per probe

        Equivalent CLI:
          scamper -c "trace -f 2 -g 3 -P ICMP-Paris -q 1 -w 1" -i ip1 -i ip2 ...

        Already-cached IPs should be filtered out before calling this method.
        Returns {original_ip: [hop_ip_or_None, ...]}.
        """
        if not ips:
            return {}
        bare_ips = [ip.strip("[]") for ip in ips]
        cmd = ["scamper", "-c", "trace -f 4 -g 3 -P ICMP-Paris -q 1 -w 1"]
        for bare_ip in bare_ips:
            cmd += ["-i", bare_ip]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            log_warning("scamper batch timed out")
            return {ip: [] for ip in ips}
        except FileNotFoundError:
            log_warning("scamper binary not found — traceroute skipped")
            return {ip: [] for ip in ips}
        except Exception as exc:
            log_warning(f"scamper batch invocation failed: {exc}")
            return {ip: [] for ip in ips}

        if result.returncode != 0:
            log_warning(
                f"scamper exited {result.returncode}: {result.stderr[:200]}")

        # Parse text output.  scamper emits one block per target starting with:
        #   "traceroute from <src> to <dst_ip>"        (most common)
        #   "traceroute to <dst_host> (<dst_ip>), ..." (some versions)
        # followed by numbered hop lines:
        #   "  1  192.168.1.1  0.123 ms"  or  "  2  *"
        parsed: dict = {}
        current_bare = None
        current_hops: list = []
        for line in result.stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("traceroute"):
                # Save previous block
                if current_bare is not None:
                    parsed[current_bare] = current_hops
                # Extract destination IP.  Try "... to <host> (<ip>)" first,
                # then fall back to "... to <ip>" (bare IP at end of line).
                m = re.search(r'\bto\s+\S+\s+\((\d[\d.:a-fA-F]+)\)', stripped)
                if not m:
                    m = re.search(r'\bto\s+([\d.:a-fA-F]+)', stripped)
                candidate = m.group(1) if m else None
                current_bare = candidate if candidate in bare_ips else None
                current_hops = []
            elif current_bare is not None:
                parts = stripped.split()
                if len(parts) >= 2 and parts[0].isdigit():
                    hop_ip = parts[1]
                    current_hops.append(hop_ip)
        if current_bare is not None:
            parsed[current_bare] = current_hops

        if not parsed and result.stdout:
            log_warning(
                f"scamper batch: no results parsed. "
                f"stdout[:300]={result.stdout[:300]!r} "
                f"stderr[:200]={result.stderr[:200]!r}"
            )

        # Map back using the original (possibly bracket-wrapped) IP strings.
        return {orig_ip: parsed.get(orig_ip.strip("[]"), []) for orig_ip in ips}

    @staticmethod
    def _scamper_single(ip: str) -> list:
        """Run scamper for a single IP and return the hop list.

        Designed to run in a worker thread; calls scamper_traceroute_batch
        with a one-element list so the parsing logic is shared.
        """
        result = Netquartz.scamper_traceroute_batch([ip])
        return result.get(ip, [])

    @staticmethod
    def extract_timing_metrics(request, response):
        """
        Extracts timing metrics from a Playwright request and response.

        Args:
            request: Playwright request object
            response: Playwright response object
        Returns:
            dict: A dictionary containing the extracted timing metrics, including:
                - dns_time: DNS lookup time in milliseconds
                - tcp_time: TCP connection time in milliseconds
                - ssl_time: SSL/TLS handshake time in milliseconds
                - ttfb: Time to first byte in milliseconds
                - download_time: Content download time in milliseconds
                - total_time: Total request time in milliseconds
                - server_timing: Server-Timing header data if available
        """
        metrics = {
            "dns_time": None,
            "tcp_time": None,
            "ssl_time": None,
            "ttfb": None,
            "download_time": None,
            "total_time": None,
            "server_timing": None,
        }

        try:
            if response:
                timing = response.request.timing

                if timing:
                    # DNS lookup time (domainLookupStart to domainLookupEnd)
                    domain_lookup_start = timing.get('domainLookupStart')
                    domain_lookup_end = timing.get('domainLookupEnd')
                    if domain_lookup_start is not None and domain_lookup_end is not None and domain_lookup_start >= 0:
                        dns_time = domain_lookup_end - domain_lookup_start
                        metrics["dns_time"] = dns_time

                    # Measuring TCP handshake time (connectStart to connectEnd)
                    connect_start = timing.get('connectStart')
                    connect_end = timing.get('connectEnd')
                    if connect_start is not None and connect_end is not None and connect_start >= 0:
                        tcp_time = connect_end - connect_start
                        metrics["tcp_time"] = tcp_time

                    # SSL/TLS handshake time (secureConnectionStart to connectEnd for HTTPS)
                    secure_start = timing.get('secureConnectionStart')
                    if secure_start is not None and connect_end is not None and secure_start >= 0:
                        ssl_time = connect_end - secure_start
                        metrics["ssl_time"] = ssl_time

                    # Time to first byte (requestStart to responseStart)
                    request_start = timing.get('requestStart')
                    response_start = timing.get('responseStart')
                    if request_start is not None and response_start is not None:
                        ttfb = response_start - request_start
                        metrics["ttfb"] = ttfb

                    # Content download time (responseStart to responseEnd)
                    response_end = timing.get('responseEnd')
                    if response_start is not None and response_end is not None:
                        download_time = response_end - response_start
                        metrics["download_time"] = download_time

                    # Total time: from navigation start to response end (includes all processing time in the browser)
                    if response_end is not None and timing.get('startTime') is not None:
                        total_time = response_end
                        metrics["total_time"] = total_time

                # Server-Timing header
                if response and response.headers.get("server-timing"):
                    metrics["server_timing"] = response.headers.get(
                        "server-timing")

        except Exception as e:
            print(f"Error occurred while extracting timing metrics: {e}")

        return metrics

    @staticmethod
    def extract_cdp_timing_metrics(cdp_entry):
        """
        Extracts timing metrics from CDP Network events.

        Args:
            cdp_entry: dict built from Network.requestWillBeSent/responseReceived/loadingFinished
        Returns:
            dict: timing metrics in milliseconds
        """
        metrics = {
            "dns_time": None,
            "tcp_time": None,
            "ssl_time": None,
            "ttfb": None,
            "download_time": None,
            "total_time": None,
            "server_timing": None,
        }

        try:
            timing = cdp_entry.get('response_timing') or {}

            dns_start = timing.get('dnsStart')
            dns_end = timing.get('dnsEnd')
            if dns_start is not None and dns_end is not None and dns_start >= 0 and dns_end >= dns_start:
                metrics["dns_time"] = dns_end - dns_start

            connect_start = timing.get('connectStart')
            connect_end = timing.get('connectEnd')
            if connect_start is not None and connect_end is not None and connect_start >= 0 and connect_end >= connect_start:
                metrics["tcp_time"] = connect_end - connect_start

            ssl_start = timing.get('secureConnectionStart')
            ssl_end = timing.get('connectEnd')
            if ssl_start is not None and ssl_end is not None and ssl_start >= 0 and ssl_end >= ssl_start:
                metrics["ssl_time"] = ssl_end - ssl_start

            request_timestamp = cdp_entry.get('request_timestamp')
            response_timestamp = cdp_entry.get('response_timestamp')
            finished_timestamp = cdp_entry.get('loading_finished_timestamp')

            # Prefer response.timing's internal requestTime baseline when available
            request_time_base = timing.get("requestTime")
            receive_headers_end = timing.get("receiveHeadersEnd")
            if request_time_base is not None and request_timestamp is None:
                request_timestamp = request_time_base
            if request_time_base is not None and receive_headers_end is not None and receive_headers_end >= 0:
                # CDP timing is in seconds with millisecond precision, convert to seconds
                response_timestamp = request_time_base + \
                    (receive_headers_end / 1000)

            if request_timestamp is not None and response_timestamp is not None and response_timestamp >= request_timestamp:
                # Result in milliseconds
                metrics["ttfb"] = (response_timestamp -
                                   request_timestamp) * 1000

            if response_timestamp is not None and finished_timestamp is not None and finished_timestamp >= response_timestamp:
                metrics["download_time"] = (
                    finished_timestamp - response_timestamp) * 1000  # Result in milliseconds

            if request_timestamp is not None and finished_timestamp is not None and finished_timestamp >= request_timestamp:
                # Result in milliseconds
                metrics["total_time"] = (
                    finished_timestamp - request_timestamp) * 1000

            metrics["server_timing"] = cdp_entry.get("server_timing")
        except Exception as e:
            print(f"Error occurred while extracting CDP timing metrics: {e}")

        return metrics

    @staticmethod
    def detect_uri(resource_url):
        """
        Detect if a given resource is a data URI embed resource and extract its details.

        Args:
            resource_url (str): the url of the resource

        Returns:
            str: A string containing details about the URI or None if it's not a data URI.
        """
        if resource_url.startswith("data:"):
            # Find everything after "data:" and before the first ","
            end_index = resource_url.find(',')
            if end_index != -1:
                return resource_url[len("data:"):end_index]
            else:
                return resource_url[len("data:"):]
        else:
            return None

    @staticmethod
    def _normalize_resource_url(resource_url):
        """Normalize resource URL for lookup by stripping fragments."""
        if not resource_url or not isinstance(resource_url, str):
            return None
        return resource_url.split('#', 1)[0]

    @staticmethod
    def enrich_domain_entry_in_memory(data_log: dict, domain: str, netlog_path: str) -> None:
        """Enrich *domain*'s resource entries in *data_log* with Chromium DNS from *netlog_path*.

        In-memory counterpart of enrich_json_with_chromium_dns, used when the
        per-domain disk write is deferred (batched writes via write_rate > 1).
        DNS answers are applied to data_log[domain]['resources'] directly so
        that the data is already enriched when save_to_json() eventually flushes
        the batch to disk.
        """
        if not netlog_path or not os.path.exists(netlog_path):
            return

        try:
            dns_map, quic_map, proto_map, connected_ip_map = parse_chromium_netlog_file(
                netlog_path)
        except Exception:
            return

        if not dns_map and not quic_map and not proto_map and not connected_ip_map:
            return

        domain_data = data_log.get(domain, {})
        resources = domain_data.get('resources')
        if not isinstance(resources, list):
            return

        for resource in resources:
            resource_url = resource.get('url', '')
            normalized_url = Netquartz._normalize_resource_url(resource_url)
            chromium_dns_answers = dns_map.get(
                normalized_url, []) if normalized_url else []
            if not chromium_dns_answers and resource_url:
                chromium_dns_answers = dns_map.get(resource_url, [])
            resource['Chromium_DNS_addr_list'] = chromium_dns_answers
            connected_ip_info = connected_ip_map.get(
                normalized_url) if normalized_url else None
            if connected_ip_info is None and resource_url:
                connected_ip_info = connected_ip_map.get(resource_url)
            if connected_ip_info is not None:
                resource['connected_ip'] = connected_ip_info.get(
                    'connected_ip')
                resource['connected_ip_version'] = connected_ip_info.get(
                    'connected_ip_version')
            quic_info = quic_map.get(
                normalized_url) if normalized_url else None
            if quic_info is None and resource_url:
                quic_info = quic_map.get(resource_url)
            if quic_info is not None:
                resource['using_quic'] = quic_info['using_quic']
                resource['quic_availability'] = quic_info['quic_availability']
            proto_info = proto_map.get(
                normalized_url) if normalized_url else None
            if proto_info is None and resource_url:
                proto_info = proto_map.get(resource_url)
            if proto_info is not None:
                http_version = proto_info['http_version']
                resource['http_version'] = http_version
                resource['http2_availability'] = proto_info['http2_availability']
                resource['http2_used'] = (
                    http_version == 'h2') if http_version is not None else None
                resource['http1_used'] = (
                    http_version == 'http/1.1') if http_version is not None else None

    @staticmethod
    def enrich_json_with_chromium_dns(output_json, netlog_path):
        """
        Enrich result JSON resources with browser DNS answers parsed by parser.py.
        """
        if not netlog_path or not os.path.exists(netlog_path):
            return

        try:
            dns_map, quic_map, proto_map, connected_ip_map = parse_chromium_netlog_file(
                netlog_path)
        except Exception:
            return

        if not dns_map and not quic_map and not proto_map and not connected_ip_map:
            return

        try:
            with open(output_json, 'r', encoding='utf-8') as file:
                data = json.load(file)
        except Exception:
            return

        updated = False
        for _, domain_data in data.items():
            resources = domain_data.get('resources')
            if not isinstance(resources, list):
                continue

            for resource in resources:
                resource_url = resource.get('url', '')
                normalized_url = Netquartz._normalize_resource_url(
                    resource_url)
                chromium_dns_answers = dns_map.get(
                    normalized_url, []) if normalized_url else []

                # Fallback: try raw URL key if parser stored it differently.
                if not chromium_dns_answers and resource_url:
                    chromium_dns_answers = dns_map.get(resource_url, [])

                resource['Chromium_DNS_addr_list'] = chromium_dns_answers

                connected_ip_info = connected_ip_map.get(
                    normalized_url) if normalized_url else None
                if connected_ip_info is None and resource_url:
                    connected_ip_info = connected_ip_map.get(resource_url)
                if connected_ip_info is not None:
                    resource['connected_ip'] = connected_ip_info.get(
                        'connected_ip')
                    resource['connected_ip_version'] = connected_ip_info.get(
                        'connected_ip_version')

                quic_info = quic_map.get(
                    normalized_url) if normalized_url else None
                if quic_info is None and resource_url:
                    quic_info = quic_map.get(resource_url)
                if quic_info is not None:
                    resource['using_quic'] = quic_info['using_quic']
                    resource['quic_availability'] = quic_info['quic_availability']

                proto_info = proto_map.get(
                    normalized_url) if normalized_url else None
                if proto_info is None and resource_url:
                    proto_info = proto_map.get(resource_url)
                if proto_info is not None:
                    http_version = proto_info['http_version']
                    resource['http_version'] = http_version
                    resource['http2_availability'] = proto_info['http2_availability']
                    resource['http2_used'] = (
                        http_version == 'h2') if http_version is not None else None
                    resource['http1_used'] = (
                        http_version == 'http/1.1') if http_version is not None else None

                updated = True

        if updated:
            try:
                tmp_path = output_json + ".tmp"
                with open(tmp_path, 'w', encoding='utf-8') as file:
                    json.dump(data, file, indent=1)
                os.replace(tmp_path, output_json)
            except Exception:
                return

    async def check_quic_support(self, event, domain_name):
        """
        Checks if the domain supports QUIC by looking for alt-svc headers in a lightweight fetch.

        Args:
            event (dict): The event object to check for QUIC support.

        Returns:
            bool: True if QUIC support is detected, False otherwise.
        """
        try:
            response_data = event.get("response") or {}
            headers = response_data.get("headers") or {}
            # Header names in CDP are lower-cased by Chromium, but guard
            # against mixed-case just in case.
            alt_svc = headers.get("alt-svc") or headers.get("Alt-Svc") or ""
            # h3 covers h3, h3-29, h3-Q050, etc.; also match legacy "quic" token.
            if 'h3' in alt_svc or 'quic' in alt_svc:
                self.quic_domains.add(domain_name)
                log_info(
                    f"QUIC support detected for {domain_name} via alt-svc header")

            protocol = response_data.get('protocol') or ""

            if 'h3' in protocol or 'quic' in protocol:
                self.quic_domains.add(domain_name)
                log_info(
                    f"QUIC support detected for {domain_name} via protocol {protocol}")

            # Persist immediately so a crash doesn't lose this result.
            if self.quic_domains_file:
                try:
                    with open(self.quic_domains_file, 'w', encoding='utf-8') as _f:
                        json.dump(list(self.quic_domains), _f)
                except Exception:
                    pass
        except Exception:
            pass
        return False

    async def perform_cdn_warming_pass(self, domain_name, full_url, selected_ua_profile):
        # CDN cache warming pass: load the page once so that CDN edge nodes
        # populate their caches.  Results are discarded; the actual measurement
        # follows in a separate fresh context where the browser cache is empty
        # but the CDN cache is warm.
        #
        # We also opportunistically detect QUIC availability via the alt-svc
        # header in CDP Network.responseReceived events.  Servers advertise
        # h3/QUIC support on the first TCP/TLS connection even though that
        # connection itself won't use QUIC yet.  Any domain whose responses
        # carry a matching alt-svc value is added to self.quic_domains.
        warming_context = await self.browser.new_context(
            ignore_https_errors=True,
            java_script_enabled=True,
            bypass_csp=True,
            user_agent=selected_ua_profile.get("user_agent"),
            locale=selected_ua_profile.get("locale"),
            viewport=selected_ua_profile.get("viewport"),
            timezone_id=selected_ua_profile.get("timezone"),
            storage_state=None,
            service_workers='block',
            offline=False
        )
        warming_page = None
        warming_cdp = None
        try:
            warming_page = await warming_context.new_page()

            # Subscribe to CDP events before navigation so no response is missed.
            warming_cdp = await warming_context.new_cdp_session(warming_page)
            await warming_cdp.send("Network.enable")

            async def on_warming_response_received(event):
                # Skip if we've already detected QUIC support for this domain in a previous event.
                if domain_name in self.quic_domains:
                    return
                await self.check_quic_support(event, domain_name)
            warming_cdp.on("Network.responseReceived",
                           on_warming_response_received)

            await warming_page.goto(full_url, timeout=self.page_timeout * 1000, wait_until='load')
        except Exception:
            pass
        finally:
            if warming_cdp:
                try:
                    if self.browser and self.browser.is_connected():
                        await warming_cdp.detach()
                except Exception:
                    pass
            if warming_page:
                await warming_page.close()
            await warming_context.close()

    async def _connectivity_probe(self, timeout: float = 5.0) -> bool:
        """Probe internet connectivity using an address reachable in this network mode."""
        target = "2606:4700:4700::1111" if self.network_mode == 'ipv6_only' else "1.1.1.1"
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(target, 53), timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, asyncio.TimeoutError):
            return False

    async def process_domain_with_timeout(self, domain_tuple):
        """Wrapper to run process_domain with a total timeout."""
        try:
            await asyncio.wait_for(self.process_domain(domain_tuple), timeout=self.total_timeout)
        except asyncio.TimeoutError:
            domain_name = domain_tuple[0]
            log_warning(
                f"Processing domain {domain_name} timed out after {self.total_timeout+5} seconds")
            self.data_handler.log_data(domain_name, DataHandler.create_main_dic(
                homepage=domain_tuple[1],
                page_load_time=PAGE_TIMEOUT,
                status=-10,
                time_taken=self.total_timeout+5,
                network_mode=self.network_mode,
                protocol_mode=self.protocol_mode))
            raise
        except Exception as e:
            log_error(f"Error processing domain {domain_tuple[0]}: {str(e)}")

    async def process_domain(self, domain_tuple):
        """
        Processes a single domain (async version).
        - Loads the domain in the browser and gathers all resource URLs.
        - Captures network requests for the domain.
        - Logs domain and resource details using the data handler.

        Args:
            domain_tuple [str, str]: (domain_name, queryable_url)
        """
        global _scamper_lock
        if _scamper_lock is None:
            _scamper_lock = asyncio.Lock()

        start_time = time.time()
        mean_ping_v4 = None
        std_ping_v4 = None
        mean_ping_v6 = None
        std_ping_v6 = None
        a_mainPage = None
        aaaa_mainPage = None
        a_service = None
        aaaa_service = None
        ipv4_addr_list = []
        ipv6_addr_list = []
        content_type = final_content_type = None
        status = 200
        context = page = None
        requests_list = []
        responses_map = {}  # Map request URL to response for timing data
        cdp_session = None
        cdp_entries = {}
        cdp_request_ids_by_url = {}
        page_context_before = None
        page_context_after = None
        context_actions = []
        selected_ua_profile = None
        # Tracks (resource_index, bare_ip, subnet_key) for every resource seen
        # this domain.  Used in the post-loop collect phase to patch
        # Scamper_traceroute_path.  subnet_key is the /24-granularity cache key
        # (see _subnet_key()); resources in the same /24 share one traceroute.
        _resource_ip_list: list[tuple[int, str, str]] = []
        # Per-page-load DNS cache: one query per domain, matching Chromium's DNS cache behaviour.
        dns_cache = {}

        try:
            full_url = domain_tuple[1]
            domain_name = domain_tuple[0]
            a_service, aaaa_service = await DnsResolver.get_ipv4_and_ipv6_address_count(
                domain_name)

            cert_info = await MetricsTool.get_certificate_info(domain_name, self.network_mode)

            # Ensure browser is initialized
            await self._ensure_browser()

            selected_ua_profile = random.choice(USER_AGENTS_POOL)
            self.selected_ua_profile = selected_ua_profile
            log_debug(
                f"Using browser profile for {domain_name}: UA={selected_ua_profile.get('user_agent', '<default>')}")

            if self.warm_cdn:
                log_debug(f"CDN warming pass for {domain_name}")
                await self.perform_cdn_warming_pass(domain_name, full_url, selected_ua_profile)

            # Create a new context and page with cache disabled
            # This ensures fresh DNS/TCP/SSL connections for each domain
            context = await self.browser.new_context(
                ignore_https_errors=True,
                java_script_enabled=True,
                bypass_csp=True,
                user_agent=selected_ua_profile.get("user_agent"),
                locale=selected_ua_profile.get("locale"),
                viewport=selected_ua_profile.get("viewport"),
                timezone_id=selected_ua_profile.get("timezone"),
                storage_state=None,
                service_workers='block',
                offline=False
            )
            page = await context.new_page()

            # Subscribe to CDP network events to capture accurate transfer metrics.
            cdp_session = await context.new_cdp_session(page)
            await cdp_session.send("Network.enable")

            def on_request_will_be_sent(event):
                request_id = event.get("requestId")
                request_data = event.get("request") or {}
                if not request_id:
                    return

                entry = cdp_entries.setdefault(request_id, {})
                entry["url"] = request_data.get("url")
                entry["method"] = request_data.get("method")
                entry["resource_type"] = event.get("type")
                entry["request_timestamp"] = event.get("timestamp")

                url = entry.get("url")
                if entry.get("method") == "GET" and url:
                    cdp_request_ids_by_url.setdefault(
                        url, []).append(request_id)

            def on_response_received(event):
                request_id = event.get("requestId")
                response_data = event.get("response") or {}
                if not request_id:
                    return

                entry = cdp_entries.setdefault(request_id, {})
                headers = response_data.get("headers") or {}
                entry["status"] = response_data.get("status")
                entry["protocol"] = response_data.get("protocol")
                entry["remote_ip"] = response_data.get("remoteIPAddress")
                entry["response_timing"] = response_data.get("timing")
                entry["response_timestamp"] = event.get("timestamp")
                entry["content_type"] = headers.get(
                    "content-type") or headers.get("Content-Type")
                entry["content_encoding"] = headers.get(
                    "content-encoding") or headers.get("Content-Encoding")
                entry["server_timing"] = headers.get(
                    "server-timing") or headers.get("Server-Timing")
                entry["connection_reused"] = response_data.get(
                    "connectionReused")
                entry["connection_id"] = response_data.get("connectionId")

            def on_loading_finished(event):
                request_id = event.get("requestId")
                if not request_id:
                    return

                entry = cdp_entries.setdefault(request_id, {})
                # CDP loadingFinished exposes the reliable transfer metrics.
                # Total number of bytes received for this request so far (encoded/compressed size)
                encoded_length = event.get("encodedDataLength")
                entry["encodedBodySize"] = encoded_length
                entry["transferSize"] = encoded_length
                entry["loading_finished_timestamp"] = event.get("timestamp")

            cdp_session.on("Network.requestWillBeSent",
                           on_request_will_be_sent)
            cdp_session.on("Network.responseReceived", on_response_received)
            cdp_session.on("Network.loadingFinished", on_loading_finished)

            # Set up request listener to capture all network requests
            page.on('request', lambda request: requests_list.append(request))

            # Set up response listener to capture responses for timing metrics and IP addresses
            def handle_response(response):
                try:
                    responses_map[response.url] = response
                except Exception:
                    pass

            page.on('response', handle_response)

            antibot_detected = {"value": False}

            # Set up console listener to detect potential anti-bot challenges (e.g., Cloudflare, Turnstile) that could interfere with measurements
            def console_listener(msg):
                text = msg.text.lower()
                if (
                    "turnstile" in text or
                    "private access token" in text or
                    "verify you are human" in text or
                    "cloudflare" in text
                ):
                    antibot_detected["value"] = True

                # Suppress noisy browser preload warnings and set a flag so the main
                # thread can bail out early.  These fire a few seconds after the load
                # event on ad-heavy pages (e.g. nypost.com) and repeat indefinitely.
                if msg.type == "warning" and "preloaded using link preload but not used" in msg.text:
                    log_debug(
                        f"Preload-warning loop detected for {domain_name}: {msg.text}")
                    return  # do not log; suppress repetition

                log_debug(f"[JS console.{msg.type}] {msg.text}")

            page.on("console", console_listener)

            # Navigate to the page with timeout
            start_time_page = time.time()
            # Playwright timeout is in milliseconds
            await page.goto(full_url, timeout=self.page_timeout * 1000, wait_until='load')
            # Override alert to prevent blocking
            await page.evaluate("window.alert = function() {};")
            end_time_page = time.time()
            page_load_time = end_time_page - start_time_page

            # Cap all subsequent un-timed Playwright calls (frame.content(), locator
            # queries, evaluate, etc.) at 5 s so that ad/tracking iframes that are
            # still loading or cross-origin never block the campaign indefinitely.
            # page.goto() above is unaffected because it passes an explicit timeout.
            # NOTE: set_default_timeout() is a SYNC method even in async Playwright —
            # it configures internal state and performs no I/O.
            page.set_default_timeout(5000)

            if not page.is_closed() and self.browser.is_connected():
                try:
                    page_context_before = await FidologyCompat.classify_page_context(page, requests_list)

                    if page_context_before.get("page_type") in {"cmp_blocking", "interstitial", "content_page"}:
                        if await FidologyCompat.handle_locale_suggestion(page):
                            context_actions.append(
                                "locale_suggestion_dismissed")
                        if await FidologyCompat.handle_language_selector(page):
                            context_actions.append(
                                "language_selector_dismissed")
                        if await FidologyCompat.accept_cookie_banner(page, timeout_ms=TIMEOUT_COOKIE):
                            context_actions.append("cookie_banner_clicked")
                        if await FidologyCompat.handle_consent_banners(page):
                            context_actions.append(
                                "iframe_cookie_consent_clicked")

                    # Re-evaluate page context after best-effort handling.
                    page_context_after = await FidologyCompat.classify_page_context(page, requests_list)

                except asyncio.CancelledError:
                    raise  # Propagate cleanly - finally block handles cleanup

                except Exception:
                    # TargetClosedError, TimeoutError from individual Playwright calls, etc.
                    # Log but don't abort — page_context_after may be None, handle that below.
                    log_warning(
                        f"FidologyCompat interaction failed for {domain_name} — continuing with partial context")
                    if page_context_after is None:
                        page_context_after = {
                            "page_type": "unknown", "blocked": False}

            else:
                log_warning(
                    f"Page for {domain_name} is closed or browser disconnected before context handling")
                page_context_after = {"page_type": "unknown", "blocked": False}

            if page_context_after.get("blocked"):
                log_warning(
                    f"Page for {domain_name} remains blocked after context handling: {page_context_after.get('page_type')}")

            if antibot_detected["value"]:
                log_info(f"Anti-bot protection detected via console signals.")
                blocked_domain_data = DataHandler.create_main_dic(
                    homepage=full_url,
                    page_load_time=PAGE_TIMEOUT,
                    status=-9,
                    a_service=a_service,
                    aaaa_service=aaaa_service,
                    a_mainPage=a_mainPage,
                    aaaa_mainPage=aaaa_mainPage,
                    ping_avg_v4=mean_ping_v4,
                    ping_avg_v6=mean_ping_v6,
                    std_ping_v4=std_ping_v4,
                    std_ping_v6=std_ping_v6,
                    cert_info=cert_info,
                    network_mode=self.network_mode,
                    protocol_mode=self.protocol_mode,
                    user_agent_profile=selected_ua_profile,
                    page_context_before=page_context_before,
                    page_context_after=page_context_after,
                    context_actions=context_actions)
                self.data_handler.log_data(
                    domain_name, blocked_domain_data)
                # Skip further processing for this domain, as measurements are likely unreliable.
                return

            # Query Resource Timing API for decodedBodySize (not available via CDP loadingFinished)
            try:
                perf_entries = await page.evaluate("""
                    performance.getEntriesByType('resource').map(e => ({
                        url: e.name,
                        decodedBodySize: e.decodedBodySize
                    }))
                """)
                perf_timing_map = {e['url']: e['decodedBodySize']
                                   for e in perf_entries}
            except Exception:
                perf_timing_map = {}

            resources = []
            first_resource = True

            # Process captured requests and gather metrics for each resource
            for request in requests_list:
                current = time.time()
                if current - start_time >= self.total_timeout:
                    total_timeout_domain_data = DataHandler.create_main_dic(
                        homepage=domain_tuple[1],
                        page_load_time=page_load_time,
                        status=-6,
                        a_service=a_service,
                        aaaa_service=aaaa_service,
                        a_mainPage=a_mainPage,
                        aaaa_mainPage=aaaa_mainPage,
                        ping_avg_v4=mean_ping_v4,
                        ping_avg_v6=mean_ping_v6,
                        std_ping_v4=std_ping_v4,
                        std_ping_v6=std_ping_v6,
                        cert_info=cert_info,
                        time_taken=current - start_time,
                        resources=resources,
                        network_mode=self.network_mode,
                        protocol_mode=self.protocol_mode,
                        user_agent_profile=selected_ua_profile,
                        page_context_before=page_context_before,
                        page_context_after=page_context_after,
                        context_actions=context_actions)
                    self.data_handler.log_data(
                        domain_name, total_timeout_domain_data)
                    return

                if request.method == 'GET':
                    resource_url = request.url
                    resource_type = request.resource_type
                    uri_info = Netquartz.detect_uri(resource_url)
                    resource_v4 = resource_v6 = None
                    load_time_v4Sess = status_v4Sess = size_v4Sess = info_v4Sess = ip_v4Sess = None
                    load_time_v6Sess = status_v6Sess = size_v6Sess = info_v6Sess = ip_v6Sess = None
                    content_length_header_size = None
                    true_ip_v4 = true_ip_v6 = None
                    true_ip_used = None
                    Scamper_traceroute_path = None
                    resource_domain = MetricsTool.get_url_domain(resource_url)
                    log_debug(
                        f"Domain: {domain_name} -  Processing resource: {resource_url} (type: {resource_type})")

                    # Extract timing metrics from CDP response
                    cdp_entry = {}
                    request_ids = cdp_request_ids_by_url.get(resource_url, [])
                    if request_ids:
                        matched_request_id = None
                        # Select the first completed request with coherent ordering.
                        for idx, request_id in enumerate(request_ids):
                            candidate = cdp_entries.get(request_id, {})
                            response_timestamp = candidate.get(
                                "response_timestamp")
                            finished_timestamp = candidate.get(
                                "loading_finished_timestamp")
                            if finished_timestamp is not None and (response_timestamp is None or finished_timestamp >= response_timestamp):
                                matched_request_id = request_id
                                del request_ids[idx]
                                break

                        if matched_request_id:
                            cdp_entry = cdp_entries.get(matched_request_id, {})

                    # Extract timing metrics from CDP when available, fallback to Playwright
                    response = responses_map.get(resource_url)
                    if cdp_entry:
                        timing_metrics = Netquartz.extract_cdp_timing_metrics(
                            cdp_entry)
                    else:
                        timing_metrics = Netquartz.extract_timing_metrics(
                            request, response)
                        # Log a warning if we had to fallback to Playwright timing, as it may be less accurate for failed requests or local resources.
                        # if response:
                        # self.logger.warning("Falling back to Playwright timing for resource: %s", resource_url)

                    # Extract protocol information (h2, http/1.1, h3, etc.)
                    protocol = cdp_entry.get("protocol")
                    if response and not protocol:
                        try:
                            # Get the protocol from response headers (alt-svc for QUIC/h3)
                            protocol = response.headers.get('alt-svc', None)
                            # Try to get protocol from request (Chromium exposes this)
                            if hasattr(response, 'security_details'):
                                security = await response.security_details()
                                if security and hasattr(security, 'protocol'):
                                    protocol = security.get('protocol')
                        except Exception:
                            pass

                    # Identify available compression algorithms from response headers
                    content_encoding = cdp_entry.get("content_encoding")
                    if response and not content_encoding:
                        content_encoding = response.headers.get(
                            'content-encoding', None)

                    if first_resource:
                        a_mainPage, aaaa_mainPage = await DnsResolver.get_ipv4_and_ipv6_address_count(
                            resource_domain)

                    if resource_domain is not None:
                        if resource_domain not in dns_cache:
                            dns_cache[resource_domain] = await DnsResolver.get_all_ipv4_and_ipv6(resource_domain)
                        ipv4_addr_list, ipv6_addr_list = dns_cache[resource_domain]

                    # Extract data from Playwright response
                    if not uri_info and (response or cdp_entry):
                        try:
                            # Prefer CDP remote IP, fallback to Playwright server_addr().
                            true_ip_used = cdp_entry.get("remote_ip")
                            if not true_ip_used and response:
                                # Log a warning if we had to fallback to Playwright server_addr
                                # self.logger.warning("Falling back to Playwright server_addr for resource: %s", resource_url)
                                server_addr = await response.server_addr()
                                if server_addr:
                                    true_ip_used = server_addr.get("ipAddress")
                            # Strip URI-format brackets from IPv6 addresses (e.g. "[2001:db8::1]" -> "2001:db8::1")
                            if true_ip_used:
                                true_ip_used = true_ip_used.strip("[]")

                            # Prefer CDP status, fallback to Playwright status.
                            status_used = cdp_entry.get("status")
                            if status_used is None and response:
                                status_used = response.status

                            # Prefer CDP content-type, fallback to Playwright header.
                            final_content_type = None
                            content_type = cdp_entry.get("content_type")
                            if content_type is None and response:
                                # Log a warning if we had to fallback to Playwright header for content-type
                                # self.logger.warning("Falling back to Playwright header for content-type for resource: %s", resource_url)
                                content_type = response.headers.get(
                                    'content-type', None)
                            if content_type:
                                final_content_type = content_type

                            # response.body() is intentionally not used: it blocks indefinitely
                            # on streaming responses (HLS media, fetch-later beacons, auth redirects, etc.)
                            size_used = perf_timing_map.get(resource_url)
                            content_length_size = None
                            if response:
                                try:
                                    content_length = response.headers.get(
                                        'content-length')
                                    if content_length is not None:
                                        content_length_size = int(
                                            content_length)

                                except Exception:
                                    content_length_size = None
                                    size_used = None

                            # Get load time from timing metrics (total_time includes everything)
                            load_time_used = timing_metrics.get("total_time")

                            # Determine which IP version was used
                            if true_ip_used:
                                Scamper_traceroute_path = None  # filled in post-loop collect phase
                                bare_ip = true_ip_used.strip("[]")
                                # /24 dedup key: all IPs in the same /24 share one traceroute.
                                subnet_key = _subnet_key(bare_ip)

                                _resource_ip_list.append(
                                    (len(resources), bare_ip, subnet_key))
                                if self.shared_cache is not None:
                                    # Atomically reserve the slot.  If another process already claimed it
                                    # (set_if_absent returns False), we skip launching a duplicate task and
                                    # will pick up the result in Site B.
                                    if self.shared_cache.set_if_absent(subnet_key):
                                        # We won the race — launch the task locally, store the result when done.
                                        task = asyncio.create_task(
                                            Netquartz._scamper_single_async(bare_ip))
                                        _scamper_tasks[subnet_key] = task
                                        log_debug(
                                            f"Submitted shared-cache scamper task for subnet {subnet_key}")
                                    # else: another process has it — nothing to do here
                                else:
                                    async with _scamper_lock:
                                        if subnet_key not in _scamper_cache and subnet_key not in _scamper_tasks:
                                            task = asyncio.create_task(
                                                Netquartz._scamper_single_async(bare_ip))
                                            _scamper_tasks[subnet_key] = task
                                            log_debug(
                                                f"Submitted async scamper task for {resource_domain} subnet {subnet_key}")

                                # Check if it's an IPv6 address (contains colons)
                                if ':' in true_ip_used and not true_ip_used.startswith('::ffff:'):
                                    # IPv6 was used
                                    true_ip_v6 = true_ip_used
                                    load_time_v6Sess = load_time_used
                                    status_v6Sess = status_used
                                    size_v6Sess = size_used
                                    content_length_header_size = content_length_size

                                    # Mark IPv4 as not used
                                    if self.network_mode == 'dual_stack' or self.network_mode == 'ipv6_only':
                                        # Get IPv4 address from DNS to show it's available
                                        resource_v4, _ = await DnsResolver.get_ipv4_and_ipv6(resource_domain)
                                        true_ip_v4 = resource_v4
                                        status_v4Sess = 600  # Custom status code for "Available but not used"
                                        info_v4Sess = "IPv4 available but IPv6 was used"
                                else:
                                    # IPv4 was used (or IPv4-mapped IPv6)
                                    if true_ip_used.startswith('::ffff:'):
                                        # IPv4-mapped IPv6 address, extract IPv4
                                        true_ip_v4 = true_ip_used.replace(
                                            '::ffff:', '')
                                    else:
                                        true_ip_v4 = true_ip_used

                                    load_time_v4Sess = load_time_used
                                    status_v4Sess = status_used
                                    size_v4Sess = size_used

                                    # Mark IPv6 as not used
                                    if self.network_mode == 'dual_stack' or self.network_mode == 'ipv6_only':
                                        # Reuse the already-cached IPv6 address (avoids an unbounded
                                        # DNS call — see IPv4 branch above).
                                        resource_v6 = ipv6_addr_list[0] if ipv6_addr_list else None
                                        true_ip_v6 = resource_v6
                                        if resource_v6:
                                            status_v6Sess = 600  # Custom status code for "Available but not used"
                                            info_v6Sess = "IPv6 available but IPv4 was used"
                                        else:
                                            status_v6Sess = 601  # Custom status code for "IPv6 not available"
                                            info_v6Sess = "No IPv6 support (no AAAA records)"

                                # Do ping for first resource
                                if first_resource and not self.disable_ping:
                                    if true_ip_v4:
                                        mean_ping_v4, std_ping_v4 = await self.metric_tool.ping_metrics(true_ip_v4)
                                    if true_ip_v6:
                                        mean_ping_v6, std_ping_v6 = await self.metric_tool.ping_metrics(true_ip_v6, ipv6=True)
                            else:
                                # No server_addr available - resource might have failed or is local
                                if status_used >= 400:
                                    # Error status
                                    if ':' in resource_url or self.network_mode == 'ipv6_only':
                                        status_v6Sess = status_used
                                        info_v6Sess = f"Request failed with status {status_used}"
                                    else:
                                        status_v4Sess = status_used
                                        info_v4Sess = f"Request failed with status {status_used}"

                        except Exception as e:
                            # Handle any errors in extracting response data
                            info_v4Sess = f"Error extracting response data: {str(e)}"
                            status_v4Sess = -5

                    first_resource = False
                    resources.append(
                        DataHandler.create_resource_dic(
                            resource_url=resource_url,
                            status_v4Sess=status_v4Sess,
                            status_v6Sess=status_v6Sess,
                            ip_v4Sess=true_ip_v4,
                            ip_v6Sess=true_ip_v6,
                            load_time_v4Sess=load_time_v4Sess,
                            load_time_v6Sess=load_time_v6Sess,
                            size_v4Sess=size_v4Sess,
                            size_v6Sess=size_v6Sess,
                            content_length_header_size=content_length_header_size,
                            uri_info=uri_info,
                            info_v4Sess=info_v4Sess,
                            info_v6Sess=info_v6Sess,
                            resource_type=resource_type,
                            content_type=final_content_type,
                            connection_reused=cdp_entry.get(
                                "connection_reused"),
                            connection_id=cdp_entry.get("connection_id"),
                            dns_time=timing_metrics["dns_time"],
                            tcp_time=timing_metrics["tcp_time"],
                            ssl_time=timing_metrics["ssl_time"],
                            ttfb=timing_metrics["ttfb"],
                            download_time=timing_metrics["download_time"],
                            total_time=timing_metrics["total_time"],
                            server_timing=timing_metrics["server_timing"],
                            encoded_body_size=cdp_entry.get("encodedBodySize"),
                            protocol=protocol,
                            content_encoding=content_encoding,
                            external_dns_answers={
                                "ipv4": ipv4_addr_list,
                                "ipv6": ipv6_addr_list
                            },
                            Chromium_DNS_addr_list=[],
                            connected_ip=None,
                            connected_ip_version=None,
                            using_quic=None,
                            quic_availability=None,
                            http_version=None,
                            http2_availability=None,
                            http2_used=None,
                            http1_used=None,
                            Scamper_traceroute_path=Scamper_traceroute_path))

            # --------------------------------------------------------------- #
            # Collect async scamper results (post resource-loop)              #
            # Most traceroutes are already done; we only wait for stragglers. #
            # --------------------------------------------------------------- #
            if _resource_ip_list:
                for res_idx, bare_ip, subnet_key in _resource_ip_list:
                    if self.shared_cache is not None:
                        cached = self.shared_cache.get(
                            subnet_key)   # _MISSING | None | [hops]
                        if not isinstance(cached, _MissingSentinel) and cached is not None:
                            hops = cached           # already resolved by us or another process
                        elif subnet_key in _scamper_tasks:
                            # We own this task — await it, then write back to the shared cache
                            remaining = max(
                                1.0, self.total_timeout - (time.time() - start_time))
                            try:
                                hops = await asyncio.wait_for(
                                    asyncio.shield(_scamper_tasks[subnet_key]), timeout=remaining
                                )
                                # publish to all processes
                                self.shared_cache.set(subnet_key, hops)
                                _scamper_tasks.pop(subnet_key, None)
                            except asyncio.TimeoutError:
                                hops = None
                            except Exception as exc:
                                hops = None
                        else:
                            # Another process owns the task — poll briefly
                            import asyncio as _aio
                            deadline = time.time() + 30   # at most 30s
                            hops = None
                            while time.time() < deadline:
                                cached = self.shared_cache.get(subnet_key)
                                if not isinstance(cached, _MissingSentinel) and cached is not None:
                                    hops = cached
                                    break
                                await _aio.sleep(0.5)
                    else:
                        # original module-level path (no shared cache)
                        if subnet_key in _scamper_cache:
                            hops = _scamper_cache[subnet_key]
                        elif subnet_key in _scamper_tasks:
                            remaining = max(
                                1.0, self.total_timeout - (time.time() - start_time))
                            try:
                                hops = await asyncio.wait_for(
                                    asyncio.shield(_scamper_tasks[subnet_key]), timeout=remaining
                                )
                                _scamper_cache[subnet_key] = hops
                                _scamper_tasks.pop(subnet_key, None)
                            except asyncio.TimeoutError:
                                log_warning(
                                    f"Async scamper timed out for {bare_ip} (subnet {subnet_key}) after waiting {remaining:.1f}s")
                                hops = None
                            except Exception as exc:
                                log_warning(
                                    f"Async scamper task failed for {bare_ip} (subnet {subnet_key}): {exc}")
                                hops = None
                        else:
                            hops = None
                    if res_idx < len(resources):
                        resources[res_idx]["Scamper_traceroute_path"] = hops

            end_time = time.time()
            full_domain_data = DataHandler.create_main_dic(
                homepage=full_url,
                page_load_time=page_load_time,
                status=status,
                a_service=a_service,
                aaaa_service=aaaa_service,
                a_mainPage=a_mainPage,
                aaaa_mainPage=aaaa_mainPage,
                ping_avg_v4=mean_ping_v4,
                ping_avg_v6=mean_ping_v6,
                std_ping_v4=std_ping_v4,
                std_ping_v6=std_ping_v6,
                cert_info=cert_info,
                time_taken=end_time - start_time,
                resources=resources,
                network_mode=self.network_mode,
                protocol_mode=self.protocol_mode,
                user_agent_profile=selected_ua_profile,
                page_context_before=page_context_before,
                page_context_after=page_context_after,
                context_actions=context_actions)
            self.data_handler.log_data(domain_name, full_domain_data)

        except PlaywrightTimeout as e:
            log_error(
                f"Playwright timeout while processing {domain_tuple[0]}: Page load exceeded {PAGE_TIMEOUT}s")
            timeout_domain_data = DataHandler.create_main_dic(
                homepage=full_url,
                page_load_time=PAGE_TIMEOUT,
                status=-1,
                a_service=a_service,
                aaaa_service=aaaa_service,
                a_mainPage=a_mainPage,
                aaaa_mainPage=aaaa_mainPage,
                ping_avg_v4=mean_ping_v4,
                ping_avg_v6=mean_ping_v6,
                std_ping_v4=std_ping_v4,
                std_ping_v6=std_ping_v6,
                cert_info=cert_info,
                network_mode=self.network_mode,
                protocol_mode=self.protocol_mode,
                user_agent_profile=selected_ua_profile,
                page_context_before=page_context_before,
                page_context_after=page_context_after,
                context_actions=context_actions)
            self.data_handler.log_data(
                domain_name, timeout_domain_data)

        except PlaywrightError as e:
            error_str = str(e)
            if "net::ERR_INTERNET_DISCONNECTED" in error_str or "NS_ERROR_OFFLINE" in error_str:
                # Handle the internet disconnected scenario
                log_warning(
                    f"Internet disconnected detected while processing {domain_tuple[0]}")
                noNetwork_domain_data = DataHandler.create_main_dic(
                    homepage=full_url,
                    status=-2,
                    network_mode=self.network_mode,
                    protocol_mode=self.protocol_mode,
                    user_agent_profile=selected_ua_profile,
                    page_context_before=page_context_before,
                    page_context_after=page_context_after,
                    context_actions=context_actions)
                self.data_handler.log_data(domain_name, noNetwork_domain_data)
                if not await self.handle_no_internet():
                    # Gave up waiting — mark as permanently failed so the retry loop stops
                    self.data_handler.data_log[domain_name]['status'] = -8
            elif "net::ERR_NAME_NOT_RESOLVED" in error_str:
                # DNS resolution failure — probe 1.1.1.1:53 to distinguish "no internet"
                # from "domain genuinely has no DNS record".
                _internet_up = False
                try:
                    _internet_up = await self._connectivity_probe(timeout=3)
                except (OSError, asyncio.TimeoutError):
                    pass

                if not _internet_up:
                    log_warning(
                        f"Internet disconnected detected (via ERR_NAME_NOT_RESOLVED) while processing {domain_tuple[0]}")
                    noNetwork_domain_data = DataHandler.create_main_dic(
                        homepage=full_url,
                        status=-2,
                        network_mode=self.network_mode,
                        protocol_mode=self.protocol_mode,
                        user_agent_profile=selected_ua_profile,
                        page_context_before=page_context_before,
                        page_context_after=page_context_after,
                        context_actions=context_actions)
                    self.data_handler.log_data(
                        domain_name, noNetwork_domain_data)
                    if not await self.handle_no_internet():
                        self.data_handler.data_log[domain_name]['status'] = -8
                else:
                    log_warning(
                        f"DNS resolution failed for {domain_tuple[0]} (domain unreachable, internet is up)")
                    dns_fail_data = DataHandler.create_main_dic(
                        homepage=full_url,
                        status=-3,
                        network_mode=self.network_mode,
                        protocol_mode=self.protocol_mode,
                        user_agent_profile=selected_ua_profile,
                        page_context_before=page_context_before,
                        page_context_after=page_context_after,
                        context_actions=context_actions)
                    self.data_handler.log_data(domain_name, dns_fail_data)
            elif "net::ERR_NETWORK_CHANGED" in error_str:
                # Network change mid-request — probe 1.1.1.1:53 to tell apart:
                #   - truly offline (probe fails)  → block in handle_no_internet(), status -2
                #   - transient change (probe ok)   → status -4, reconnect loop retries shortly
                _internet_up_nc = False
                try:
                    _internet_up_nc = await self._connectivity_probe(timeout=3)
                except (OSError, asyncio.TimeoutError):
                    pass

                if not _internet_up_nc:
                    log_warning(
                        f"Internet disconnected detected (via ERR_NETWORK_CHANGED) while processing {domain_tuple[0]}")
                    noNetwork_domain_data = DataHandler.create_main_dic(
                        homepage=full_url,
                        status=-2,
                        network_mode=self.network_mode,
                        protocol_mode=self.protocol_mode,
                        user_agent_profile=selected_ua_profile,
                        page_context_before=page_context_before,
                        page_context_after=page_context_after,
                        context_actions=context_actions)
                    self.data_handler.log_data(
                        domain_name, noNetwork_domain_data)
                    if not await self.handle_no_internet():
                        self.data_handler.data_log[domain_name]['status'] = -8
                else:
                    log_warning(
                        f"Network change detected while processing {domain_tuple[0]} (transient, internet still up)")
                    network_change_data = DataHandler.create_main_dic(
                        homepage=full_url,
                        status=-4,
                        network_mode=self.network_mode,
                        protocol_mode=self.protocol_mode,
                        user_agent_profile=selected_ua_profile,
                        page_context_before=page_context_before,
                        page_context_after=page_context_after,
                        context_actions=context_actions)
                    self.data_handler.log_data(
                        domain_name, network_change_data)
            else:
                log_error(
                    f"Playwright error while processing {domain_tuple[0]}: {error_str}")
                alert_domain_data = DataHandler.create_main_dic(
                    homepage=full_url,
                    status=-7,
                    network_mode=self.network_mode,
                    protocol_mode=self.protocol_mode,
                    user_agent_profile=selected_ua_profile,
                    page_context_before=page_context_before,
                    page_context_after=page_context_after,
                    context_actions=context_actions)
                self.data_handler.log_data(domain_name, alert_domain_data)
        except asyncio.CancelledError:
            # Let task cancellation propagate cleanly — do NOT swallow it.
            # The finally block still runs to clean up browser resources.
            log_warning(f"Processing of {domain_tuple[0]} was cancelled")
            raise
        except Exception as e:
            log_exception(
                f"Unexpected error while processing domain {domain_tuple[0]}")
        except BaseException as e:
            # KeyboardInterrupt and SystemExit: log, then let the finally block
            # clean up before re-raising so the campaign loop can handle it.
            log_warning(
                f"Interrupted while processing {domain_tuple[0]} — domain will be skipped")
            raise
        finally:
            try:
                if cdp_session:
                    try:
                        # If the browser is still connected, detach cleanly.
                        # If not (timeout tore it down), skip — the session is already dead.
                        if self.browser and self.browser.is_connected():
                            await asyncio.wait_for(cdp_session.detach(), timeout=1)
                    except Exception:
                        pass
                if page:
                    try:
                        await asyncio.wait_for(page.close(), timeout=1)
                    except Exception:
                        pass
                if context:
                    try:
                        await asyncio.wait_for(context.close(), timeout=1)
                    except Exception:
                        pass
            except BaseException:
                pass

    def should_write_on_disk(self, nb_dom_processed_since_last_write):
        """
        Check if the writing threshold is reached and write local data on disk if so.

        Args:
            nb_dom_processed_since_last_write (int): the number of domains that have been processed since the last disk write

        Returns:
            bool: True if you should write current data on disk, else False
        """
        if nb_dom_processed_since_last_write == self.write_threshold:
            return True
        else:
            return False

    async def handle_no_internet(self, poll_interval: int = 30, max_wait: int = 600):
        """
        Suspend until internet connectivity is restored, polling every *poll_interval*
        seconds (default 30 s).  Uses a lightweight TCP connect to 1.1.1.1:53
        rather than launching a full browser.
        """
        deadline = time.time() + max_wait
        log_info(
            "Internet appears disconnected — waiting for connectivity to be restored…")
        while True:
            try:
                _internet_up = await self._connectivity_probe(timeout=3)
                if _internet_up:
                    log_info("Internet connectivity restored!")
                    return True
            except (OSError, asyncio.TimeoutError):
                if time.time() >= deadline:
                    log_error(
                        "Waited for internet to be restored for 10 minutes — giving up.")
                    return False
                log_info(f"Still no internet — retrying in {poll_interval}s…")
                await asyncio.sleep(poll_interval)

    async def process_domains(self, domains_csv, output_json):
        """
        Processes all domains from the CSV file (async version).

        Args:
            domains_csv (str): path of the input csv file
            output_json (str): the output file path
        """
        global _scamper_lock
        if _scamper_lock is None:
            _scamper_lock = asyncio.Lock()

        try:
            nb_dom_processed_since_last_write = 0
            domains = self.data_handler.read_domains_from_csv(domains_csv)
            nb_to_process = len(domains)
            self.nb_dom_processed = 0
            queue_times = []

            # Derive a stable path for the QUIC-domains cache file so it
            # survives crashes and restarts.  The file is written every time
            # a new QUIC domain is detected; it is loaded here so that a
            # restarted run does not re-probe already-confirmed domains.
            self.quic_domains_file = output_json.replace(
                '.json', '_quic_domains.json')
            if os.path.exists(self.quic_domains_file):
                try:
                    with open(self.quic_domains_file, 'r', encoding='utf-8') as _f:
                        self.quic_domains = set(json.load(_f))
                    log_info(
                        f"Loaded {len(self.quic_domains)} QUIC domain(s) from {self.quic_domains_file}")
                except Exception:
                    log_warning(
                        "Could not load QUIC domains cache — starting fresh.")
                    self.quic_domains = set()

            log_info(
                f"Starting to process {nb_to_process} domains from {domains_csv}")

            for entry in domains:
                domain = entry['Domain']
                final_url = entry.get('Final URL')
                status_code = entry.get('Status Code')

                if final_url is None or status_code is None:
                    _, final_url, status_code = await self.get_final_url_and_status(domain)

                if status_code != 200 or not final_url:
                    log_debug(f"Skipping {domain}: probe status={status_code}")
                    continue

                domain_tuple = (domain, final_url)
                start = time.time()
                for _reconnect_attempt in range(MAX_RECONNECT_RETRIES + 1):
                    await self.process_domain(domain_tuple)
                    _logged = self.data_handler.data_log.get(domain)
                    _status = _logged.get(
                        'status') if _logged is not None else None
                    if (_status in (-2, -3, -4)
                            and _reconnect_attempt < MAX_RECONNECT_RETRIES):
                        _reason = {-2: "reconnection", -3: "DNS failure", -
                                   4: "network change"}.get(_status, "transient error")
                        log_info(
                            f"[{_reconnect_attempt + 1}/{MAX_RECONNECT_RETRIES}] {domain} "
                            f"[{self.network_mode}/{self.protocol_mode}] "
                            f"{_reason} result — retrying "
                            f"(attempt {_reconnect_attempt + 1}/{MAX_RECONNECT_RETRIES})"
                        )
                        del self.data_handler.data_log[domain]
                    else:
                        break
                end = time.time()
                queue_times.append(end - start)
                self.nb_dom_processed += 1
                nb_dom_processed_since_last_write += 1
                log_info(
                    f"Processed {self.nb_dom_processed}/{nb_to_process} domains")
                if self.should_write_on_disk(nb_dom_processed_since_last_write):
                    self.io_time += await asyncio.shield(self.data_handler.save_to_json(output_json))
                    nb_dom_processed_since_last_write = 0
                nb_remaining = nb_to_process - self.nb_dom_processed
                eat = (sum(queue_times) / len(queue_times)) * \
                    nb_remaining if queue_times else 0
                log_info(
                    f"Progress: {self.nb_dom_processed}/{nb_to_process} | EAT: {eat:.0f}s | MAT: {nb_remaining*TOTAL_TIMEOUT:.0f}s")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log_exception(f"Exception in process_domains")
        finally:
            # Clean up browser and playwright instances
            try:
                if self.browser:
                    log_info("Closing Chromium browser...")
                    await self.browser.close()
                if self.playwright:
                    log_info("Stopping Playwright...")
                    await self.playwright.stop()
                log_info("Browser cleanup completed successfully")
            except Exception as e:
                log_error(f"Browser cleanup failed: {str(e)}")

            finally:
                self.browser = None
                self.playwright = None

            # Parse Chromium NetLog once browser has closed and enrich resource entries
            # with browser-side DNS answers when available.
            # Offload the heavy netlog parse to a thread so the event loop stays free.
            await asyncio.to_thread(
                Netquartz.enrich_json_with_chromium_dns, output_json, self.netlog_file
            )
            # Delete netlog now that DNS enrichment is complete
            if self.netlog_file and os.path.exists(self.netlog_file):
                try:
                    os.remove(self.netlog_file)
                except OSError:
                    pass

# ---------------------------------------------------------------------------
# For Python-side DNS (DnsResolver.*), we now use dns.asyncresolver with
# explicit record types (A / AAAA), so no global socket filtering is needed.
# Chromium runs as a separate process and is unaffected by Python's socket
# regardless.
# ---------------------------------------------------------------------------


class DnsResolver:
    """
    Async DNS resolver component.
    """

    @staticmethod
    async def get_ipv4_and_ipv6(domain):
        """
        Get the first IPv4 and IPv6 (if available) addresses of the domain.

        Uses dns.asyncresolver with explicit record types.

        Args:
            domain (str): domain name (e.g., www.google.com)

        Returns:
            tuple[str|None, str|None]: IPv4 address, IPv6 address
        """
        ipv4 = None
        ipv6 = None
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 1
        resolver.timeout = 1
        try:
            ans = await resolver.resolve(domain, 'A')
            ipv4 = ans[0].address
        except Exception:
            pass
        try:
            ans = await resolver.resolve(domain, 'AAAA')
            ipv6 = ans[0].address
            if ipv6 and ipv6.startswith("::ffff:"):
                ipv6 = None
        except Exception:
            pass
        return ipv4, ipv6

    @staticmethod
    async def get_all_ipv4_and_ipv6(domain):
        """
        Get all IPv4 and IPv6 addresses available for the domain using direct DNS queries.

        Args:
            domain (str): The domain name (e.g., www.google.com)

        Returns:
            tuple[list, list]: all A record addresses (IPv4), all AAAA record addresses (IPv6)
        """
        ipv4_list = []
        ipv6_list = []
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 1
        resolver.timeout = 1

        try:
            answers = await resolver.resolve(domain, 'A')
            ipv4_list = [rdata.address for rdata in answers]
        except Exception:
            pass

        try:
            answers = await resolver.resolve(domain, 'AAAA')
            ipv6_list = [rdata.address for rdata in answers]
        except Exception:
            pass

        return ipv4_list, ipv6_list

    @staticmethod
    async def get_ipv4_and_ipv6_address_count(domain):
        """
        Get the count of unique IPv4 and IPv6 addresses available for the domain.

        Args:
            domain (str): The domain name (e.g., www.google.com)

        Returns:
            tuple[int, int]: number of A records, number of AAAA records
        """
        nb_v4 = 0
        nb_v6 = 0
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 1
        resolver.timeout = 1

        try:
            answers_ipv4 = await resolver.resolve(domain, 'A')
            nb_v4 = len(answers_ipv4)
        except Exception:
            nb_v4 = -1

        try:
            answers_ipv6 = await resolver.resolve(domain, 'AAAA')
            nb_v6 = len(answers_ipv6)
        except Exception:
            nb_v6 = -1

        return nb_v4, nb_v6


class MetricsTool:
    """
    The MetricsTool component: responsible for the collecting of ping metrics, load times (ipv4 and ipv6), certificates information.
    """

    def __init__(self, requests_timeout=MAX_TIMEOUT, ping_count=PING_COUNT):
        """
        Constructor of the MetricsTool component

        Args:
           requests_timeout (int): timeout used for the resources loading times
           ping_count (int): number of pings to perform
        """
        self.ping_count = ping_count
        self.requests_timeout = requests_timeout

    @staticmethod
    def get_url_domain(url):
        """
        Extract the domain part of a URL

        Args:
            url (str): URL

        Returns:
            str: domain part of the url
        """
        return urlparse(url).netloc

    @staticmethod
    async def get_certificate_info(domain, network_mode):
        """
        Get some certificate information about the domain.

        Args:
            domain (str): domain of interest

        Returns:
            dict | None: certificate info dict, or None on failure
        """
        def _sync_get_cert():
            try:
                if network_mode == 'ipv6_only':
                    context = ssl.create_default_context()

                    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                        sock.settimeout(1)
                        sock.connect((domain, 443))
                        with context.wrap_socket(sock, server_hostname=domain) as ssock:
                            cert = ssock.getpeercert(binary_form=True)
                        x509 = crypto.load_certificate(
                            crypto.FILETYPE_ASN1, cert)
                        return {
                            "notBefore": x509.get_notBefore().decode("utf-8"),
                            "notAfter": x509.get_notAfter().decode("utf-8"),
                            "time": time.time()
                        }
                else:
                    cert = ssl.get_server_certificate((domain, 443), timeout=1)
                    x509 = crypto.load_certificate(crypto.FILETYPE_PEM, cert)
                    return {
                        "notBefore": x509.get_notBefore().decode("utf-8"),
                        "notAfter": x509.get_notAfter().decode("utf-8"),
                        "time": time.time()
                    }
            except Exception:
                return None

        return await asyncio.to_thread(_sync_get_cert)

    async def ping_metrics(self, ip, ipv6=False):
        """
        Returns the mean ping time and standard deviation towards ip.

        Args:
            ip (str): target IP address
            ipv6 (bool): True if the address is IPv6

        Returns:
            tuple[float|None, float|None]: mean ping ms, std dev ms
        """
        try:
            is_windows = platform.system().lower() == 'windows'
            param = '-n' if is_windows else '-c'
            command = 'ping'
            if ipv6:
                command = 'ping' if (
                    is_windows or platform.system().lower() == 'linux') else 'ping6'
            cmd = [command, param, str(self.ping_count), ip]
            if not is_windows:
                # 0.2 s between probes (default 1 s saves ~4 s per call)
                cmd += ['-i', '0.2']

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()   # drain so the process exits cleanly
                return None, None

            response = stdout.decode('utf-8', errors='replace')
            match = re.search(
                r"(\d+\.\d+)/(\d+\.\d+)/(\d+\.\d+)/(\d+\.\d+)", response)
            if match:
                avg_time = float(match.group(2))
                std_dev = float(match.group(4))
                return avg_time, std_dev
            else:
                return None, None
        except Exception as e:
            print(str(e))
            return None, None


class GUIApp:
    """
    Graphical User Interface Component
    """

    def __init__(self):

        self.window = tk.Tk()
        self.window.title("NetQuartz Interface")

        # Select CSV File
        self.btn_select_file = tk.Button(
            self.window, text="Select CSV", command=self.select_file)
        self.btn_select_file.pack(pady=20)

        self.lbl_filename = tk.Label(self.window, text="No file selected.")
        self.lbl_filename.pack(pady=10)

        # Output JSON File Name Entry
        self.lbl_output_json = tk.Label(
            self.window, text="Output JSON file name:")
        self.lbl_output_json.pack(pady=5)

        self.entry_output_json = tk.Entry(self.window)
        self.entry_output_json.insert(0, "data_log.json")
        self.entry_output_json.pack(pady=5)

        # Start processing button
        self.btn_start = tk.Button(
            self.window,
            text="Start Processing",
            command=self.start_processing)
        self.btn_start.pack(pady=20)

        self.lbl_status = tk.Label(self.window, text="", fg="red")
        self.lbl_status.pack(pady=10)

        # Time taken label
        self.lbl_time_taken = tk.Label(self.window, text="")
        self.lbl_time_taken.pack(pady=10)

        # Output rendering
        self.tree = ttk.Treeview(self.window, columns=("Data"))
        self.tree.heading("#0", text="Domain")
        self.tree.heading("Data", text="Details")
        self.tree.pack(pady=20, padx=10, fill=tk.BOTH, expand=True)
        self.tree.bind("<Double-1>", self.on_treeview_double_click)

        self.window.mainloop()

    def select_file(self):
        file_path = filedialog.askopenfilename(
            filetypes=[("CSV files", "*.csv")])
        if file_path:
            self.lbl_filename.config(text=file_path)

    def start_processing(self):
        file_path = self.lbl_filename.cget("text")
        if file_path == "No file selected.":
            messagebox.showerror("Error", "Please select a CSV file.")
            return

        output_json_file = self.entry_output_json.get()

        self.lbl_status.config(text="Processing...")

        threading.Thread(target=self.execute_main, args=(
            file_path, output_json_file)).start()

    def execute_main(self, csv_path, output_json):
        async def _async_main():
            data_handler = DataHandler()
            nq = Netquartz(data_handler, True, write_threshold=1)
            await nq.process_domains(csv_path, output_json)
            await data_handler.save_to_json(output_json)

        start_time = time.time()
        asyncio.run(_async_main())
        end_time = time.time()

        self.window.after(0, self.update_gui_after_processing,
                          end_time - start_time)

        with open(output_json, "r") as f:
            data = json.load(f)
            self.populate_treeview(data)

    def populate_treeview(self, data):
        for item in self.tree.get_children():
            self.tree.delete(item)

        for domain, domain_data in data.items():
            domain_id = self.tree.insert("", "end", text=domain)
            for key, value in domain_data.items():
                if key != "resources":
                    self.tree.insert(domain_id, "end",
                                     text=key, values=(value,))
                else:
                    resources_id = self.tree.insert(
                        domain_id, "end", text="Resources")
                    for resource in value:
                        resource_id = self.tree.insert(
                            resources_id, "end", text=resource.get("url", ""))
                        for k, v in resource.items():
                            self.tree.insert(
                                resource_id, "end", text=k, values=(v,))

    def on_treeview_double_click(self, event):
        item_id = self.tree.selection()[0]
        if self.tree.item(item_id, "open"):
            self.tree.item(item_id, open=False)
        else:
            self.tree.item(item_id, open=True)

    def update_gui_after_processing(self, time_taken):
        self.lbl_time_taken.config(
            text=f"Time taken: {time_taken:.2f} seconds")
        self.lbl_status.config(text="Processing completed!")
        messagebox.showinfo("Success", "Processing completed!")


def main(gui=False, disable_ping=False, input_csv='input_file', network_mode='dual_stack', protocol_mode='http2_quic', warm_cdn=False):
    """
    Main script of NetQuartz

    Args:
            gui (bool): boolean to activate or not the GUI
            disable_ping (bool): boolean to deactivate or not the ping feature
            input_csv (str): input csv file to process
            warm_cdn (bool): perform a CDN warming pass before each measurement
    """
    if gui:
        app = GUIApp()
    else:
        if input_csv.endswith('.csv'):
            start_time = time.time()
            data_handler = DataHandler()
            netquartz = Netquartz(
                data_handler,
                disable_ping=disable_ping,
                write_threshold=WRITE_RATE,
                page_timeout=PAGE_TIMEOUT,
                requests_timeout=MAX_TIMEOUT,
                network_mode=network_mode,
                protocol_mode=protocol_mode,
                warm_cdn=warm_cdn)
            base_name = input_csv.replace('.csv', '')
            # Append network mode to output filename for clarity
            output_file = f"{base_name}_{network_mode}_{protocol_mode}.json"
            print(f"Running in {network_mode} mode with {protocol_mode}...")

            async def _run():
                await netquartz.process_domains(input_csv, output_file)
                netquartz.io_time += await data_handler.save_to_json(output_file)
            asyncio.run(_run())
            end_time = time.time()
            print(f"Time taken: {end_time - start_time:.2f} seconds")
            print(f"Results saved to: {output_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="NetQuartz: Network performance measurement tool with IPv4/IPv6 mode support"
    )
    parser.add_argument("-gui", action="store_true", help="Enable GUI mode")
    parser.add_argument("-dp", "--disableping",
                        action="store_true", help="Disable Ping mode")
    parser.add_argument("-i", "--input", type=str,
                        default='input_file', help="Input CSV file name")
    parser.add_argument("-nm", "--networkmode", type=str,
                        choices=['dual_stack', 'ipv4_only', 'ipv6_only'],
                        default='dual_stack', help="Network mode: ipv4_only, ipv6_only, or dual_stack (default)")
    parser.add_argument("-pm", "--protocolmode", type=str,
                        choices=['no_http2_no_quic', 'http2_no_quic',
                                 'no_http2_quic', 'http2_quic'],
                        default='http2_quic', help="Protocol mode: no_http2_no_quic, http2_no_quic, no_http2_quic, or http2_quic (default)")
    parser.add_argument("--warm-cdn", action="store_true",
                        help="Perform a CDN warming pass before measuring each domain. "
                             "Use only on the first condition in a multi-condition campaign.")
    args = parser.parse_args()
    main(args.gui, args.disableping, args.input,
         args.networkmode, args.protocolmode, args.warm_cdn)
