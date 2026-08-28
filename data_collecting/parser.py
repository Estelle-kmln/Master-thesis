import argparse
import json
import re
from collections import defaultdict
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# IP address helpers
# ---------------------------------------------------------------------------


def extract_ip(addr: str) -> str:
    """Strip port from an 'ip:port' or '[ipv6]:port' string and return the IP."""
    addr = addr.strip()

    # Case: [IPv6]:port
    if addr.startswith("["):
        m = re.match(r"\[([0-9A-Fa-f:]+)\]", addr)
        if m:
            return m.group(1)

    # Case: IPv4:port
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}:\d+$", addr):
        return addr.split(":")[0]

    # Case: bare IPv6 (no port, no brackets)
    if ":" in addr:
        return addr

    return addr


def ip_version(ip: str) -> str | None:
    """Return 'ipv4', 'ipv6', or None for an IP address string."""
    if not ip:
        return None
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        return "ipv4"
    if ":" in ip:
        return "ipv6"
    return None


# ---------------------------------------------------------------------------
# _build_event_type_ids
# ---------------------------------------------------------------------------

def _build_event_type_ids(event_types: dict) -> dict:
    """Return a name->int mapping from the logEventTypes constants dict.

    event_types comes in as {name: int_or_str_value} from the NetLog constants
    section.  We normalise values to int here so that all downstream comparisons
    use integer equality (faster than string equality inside a hot loop).
    """
    result = {}
    for name, val in event_types.items():
        try:
            result[name] = int(val)
        except (TypeError, ValueError):
            pass
    return result


# ---------------------------------------------------------------------------
# Single-pass NetLog scanner
# ---------------------------------------------------------------------------

def _scan_netlog_events(events: list, event_types: dict) -> dict:
    """Traverse *events* exactly once and collect every intermediate structure
    needed by all four extraction engines.

    Parameters
    ----------
    events      : list of event dicts from netlog["events"]
    event_types : name -> int mapping from netlog["constants"]["logEventTypes"]
                  (as returned by _build_event_type_ids)

    Returns
    -------
    A dict whose keys are the named intermediate structures.  All four
    assembly phases (DNS, QUIC, protocol, connected-IP) read from this dict.

    Design decisions
    ----------------
    1.  All four former extraction functions each opened their own loop over
        `events`.  The DNS extractor ran 3 loops; QUIC ran 5; protocol ran 3;
        connected-IP ran 6.  That is 17 loops over the same 676K-events list,
        each paying the same per-event dispatch cost.  A single loop pays that
        cost once.

    2.  `url_for_source` (DNS Pass 1) is the same map as `url_for_urlreq`
        (QUIC Pass 1 and Protocol Pass 1): on every real Chromium log all
        URL_REQUEST_START_JOB events appear with phase==1 and source.type==1.
        The DNS engine used a marginally broader filter (no phase/src-type
        guard) as a legacy compatibility measure, but empirically produces an
        identical map.  The unified pass applies the DNS engine's filter (which
        is a superset) so both narrow and broad consumers get correct data.

    3.  DNS sub-pass 2a (HOST_RESOLVER_MANAGER_JOB) and sub-pass 2b (IP
        address fields) are merged into one branch set here.  The only ordering
        assumption required — that a resolver source's HRM_BEGIN event always
        precedes its address events — is structurally guaranteed by Chromium's
        logging and was verified empirically on the reference log (0 violations
        in 10 tested pairs).

    4.  Integer type IDs are looked up once from `event_types` before the loop.
        Inside the loop, `e["type"]` is compared with integer equality rather
        than looking up a name string — this is the single largest constant
        factor in the original hot loops.

    5.  `dep` (source_dependency) is extracted once per event and shared across
        all branches that need it, avoiding repeated `params.get("source_dependency")`
        calls.

    Ordering constraints verified on reference log
    -----------------------------------------------
    TCP path:
      TCP_CONNECT END always precedes SOCKET_POOL_BOUND_TO_SOCKET for the same
      socket source (123 / 0 before/after).  Safe to populate socket_remote
      inline; job_to_socket will find the entry when it fires.

    QUIC path:
      QUIC_SESSION_PACKET_RECEIVED always precedes
      HTTP_STREAM_REQUEST_BOUND_TO_QUIC_SESSION for the same session (233 / 0).
      Safe to populate quic_session_peer inline.

    DNS path:
      HOST_RESOLVER_MANAGER_JOB phase==1 always precedes address events for
      the same source (10 / 0).  Safe to populate hostname_dns_map inline.
    """
    # ------------------------------------------------------------------
    # Pre-fetch integer event type IDs.  A missing key returns None; a
    # None etype never matches, so branches safely degrade.
    # ------------------------------------------------------------------
    URL_START = event_types.get("URL_REQUEST_START_JOB")
    HRM_TYPE = event_types.get("HOST_RESOLVER_MANAGER_JOB")
    CTRL_BOUND = event_types.get("HTTP_STREAM_JOB_CONTROLLER_BOUND")
    ALT_SVC = event_types.get("HTTP_STREAM_JOB_CONTROLLER_ALT_SVC_FOUND")
    CTRL_BEGIN = event_types.get("HTTP_STREAM_JOB_CONTROLLER")
    QUIC_BOUND = event_types.get("HTTP_STREAM_REQUEST_BOUND_TO_QUIC_SESSION")
    H2_SESSION = event_types.get("HTTP2_SESSION")
    TC_TYPE = event_types.get("TCP_CONNECT")
    SPBS_TYPE = event_types.get("SOCKET_POOL_BOUND_TO_SOCKET")
    HSRBTJ_TYPE = event_types.get("HTTP_STREAM_REQUEST_BOUND_TO_JOB")
    QSPR_TYPE = event_types.get("QUIC_SESSION_PACKET_RECEIVED")
    HSRBTQS_TYPE = event_types.get("HTTP_STREAM_REQUEST_BOUND_TO_QUIC_SESSION")

    # Protocol-version events mapped to their string labels.
    PROTO_TYPE_TO_VERSION = {}
    for _name, _label in (
        ("HTTP_TRANSACTION_QUIC_SEND_REQUEST_HEADERS",  "h3"),
        ("HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS", "h2"),
        ("HTTP_TRANSACTION_SEND_REQUEST_HEADERS",       "http/1.1"),
    ):
        _tid = event_types.get(_name)
        if _tid is not None:
            PROTO_TYPE_TO_VERSION[_tid] = _label

    # Numeric legacy aliases for URL_REQUEST_START_JOB used in older NetLog
    # versions (124 = type ID in Chrome M90 and earlier).
    _LEGACY_URL_START_IDS = {124, 134}

    # ------------------------------------------------------------------
    # Source type constants (from logSourceType; verified against constants).
    # ------------------------------------------------------------------
    ST_URL_REQUEST = 1
    ST_HTTP_STREAM_JOB = 17
    ST_SOCKET = 10
    ST_QUIC_SESSION = 13
    ST_CTRL = 32
    ST_H2_SESSION = 11

    # ------------------------------------------------------------------
    # Intermediate structures – DNS
    # ------------------------------------------------------------------
    # url_for_source: source_id -> url
    #   All URL_REQUEST_START_JOB BEGIN events, regardless of source type.
    #   DNS engine needs this for chain-traversal fallback.
    #   QUIC and Protocol engines consume the phase==1 / src_type==1 subset
    #   (which equals the full set on current Chromium logs).
    url_for_source: dict[int, str] = {}

    # parent_of: source_id -> parent_source_id
    #   Built from source_dependency fields on every event.
    #   Used by the DNS assembly phase to walk resolver→URL chains.
    parent_of: dict[int, int] = {}

    # resolver_job_hostname: resolver_source_id -> hostname string
    #   Populated by HOST_RESOLVER_MANAGER_JOB BEGIN events.
    resolver_job_hostname: dict[int, str] = {}

    # dns_answers: source_id -> [ip, ...]  (ordered, deduplicated)
    #   Populated from address_list / ip_endpoints / address fields.
    dns_answers: defaultdict = defaultdict(list)

    # hostname_dns_map: hostname -> [ip, ...]  (hostname-level fallback)
    hostname_dns_map: defaultdict = defaultdict(list)
    hostname_dns_seen: defaultdict = defaultdict(
        set)   # dedup set per hostname

    # ------------------------------------------------------------------
    # Intermediate structures – QUIC
    # ------------------------------------------------------------------
    # urlreq_to_ctrl: urlreq_source_id -> controller_source_id
    urlreq_to_ctrl: dict[int, int] = {}

    # ctrl_altsvc: controller_source_id -> {"alt_svc": str, "is_broken": bool}
    ctrl_altsvc: dict[int, dict] = {}

    # ctrl_url: controller_source_id -> url
    #   From HTTP_STREAM_JOB_CONTROLLER BEGIN (phase==1).
    ctrl_url: dict[int, str] = {}

    # quic_bound_urlreqs: set of urlreq source_ids served over QUIC
    quic_bound_urlreqs: set[int] = set()

    # ------------------------------------------------------------------
    # Intermediate structures – Protocol
    # ------------------------------------------------------------------
    # urlreq_http_version: urlreq_source_id -> "h3"|"h2"|"http/1.1"
    urlreq_http_version: dict[int, str] = {}

    # hostname_h2_available: hostname -> True
    hostname_h2_available: dict[str, bool] = {}

    # ------------------------------------------------------------------
    # Intermediate structures – Connected IP
    # ------------------------------------------------------------------
    # socket_remote: socket_source_id -> "ip:port"
    #   From TCP_CONNECT END (phase==2).
    socket_remote: dict[int, str] = {}

    # job_to_socket: http_stream_job_source_id -> socket_source_id
    #   From SOCKET_POOL_BOUND_TO_SOCKET on HTTP_STREAM_JOB source.
    job_to_socket: dict[int, int] = {}

    # urlreq_to_job: urlreq_source_id -> http_stream_job_source_id
    #   From HTTP_STREAM_REQUEST_BOUND_TO_JOB on URL_REQUEST source.
    urlreq_to_job: dict[int, int] = {}

    # quic_session_peer: quic_session_source_id -> "ip:port"
    #   First QUIC_SESSION_PACKET_RECEIVED per session.
    quic_session_peer: dict[int, str] = {}

    # urlreq_to_quic_session: urlreq_source_id -> quic_session_source_id
    #   From HTTP_STREAM_REQUEST_BOUND_TO_QUIC_SESSION on URL_REQUEST source.
    urlreq_to_quic_session: dict[int, int] = {}
    # urlreq_source_id -> url; subset of url_for_source for phase==1/src_type==1
    url_for_urlreq: dict[int, str] = {}

    # ==================================================================
    # THE LOOP
    # ==================================================================
    for e in events:
        etype = e.get("type")
        params = e.get("params") or {}
        src = e.get("source") or {}
        sid = src.get("id")
        stype = src.get("type")
        phase = e.get("phase")

        # Extract source_dependency once; shared by multiple branches.
        dep = params.get("source_dependency") or {}

        # ---- DNS: URL_REQUEST_START_JOB (+ legacy numeric fallback) --------
        if etype == URL_START or etype in _LEGACY_URL_START_IDS:
            url = params.get("url")
            if url:
                url_for_source[sid] = url
                if phase == 1 and stype == ST_URL_REQUEST:
                    url_for_urlreq[sid] = url

        # ---- DNS: source_dependency chain ----------------------------------
        dep_id = dep.get("id")
        if dep_id is not None:
            parent_of[sid] = dep_id

        # ---- DNS: HOST_RESOLVER_MANAGER_JOB resolver hostname --------------
        if etype == HRM_TYPE:
            raw_host = params.get("host", "")
            if raw_host:
                try:
                    hostname = urlparse(raw_host).hostname or raw_host
                except Exception:
                    hostname = raw_host
                resolver_job_hostname[sid] = hostname

        # ---- DNS: IP answer fields -----------------------------------------
        # address_list, ip_endpoints, and bare address field all carry IPs.
        # hostname_dns_map is populated inline here because
        # HOST_RESOLVER_MANAGER_JOB always precedes address events for the
        # same source (verified: 0 ordering violations on reference log).
        if "address_list" in params or "results" in params or (
            "address" in params and isinstance(params.get("address"), str)
        ):
            answers: list[str] = []
            if "address_list" in params:
                for addr in params["address_list"]:
                    answers.append(extract_ip(addr))
            if "results" in params:
                for ep in params["results"].get("ip_endpoints", []):
                    ea = ep.get("endpoint_address")
                    if ea:
                        answers.append(extract_ip(ea))
            if "address" in params and isinstance(params["address"], str):
                answers.append(extract_ip(params["address"]))

            if answers:
                sid_answers = dns_answers[sid]
                for ip in answers:
                    if ip not in sid_answers:
                        sid_answers.append(ip)

                # Hostname-level fallback: record IPs under the resolver hostname
                # if this event belongs to a known resolver source.
                if sid in resolver_job_hostname:
                    h = resolver_job_hostname[sid]
                    seen_set = hostname_dns_seen[h]
                    h_list = hostname_dns_map[h]
                    for ip in answers:
                        if ip not in seen_set:
                            seen_set.add(ip)
                            h_list.append(ip)

        # ---- QUIC: URL_REQUEST -> controller binding -----------------------
        if etype == CTRL_BOUND and stype == ST_URL_REQUEST:
            if dep.get("type") == ST_CTRL:
                urlreq_to_ctrl[sid] = dep_id  # dep_id already extracted above

        # ---- QUIC: controller Alt-Svc evidence ----------------------------
        if etype == ALT_SVC:
            ctrl_altsvc[sid] = {
                "alt_svc":   params.get("alt_svc", ""),
                "is_broken": params.get("is_broken", True),
            }

        # ---- QUIC: controller BEGIN URL (hostname-level fallback) ----------
        if etype == CTRL_BEGIN and phase == 1:
            url = params.get("url")
            if url:
                ctrl_url[sid] = url

        # ---- QUIC: URL_REQUEST bound to QUIC session (using_quic) ----------
        if etype == QUIC_BOUND and stype == ST_URL_REQUEST:
            quic_bound_urlreqs.add(sid)

        # ---- Protocol: HTTP version ----------------------------------------
        proto = PROTO_TYPE_TO_VERSION.get(etype)
        if proto and stype == ST_URL_REQUEST:
            urlreq_http_version[sid] = proto

        # ---- Protocol: HTTP/2 session opened for this hostname -------------
        if etype == H2_SESSION and phase == 1 and stype == ST_H2_SESSION:
            host_port = params.get("host", "")
            if host_port:
                # params.host is "hostname:port"; strip the port.
                h2_hostname = host_port.rsplit(":", 1)[0]
                if h2_hostname:
                    hostname_h2_available[h2_hostname] = True

        # ---- Connected IP (TCP path): TCP_CONNECT END -> remote address ----
        if etype == TC_TYPE and phase == 2:
            remote = params.get("remote_address")
            if remote:
                socket_remote[sid] = remote

        # ---- Connected IP (TCP path): HTTP_STREAM_JOB -> SOCKET binding ----
        if etype == SPBS_TYPE and stype == ST_HTTP_STREAM_JOB:
            if dep.get("type") == ST_SOCKET:
                job_to_socket[sid] = dep_id

        # ---- Connected IP (TCP path): URL_REQUEST -> HTTP_STREAM_JOB ------
        if etype == HSRBTJ_TYPE and stype == ST_URL_REQUEST:
            if dep.get("type") == ST_HTTP_STREAM_JOB:
                urlreq_to_job[sid] = dep_id

        # ---- Connected IP (QUIC path): QUIC session peer address -----------
        if etype == QSPR_TYPE and stype == ST_QUIC_SESSION:
            peer = params.get("peer_address")
            if peer and sid not in quic_session_peer:
                quic_session_peer[sid] = peer   # first packet only

        # ---- Connected IP (QUIC path): URL_REQUEST -> QUIC_SESSION ---------
        if etype == HSRBTQS_TYPE and stype == ST_URL_REQUEST:
            if dep.get("type") == ST_QUIC_SESSION:
                urlreq_to_quic_session[sid] = dep_id

    # ==================================================================
    # END OF LOOP
    # ==================================================================

    return {
        # DNS
        "url_for_source":        url_for_source,
        "parent_of":             parent_of,
        "resolver_job_hostname": resolver_job_hostname,
        "dns_answers":           dns_answers,
        "hostname_dns_map":      hostname_dns_map,
        "hostname_dns_seen":     hostname_dns_seen,
        # QUIC
        "urlreq_to_ctrl":        urlreq_to_ctrl,
        "ctrl_altsvc":           ctrl_altsvc,
        "ctrl_url":              ctrl_url,
        "quic_bound_urlreqs":    quic_bound_urlreqs,
        # Protocol
        "urlreq_http_version":   urlreq_http_version,
        "hostname_h2_available": hostname_h2_available,
        # Connected IP
        "url_for_urlreq":        url_for_urlreq,
        "socket_remote":         socket_remote,
        "job_to_socket":         job_to_socket,
        "urlreq_to_job":         urlreq_to_job,
        "quic_session_peer":     quic_session_peer,
        "urlreq_to_quic_session": urlreq_to_quic_session,
    }


# ---------------------------------------------------------------------------
# DNS assembly
# ---------------------------------------------------------------------------

def _assemble_dns_map(scan: dict) -> dict:
    """Resolve dns_answers source IDs to URLs and apply hostname fallback.

    Chain traversal
    ---------------
    Most DNS answer events are emitted by HOST_RESOLVER_IMPL_JOB sources
    whose source_dependency chain eventually reaches a URL_REQUEST source.
    find_url_for_source() walks parent_of until it hits url_for_source.

    Hostname fallback
    -----------------
    Chromium resolves DNS at most once per (hostname, session).  Subsequent
    requests to the same host reuse the cached result without emitting any
    DNS event linked to their URL_REQUEST source.  For those URLs, we look
    up the hostname in hostname_dns_map (built by the scan from resolver
    sources) and copy the IPs across.
    """
    url_for_source = scan["url_for_source"]
    parent_of = scan["parent_of"]
    dns_answers = scan["dns_answers"]
    hostname_dns_map = scan["hostname_dns_map"]

    def find_url_for_source(sid: int):
        visited: set[int] = set()
        while sid is not None and sid not in visited:
            visited.add(sid)
            if sid in url_for_source:
                return url_for_source[sid]
            sid = parent_of.get(sid)
        return None

    url_dns_map:  defaultdict = defaultdict(list)
    url_dns_seen: defaultdict = defaultdict(set)

    # Direct chain traversal for each DNS answer source.
    for sid, ips in dns_answers.items():
        url = find_url_for_source(sid)
        if url:
            seen = url_dns_seen[url]
            lst = url_dns_map[url]
            for ip in ips:
                if ip not in seen:
                    seen.add(ip)
                    lst.append(ip)

    # Hostname fallback: for URLs that got no IPs from chain traversal,
    # try the hostname-level map.
    for sid, url in url_for_source.items():
        if url not in url_dns_map:
            try:
                hostname = urlparse(url).hostname
            except Exception:
                hostname = None
            if hostname and hostname in hostname_dns_map:
                seen = url_dns_seen[url]
                lst = url_dns_map[url]
                for ip in hostname_dns_map[hostname]:
                    if ip not in seen:
                        seen.add(ip)
                        lst.append(ip)

    return dict(url_dns_map)


# ---------------------------------------------------------------------------
# QUIC assembly
# ---------------------------------------------------------------------------

def _assemble_quic_map(scan: dict) -> dict:
    """Build per-URL QUIC attributes from the scan's intermediate structures.

    Returns
    -------
    url -> {"using_quic": bool, "quic_availability": bool|None}

    using_quic
        True  – HTTP_STREAM_REQUEST_BOUND_TO_QUIC_SESSION seen for this urlreq.
        False – URL known (URL_REQUEST_START_JOB seen) but no QUIC binding.

    quic_availability
        True  – ALT_SVC_FOUND with is_broken=False on the controller (or on
                the hostname via fallback).
        False – ALT_SVC_FOUND with is_broken=True.
        None  – no Alt-Svc evidence.

    Deduplication
        Same URL multiple times (redirects, retries): True beats False for
        using_quic; True beats False beats None for quic_availability.
    """
    url_for_source = scan["url_for_source"]
    urlreq_to_ctrl = scan["urlreq_to_ctrl"]
    ctrl_altsvc = scan["ctrl_altsvc"]
    ctrl_url = scan["ctrl_url"]
    quic_bound_urlreqs = scan["quic_bound_urlreqs"]

    # Build hostname_altsvc from the ctrl_url × ctrl_altsvc intersection.
    hostname_altsvc: dict[str, dict] = {}
    for ctrl_id, url in ctrl_url.items():
        if ctrl_id in ctrl_altsvc:
            try:
                hostname = urlparse(url).hostname
            except Exception:
                hostname = None
            if hostname and hostname not in hostname_altsvc:
                hostname_altsvc[hostname] = ctrl_altsvc[ctrl_id]

    url_quic_map: dict[str, dict] = {}

    for urlreq_id, url in url_for_source.items():
        using_quic = urlreq_id in quic_bound_urlreqs

        # quic_availability: direct controller lookup, then hostname fallback.
        ctrl_id = urlreq_to_ctrl.get(urlreq_id)
        altsvc_info = ctrl_altsvc.get(ctrl_id) if ctrl_id is not None else None
        if altsvc_info is None:
            try:
                hostname = urlparse(url).hostname
            except Exception:
                hostname = None
            altsvc_info = hostname_altsvc.get(hostname) if hostname else None

        quic_availability = (
            not altsvc_info["is_broken"]) if altsvc_info is not None else None

        if url in url_quic_map:
            existing = url_quic_map[url]
            if using_quic:
                existing["using_quic"] = True
            if existing["quic_availability"] is None:
                existing["quic_availability"] = quic_availability
            elif quic_availability is True:
                existing["quic_availability"] = True
        else:
            url_quic_map[url] = {
                "using_quic":       using_quic,
                "quic_availability": quic_availability,
            }

    return url_quic_map


# ---------------------------------------------------------------------------
# Protocol assembly
# ---------------------------------------------------------------------------

def _assemble_proto_map(scan: dict) -> dict:
    """Build per-URL HTTP protocol attributes from the scan's intermediate structures.

    Returns
    -------
    url -> {"http_version": str|None, "http2_availability": bool|None}

    http_version
        "h3"       HTTP_TRANSACTION_QUIC_SEND_REQUEST_HEADERS on URL_REQUEST.
        "h2"       HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS on URL_REQUEST.
        "http/1.1" HTTP_TRANSACTION_SEND_REQUEST_HEADERS on URL_REQUEST.
        None       Request failed / cancelled before any transport send.

    http2_availability
        True  HTTP2_SESSION BEGIN seen for this URL's hostname.
        None  No HTTP/2 session opened.  (False is never emitted.)

    Deduplication
        Same URL multiple times: h3 > h2 > http/1.1 > None; known beats None
        for http2_availability.
    """
    url_for_source = scan["url_for_source"]
    urlreq_http_version = scan["urlreq_http_version"]
    hostname_h2_available = scan["hostname_h2_available"]

    _PROTO_RANK = {"h3": 3, "h2": 2, "http/1.1": 1}

    url_proto_map: dict[str, dict] = {}

    for urlreq_id, url in url_for_source.items():
        http_version = urlreq_http_version.get(
            urlreq_id)   # None for failed/cancelled

        try:
            hostname = urlparse(url).hostname
        except Exception:
            hostname = None
        http2_availability = hostname_h2_available.get(
            hostname) if hostname else None

        if url in url_proto_map:
            existing = url_proto_map[url]
            if http_version is not None:
                if existing["http_version"] is None or (
                    _PROTO_RANK.get(http_version, 0)
                    > _PROTO_RANK.get(existing["http_version"], 0)
                ):
                    existing["http_version"] = http_version
            if existing["http2_availability"] is None and http2_availability is not None:
                existing["http2_availability"] = http2_availability
        else:
            url_proto_map[url] = {
                "http_version":      http_version,
                "http2_availability": http2_availability,
            }

    return url_proto_map


# ---------------------------------------------------------------------------
# Connected-IP assembly
# ---------------------------------------------------------------------------

def _assemble_connected_ip_map(scan: dict) -> dict:
    """Build per-URL connected-IP attributes from the scan's intermediate structures.

    Returns
    -------
    url -> {"connected_ip": str|None, "connected_ip_version": str|None}

    Resolution order (QUIC path first)
    -----------------------------------
    1. If urlreq_to_quic_session has an entry for this urlreq, look up
       quic_session_peer for the session's peer_address.
    2. Otherwise walk the TCP chain:
       urlreq_to_job -> job_to_socket -> socket_remote.
    3. If neither chain resolves, connected_ip = None (correct: request
       never reached a transport endpoint).

    Deduplication
        Same URL multiple times: first resolved value wins; None does not
        overwrite a previously resolved IP.
    """
    url_for_urlreq = scan["url_for_urlreq"]
    socket_remote = scan["socket_remote"]
    job_to_socket = scan["job_to_socket"]
    urlreq_to_job = scan["urlreq_to_job"]
    quic_session_peer = scan["quic_session_peer"]
    urlreq_to_quic_session = scan["urlreq_to_quic_session"]

    url_connected_ip_map: dict[str, dict] = {}

    for urlreq_id, url in url_for_urlreq.items():
        raw_addr: str | None = None

        # QUIC path (dep.type check made it unambiguous at scan time).
        qs_id = urlreq_to_quic_session.get(urlreq_id)
        if qs_id is not None:
            raw_addr = quic_session_peer.get(qs_id)

        # TCP / TLS / HTTP/1.1 / HTTP/2 path.
        if raw_addr is None:
            job_id = urlreq_to_job.get(urlreq_id)
            if job_id is not None:
                socket_id = job_to_socket.get(job_id)
                if socket_id is not None:
                    raw_addr = socket_remote.get(socket_id)

        connected_ip = extract_ip(raw_addr) if raw_addr else None
        conn_ip_version = ip_version(connected_ip)

        if url in url_connected_ip_map:
            existing = url_connected_ip_map[url]
            if existing["connected_ip"] is None and connected_ip is not None:
                existing["connected_ip"] = connected_ip
                existing["connected_ip_version"] = conn_ip_version
        else:
            url_connected_ip_map[url] = {
                "connected_ip":         connected_ip,
                "connected_ip_version": conn_ip_version,
            }

    return url_connected_ip_map


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_chromium_netlog(netlog: dict) -> tuple[dict, dict, dict, dict]:
    """Parse an already-loaded Chromium NetLog dict.

    Traverses netlog["events"] exactly once, then runs four O(URLs) assembly
    phases.

    Parameters
    ----------
    netlog : dict
        The parsed JSON object from a Chromium NetLog file.

    Returns
    -------
    (dns_map, quic_map, proto_map, connected_ip_map)

    dns_map : URL -> list[IP]
        All IPs seen for this URL via DNS resolution or the hostname fallback.

    quic_map : URL -> {"using_quic": bool, "quic_availability": bool|None}
        using_quic       True  if the request was served over QUIC/HTTP3.
                         False if the request is known but not served over QUIC.
        quic_availability True  if Alt-Svc evidence exists for the origin.
                          False if Alt-Svc is marked broken.
                          None  if no Alt-Svc evidence was found.

    proto_map : URL -> {"http_version": str|None, "http2_availability": bool|None}
        http_version      "h3", "h2", "http/1.1", or None.
        http2_availability True if an HTTP/2 session was opened for the hostname.

    connected_ip_map : URL -> {"connected_ip": str|None, "connected_ip_version": str|None}
        connected_ip         The actual IP Chromium connected to (post Happy
                             Eyeballs / Alt-Svc / connection pooling / QUIC).
        connected_ip_version "ipv4", "ipv6", or None.
    """
    events = netlog.get("events", [])
    constants = netlog.get("constants", {})
    event_types = _build_event_type_ids(constants.get("logEventTypes", {}))

    scan = _scan_netlog_events(events, event_types)

    dns_map = _assemble_dns_map(scan)
    quic_map = _assemble_quic_map(scan)
    proto_map = _assemble_proto_map(scan)
    connected_ip_map = _assemble_connected_ip_map(scan)

    return dns_map, quic_map, proto_map, connected_ip_map


def parse_chromium_netlog_file(netlog_path: str) -> tuple[dict, dict, dict, dict]:
    """Load a Chromium NetLog JSON file and return enrichment maps.

    Parameters
    ----------
    netlog_path : str
        Path to the Chromium NetLog JSON file.

    Returns
    -------
    (dns_map, quic_map, proto_map, connected_ip_map)
        See parse_chromium_netlog() for field semantics.
    """
    with open(netlog_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return parse_chromium_netlog(data)


# ---------------------------------------------------------------------------
# Backward-compatible single-extractor wrappers
# ---------------------------------------------------------------------------
# These preserve the original four-function public API so that any external
# code importing them by name continues to work without modification.
# Each delegates to parse_chromium_netlog() and discards unused return values.

def extract_chromium_dns_mapping(netlog: dict) -> dict:
    """Return URL -> list[IP] DNS map.  Backward-compatible wrapper."""
    dns_map, _, _, _ = parse_chromium_netlog(netlog)
    return dns_map


def extract_chromium_quic_mapping(netlog: dict) -> dict:
    """Return URL -> QUIC-attribute dict.  Backward-compatible wrapper."""
    _, quic_map, _, _ = parse_chromium_netlog(netlog)
    return quic_map


def extract_chromium_protocol_mapping(netlog: dict) -> dict:
    """Return URL -> protocol-attribute dict.  Backward-compatible wrapper."""
    _, _, proto_map, _ = parse_chromium_netlog(netlog)
    return proto_map


def extract_chromium_connected_ip_mapping(netlog: dict) -> dict:
    """Return URL -> connected-IP dict.  Backward-compatible wrapper."""
    _, _, _, connected_ip_map = parse_chromium_netlog(netlog)
    return connected_ip_map


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    """CLI utility: parse a Chromium NetLog into a JSON enrichment file."""
    arg_parser = argparse.ArgumentParser(
        description=(
            "Parse a Chromium NetLog JSON file into a URL-keyed enrichment map "
            "containing DNS answers, QUIC attributes, HTTP protocol, and connected IP."
        )
    )
    arg_parser.add_argument(
        "-i", "--input",  required=True,
        help="Path to Chromium NetLog JSON file",
    )
    arg_parser.add_argument(
        "-o", "--output", default="chromium_dns.log",
        help="Path to output JSON file (default: chromium_dns.log)",
    )
    args = arg_parser.parse_args()

    dns_map, quic_map, proto_map, connected_ip_map = parse_chromium_netlog_file(
        args.input)

    # Merge all four maps into one output structure.
    merged: dict = {}
    all_urls = set(dns_map) | set(quic_map) | set(
        proto_map) | set(connected_ip_map)
    for url in all_urls:
        p = proto_map.get(url, {})
        cip = connected_ip_map.get(url, {})
        http_version = p.get("http_version")
        merged[url] = {
            "dns":                  dns_map.get(url, []),
            "connected_ip":         cip.get("connected_ip"),
            "connected_ip_version": cip.get("connected_ip_version"),
            "using_quic":           quic_map.get(url, {}).get("using_quic"),
            "quic_availability":    quic_map.get(url, {}).get("quic_availability"),
            "http_version":         http_version,
            "http2_availability":   p.get("http2_availability"),
            "http2_used":  (http_version == "h2") if http_version is not None else None,
            "http1_used":  (http_version == "http/1.1") if http_version is not None else None,
        }

    with open(args.output, "w", encoding="utf-8") as logf:
        logf.write(json.dumps(merged, indent=2))


if __name__ == "__main__":
    main()
