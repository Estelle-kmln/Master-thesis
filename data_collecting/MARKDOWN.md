# NetQuartz Metrics (Website and Resource)

This document lists all metrics written by NetQuartz for:

- Website/domain level (one object per domain)
- Resource level (one object per captured GET request in resources)

Units are specified for every metric. If a metric is not numeric, unit is marked as N/A.

## Website-Level Metrics

| Metric | Description | Unit / Type |
| --- | --- | --- |
| main_page | Final URL used to load the site for this domain. | URL string (N/A) |
| page_load_time | Time for page navigation until browser load event. | seconds (s), float |
| status | Overall processing status for the domain. Values: 200 success, -1 Playwright page timeout, -2 internet disconnected (ERR_INTERNET_DISCONNECTED / NS_ERROR_OFFLINE / ERR_NAME_NOT_RESOLVED with no internet / ERR_NETWORK_CHANGED with no internet), -3 DNS resolution failure (ERR_NAME_NOT_RESOLVED, internet up), -4 network change transient (ERR_NETWORK_CHANGED, internet still up), -6 total timeout reached (domain processing exceeded TOTAL_TIMEOUT), -7 other Playwright error, -8 gave up waiting for internet reconnection. | integer code |
| a_service | Number of IPv4 DNS A records for the input domain. | count, integer |
| aaaa_service | Number of IPv6 DNS AAAA records for the input domain. | count, integer |
| a_mainPage | Number of IPv4 DNS A records for the first resource hostname (main page host). | count, integer |
| aaaa_mainPage | Number of IPv6 DNS AAAA records for the first resource hostname (main page host). | count, integer |
| ping_avg_v4 | Average ping RTT measured toward selected IPv4 address (first resource, if enabled). | milliseconds (ms), float |
| ping_avg_v6 | Average ping RTT measured toward selected IPv6 address (first resource, if enabled). | milliseconds (ms), float |
| std_ping_v4 | Standard deviation of IPv4 ping RTT. | milliseconds (ms), float |
| std_ping_v6 | Standard deviation of IPv6 ping RTT. | milliseconds (ms), float |
| cert_info.notBefore | Certificate validity start date from TLS leaf certificate. | ASN.1 time string (YYYYMMDDhhmmssZ) |
| cert_info.notAfter | Certificate validity end date from TLS leaf certificate. | ASN.1 time string (YYYYMMDDhhmmssZ) |
| cert_info.time | Local timestamp when certificate info was fetched. | Unix timestamp in seconds, float |
| time_taken | End-to-end processing time for this domain (navigation + resource processing + overhead). | seconds (s), float |
| resources | List of resource metric objects collected for this domain. | array of objects |
| network_mode | Address-family mode used during collection. Values: dual_stack, ipv4_only, ipv6_only. | enum string (N/A) |
| protocol_mode | Protocol mode used during collection. Values: no_http2_no_quic, http2_no_quic, no_http2_quic, http2_quic. | enum string (N/A) |
| user_agent_profile | Browser profile used for this run (UA, locale, platform, viewport, timezone). | object |
| page_context_before.page_type | Page classification before consent/interstitial handling (for example content_page, cmp_blocking, interstitial, antibot_challenge, real_login_page, sso_provider). | enum string (N/A) |
| page_context_before.blocked | Indicates whether the page is considered blocked before handling. | boolean |
| page_context_before.reason | Reason label for classification. | string (N/A) |
| page_context_before.details | Detection details for the selected page type. | object |
| page_context_before.recommended_action | Optional suggested action from classifier (currently often null). | string or null |
| page_context_after.page_type | Same as page_context_before.page_type, after best-effort handling. | enum string (N/A) |
| page_context_after.blocked | Same as page_context_before.blocked, after best-effort handling. | boolean |
| page_context_after.reason | Same as page_context_before.reason, after best-effort handling. | string (N/A) |
| page_context_after.details | Same as page_context_before.details, after best-effort handling. | object |
| page_context_after.recommended_action | Same as page_context_before.recommended_action, after best-effort handling. | string or null |
| context_actions | List of actions attempted on the page context (for example locale click, language click, cookie accept). | array of strings |

## Resource-Level Metrics (resources[])

| Metric | Description | Unit / Type |
| --- | --- | --- |
| url | URL of the captured GET resource. | URL string (N/A) |
| status_v4Sess | Status associated with IPv4 session view of this resource. Can be HTTP status, custom code (for example 600, 601), or null. | integer or null |
| status_v6Sess | Status associated with IPv6 session view of this resource. Can be HTTP status, custom code (for example 600, 601), or null. | integer or null |
| ip_v4Sess | IPv4 address used or inferred for the resource. | IPv4 string or null |
| ip_v6Sess | IPv6 address used or inferred for the resource. | IPv6 string or null |
| load_time_v4Sess | Resource total request time attributed to IPv4 path. | milliseconds (ms), float |
| load_time_v6Sess | Resource total request time attributed to IPv6 path. | milliseconds (ms), float |
| size_v4Sess | Resource size attributed to IPv4 path (decoded body size or fallback). | bytes, integer |
| size_v6Sess | Resource size attributed to IPv6 path (decoded body size or fallback). | bytes, integer |
| content_length_header_size | Content-Length response header value for this resource. May differ from actual transferred bytes (e.g. for chunked or compressed responses). Set only for the IP version that was actually used. | bytes, integer or null |
| uri_info | For data URI resources, metadata between data: and first comma. | string or null |
| info_v4Sess | Human-readable interpretation/status text for IPv4 side. | string or null |
| info_v6Sess | Human-readable interpretation/status text for IPv6 side. | string or null |
| content_type | Resource MIME type from response header. | MIME string or null |
| type | Browser resource category (for example document, script, image, xhr, fetch, stylesheet, media, font). | enum string (N/A) |
| connection_reused | Whether Chromium reused an existing connection (CDP field). | boolean or null |
| connection_id | Chromium connection identifier (CDP field). | integer or null |
| dns_time | DNS lookup duration for this request. | milliseconds (ms), float |
| tcp_time | TCP connect duration for this request. | milliseconds (ms), float |
| ssl_time | TLS handshake duration for this request. | milliseconds (ms), float |
| ttfb | Time to first byte for this request. | milliseconds (ms), float |
| download_time | Time from first response byte to loading finished. | milliseconds (ms), float |
| total_time | Full request duration from request start to loading finished. | milliseconds (ms), float |
| server_timing | Raw Server-Timing response header value. | string or null |
| encoded_body_size | Encoded/compressed bytes reported by CDP loadingFinished. | bytes, integer |
| protocol | Negotiated/observed protocol hint from CDP (fallback may use alt-svc/security details). | string or null |
| content_encoding | Content-Encoding response header (for example br, gzip). | string or null |
| external_dns_answers.ipv4 | IPv4 A-record answers from collector DNS resolver for the resource host. | array of IPv4 strings |
| external_dns_answers.ipv6 | IPv6 AAAA-record answers from collector DNS resolver for the resource host. | array of IPv6 strings |
| Chromium_DNS_addr_list | Browser-side DNS answers from Chromium netlog enrichment for this exact resource URL. | array of IP strings |

## System Resource Metrics (resource_monitor.py)

Recorded once per sampling interval (default: 5 s) into a CSV file for the entire campaign.
One file is produced per campaign run by the orchestrator (`run_rotated_campaign.py`):
`logs/resource_<YYYY-MM-DD>_campaign.csv`

| Metric | Description | Unit / Type |
| --- | --- | --- |
| timestamp | Wall-clock time of the sample. | ISO-8601 string (YYYY-MM-DDThh:mm:ss) |
| cpu_percent | System-wide CPU utilisation averaged across all cores. | percent (%), float |
| cpu_per_core | Per-core CPU utilisation at sample time. | JSON array of floats (%) |
| ram_used_mb | Physical RAM currently in use by all processes. | mebibytes (MiB), float |
| ram_available_mb | Physical RAM still available to new allocations. | mebibytes (MiB), float |
| ram_percent | Physical RAM utilisation relative to total installed RAM. | percent (%), float |
| swap_used_mb | Swap / page-file space currently in use. | mebibytes (MiB), float |
| swap_percent | Swap utilisation relative to total swap size. | percent (%), float |
| net_bytes_sent_per_s | Network bytes sent across all interfaces since the previous sample, divided by elapsed time. | bytes per second (B/s), float |
| net_bytes_recv_per_s | Network bytes received across all interfaces since the previous sample, divided by elapsed time. | bytes per second (B/s), float |
| disk_read_per_s | Disk bytes read by all processes since the previous sample, divided by elapsed time. | bytes per second (B/s), float |
| disk_write_per_s | Disk bytes written by all processes since the previous sample, divided by elapsed time. | bytes per second (B/s), float |
| active_tcp_connections | Number of TCP connections in ESTABLISHED state on the host at sample time. Value is -1 if the OS denied access (common on Windows without elevated privileges). | count, integer |
| child_process_count | Number of direct and indirect child processes of the campaign Python process at sample time. Useful to detect zombie Playwright/Chromium processes. | count, integer |

## Important Unit Notes

- Domain-level timing metrics use seconds.
- Resource-level timing metrics use milliseconds.
- Size and transfer metrics use bytes.
- Count metrics use integer counts.
- Categorical and status fields are strings/integers/booleans as indicated above.