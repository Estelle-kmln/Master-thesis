# NetQuartz Metrics Reference

This document lists all metrics captured by `netquartz.py` in the output JSON and explains their purpose, meaning, units, and special values.

## Scope

The JSON output is structured per domain:

- Domain-level metrics: one object per processed domain.
- Resource-level metrics: one object per captured `GET` request in `resources`.

## Domain-Level Metrics

| Field | Purpose | Meaning | Units / Type | Typical Values / Notes |
| --- | --- | --- | --- | --- |
| `main_page` | Traceability | Final URL used for navigation | string (URL) | Example: `"https://www.google.com/"` |
| `page_load_time` | Page performance | Wall-clock time for `page.goto(..., wait_until='load')` | seconds (float) | Browser page-load duration, not full domain processing time |
| `status` | Domain run outcome | Overall collection status for the domain | integer | `200` success; custom negatives for failures (see status conventions) |
| `a_service` | IPv4 capability signal | Number of A records for the input domain | integer | `>= 0` count; `-1` means DNS query failed |
| `aaaa_service` | IPv6 capability signal | Number of AAAA records for the input domain | integer | `>= 0` count; `-1` means DNS query failed |
| `a_mainPage` | IPv4 capability signal (main page host) | Number of A records for the hostname of the first captured resource | integer | `>= 0` count; `-1` means DNS query failed |
| `aaaa_mainPage` | IPv6 capability signal (main page host) | Number of AAAA records for the hostname of the first captured resource | integer | `>= 0` count; `-1` means DNS query failed |
| `ping_avg_v4` | Reachability / latency | Average ping RTT toward selected IPv4 address | milliseconds (float) | `null` if not measured; `-1` on ping command failure |
| `ping_avg_v6` | Reachability / latency | Average ping RTT toward selected IPv6 address | milliseconds (float) | `null` if not measured; `-1` on ping command failure |
| `std_ping_v4` | RTT stability | Standard deviation of IPv4 ping RTT | milliseconds (float) | `null` if not measured; `-1` on ping command failure |
| `std_ping_v6` | RTT stability | Standard deviation of IPv6 ping RTT | milliseconds (float) | `null` if not measured; `-1` on ping command failure |
| `cert_info.notBefore` | TLS validity | Certificate validity start date from leaf certificate | string (ASN.1 time format `YYYYMMDDhhmmssZ`) | `null` if certificate fetch/parsing fails |
| `cert_info.notAfter` | TLS validity | Certificate validity end date from leaf certificate | string (ASN.1 time format `YYYYMMDDhhmmssZ`) | `null` if certificate fetch/parsing fails |
| `cert_info.time` | Audit timestamp | Local timestamp when certificate info was fetched | Unix timestamp (float, seconds) | `time.time()` value |
| `time_taken` | End-to-end runtime | Total elapsed time for processing this domain | seconds (float) | Includes DNS, page load, request processing, etc. |
| `resources` | Detailed evidence | List of per-resource metrics objects | array | One item per captured `GET` request |
| `network_mode` | Experiment configuration | IP family behavior requested at runtime | string | `ipv4_only`, `ipv6_only`, `dual_stack` |
| `protocol_mode` | Experiment configuration | HTTP/QUIC behavior requested at runtime | string | `no_http2_no_quic`, `http2_no_quic`, `no_http2_quic`, `http2_quic` |

## Resource-Level Metrics (`resources[]`)

| Field | Purpose | Meaning | Units / Type | Typical Values / Notes |
| --- | --- | --- | --- | --- |
| `url` | Resource identity | Resource URL requested by browser | string (URL) | Includes `https://...`, `blob:...`, `data:...` |
| `status_v4Sess` | IP-family usage result | HTTP/custom status attached to IPv4 side for this resource | integer or `null` | HTTP status (e.g., `200`, `403`), or custom `600`, `601`, `-5` |
| `status_v6Sess` | IP-family usage result | HTTP/custom status attached to IPv6 side for this resource | integer or `null` | HTTP status or custom `600`, `601` |
| `ip_v4Sess` | IPv4 endpoint evidence | IPv4 address used or inferred for this resource | string or `null` | Example: `"198.252.206.1"` |
| `ip_v6Sess` | IPv6 endpoint evidence | IPv6 address used or inferred for this resource | string or `null` | Example: `"[2606:4700::6812:5e29]"` |
| `load_time_v4Sess` | IPv4 timing | Request duration attributed to IPv4 path | milliseconds (float) | Derived from Playwright timing `total_time` |
| `load_time_v6Sess` | IPv6 timing | Request duration attributed to IPv6 path | milliseconds (float) | Derived from Playwright timing `total_time` |
| `size_v4Sess` | IPv4 payload size | Response size on IPv4 path | bytes (integer) | `content-length` or body-length fallback |
| `size_v6Sess` | IPv6 payload size | Response size on IPv6 path | bytes (integer) | `content-length` or body-length fallback |
| `uri_info` | Embedded-resource detection | Metadata extracted from `data:` URIs | string or `null` | Portion between `data:` and first comma |
| `info_v4Sess` | IPv4 interpretation | Human-readable explanation for IPv4 status | string or `null` | Example: `"IPv4 available but IPv6 was used"` |
| `info_v6Sess` | IPv6 interpretation | Human-readable explanation for IPv6 status | string or `null` | Example: `"No IPv6 support (no AAAA records)"` |
| `content_type` | MIME typing | Response `content-type` header | string or `null` | Example: `"application/javascript"` |
| `type` | Resource category | Playwright resource type | string | Examples: `document`, `script`, `image`, `fetch`, `media`, `stylesheet`, `font` |
| `dns_time` | Network timing breakdown | DNS lookup duration for this request | milliseconds (float) | `domainLookupEnd - domainLookupStart` |
| `tcp_time` | Network timing breakdown | TCP connect duration for this request | milliseconds (float) | `connectEnd - connectStart` |
| `ssl_time` | Network timing breakdown | TLS handshake duration for HTTPS requests | milliseconds (float) | `connectEnd - secureConnectionStart` |
| `ttfb` | Backend responsiveness | Time to first byte | milliseconds (float) | `responseStart - requestStart` |
| `download_time` | Transfer speed | Time spent receiving response body | milliseconds (float) | `responseEnd - responseStart`; can be negative in rare edge cases |
| `total_time` | Transaction duration | Full server processing duration | milliseconds (float) | `responseEnd` |
| `server_timing` | Server instrumentation | Value of `Server-Timing` response header | string or `null` | Raw header string |
| `protocol` | Transport hint | Protocol indicator derived from response data (currently from `alt-svc`) | string or `null` | Examples include hints like `h3=":443"; ma=86400` |
| `DNS_addr_list` | DNS evidence (combined) | All resolver answers collected for the resource host | array of strings | Concatenation of IPv4 + IPv6 lists from direct DNS queries |
| `external_dns_answers.ipv4` | DNS evidence (IPv4) | A-record answers from direct DNS resolution | array of strings | Example: `["104.18.95.41", "104.18.94.41"]` |
| `external_dns_answers.ipv6` | DNS evidence (IPv6) | AAAA-record answers from direct DNS resolution | array of strings | Example: `["2606:4700::6812:5e29"]` |
| `browser_dns_answers` | Browser-side DNS evidence | DNS answers recovered from Chromium NetLog enrichment | array of strings | Empty if NetLog parsing found no match |
| `Chromium_DNS_addr_list` | Browser-side DNS evidence (legacy alias) | Same content as `browser_dns_answers` | array of strings | Kept for compatibility |

## Status Conventions

### Domain-level `status`

| Value | Meaning |
| --- | --- |
| `200` | Domain processed normally |
| `-1` | Playwright page timeout |
| `-2` | Internet disconnected (`ERR_INTERNET_DISCONNECTED` / offline) |
| `-3` | Domain processing exceeded global total timeout |
| `-4` | Other Playwright error |

### Resource-level session status (`status_v4Sess`, `status_v6Sess`)

| Value | Meaning |
| --- | --- |
| Standard HTTP code (`2xx`, `3xx`, `4xx`, `5xx`) | Real HTTP response status for the used IP family |
| `600` | Address family available but not used for this request |
| `601` | Address family not available (notably no AAAA in current logic) |
| `-5` | Internal extraction/parsing error while building resource metrics |
| `null` | Not applicable / no usable value (e.g., blob/data resources, missing response details) |

## Units and Interpretation Notes

- Time units are mixed by design.
- Domain-level timers (`page_load_time`, `time_taken`, `cert_info.time`) are in seconds.
- Resource-level network timers (`dns_time`, `tcp_time`, `ssl_time`, `ttfb`, `download_time`, `total_time`, `load_time_*Sess`) are in milliseconds.
- `protocol` is currently best interpreted as a transport hint (`alt-svc`) rather than a strict negotiated protocol enum.
- `DNS_addr_list` and `external_dns_answers` come from direct DNS queries in the collector, while `browser_dns_answers` comes from Chromium NetLog post-processing.
- `Chromium_DNS_addr_list` duplicates `browser_dns_answers` for compatibility with earlier outputs.
