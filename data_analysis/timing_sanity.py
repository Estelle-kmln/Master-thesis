#!/usr/bin/env python
"""
Shared timing-field sanity check, used by plot_timing_by_media_type.py,
plot_timing_breakdown.py, plot_speed_vs_size.py and
plot_cdf_dualstack_timing.py.

THE BUG
-------
A minority of resources carry a corrupted timing sub-record: total_time
== -1 (a sentinel the collector/analysis pipeline emits when the overall
load timing couldn't be captured for that resource -- e.g. the session
errored out or timed out), while phase fields such as download_time were
still computed downstream from total_time (something like
download_time = total_time - ttfb), so the -1 sentinel leaks through as
a large *negative* download_time even though ttfb itself looks like a
perfectly normal, real measurement.

Checked directly against top100crux_cleaned_dual_stack_http2_no_quic.json:
every resource with total_time == -1 has a negative download_time, and
every resource with a negative download_time has total_time == -1 (100%
overlap, 4/4 in that file). Nothing else about the resource is wrong --
its size, media type, IP version classification, status codes, etc. are
all fine. Only the timing phase fields (dns_time, tcp_time, ssl_time,
ttfb, download_time, total_time) for that one resource are unusable.

Because this file is small (4 affected resources), before this fix the
issue was easy to miss: it barely moves a median/CDF computed over
thousands of points, but it can visibly wreck a boxplot or a stacked bar
for a media type / bucket that happens to have very few samples (see
plot_timing_by_media_type.py's "media" bucket, where 4 corrupted points
out of ~26 pulled the whole box hundreds of ms negative).

THE FIX
-------
TimingIssueTracker.clean(resource, ...) is a drop-in replacement for
reading the 6 raw timing fields off a resource dict one at a time
(resource.get("dns_time"), resource.get("download_time"), etc.). It
flags a resource as corrupted if:
  - total_time is present and negative (the primary signal, since that's
    the field that carries the -1 sentinel in every case seen so far), OR
  - any of the 6 timing fields is negative (a defensive fallback, in case
    a future/other dataset has a corrupted field without total_time also
    being negative -- times can't legitimately be negative for any of
    these phases).
For a flagged resource, ALL 6 timing fields are replaced with None
(rather than, say, only blanking the one negative field), because if
total_time is untrustworthy there's no way to know the other phase
splits for that resource are trustworthy either -- the whole timing
sub-record for that resource came out of the same broken measurement.
The resource is NOT dropped from the dataset entirely: only its timing
fields are nulled out, so it's still counted correctly anywhere that
doesn't depend on timing (sample counts, media-type/hop-count/size
breakdowns, etc.).

Every flagged resource is recorded so it can be written to a CSV report
and summarized on stderr/txt at the end of the run.
"""
import csv
import os
import sys
from collections import defaultdict

# The 6 raw timing fields every script reads off a resource, in a fixed
# order used everywhere below (CSV columns, report rows, etc.).
TIMING_FIELDS = ["dns_time", "tcp_time", "ssl_time", "ttfb", "download_time", "total_time"]


class TimingIssueTracker:
    """
    One instance per script run. Call `.clean(resource, ...)` once per
    resource, in place of reading resource.get(field) for each of the 6
    timing fields individually. Returns {field: value_or_None}, with all
    6 fields set to None if the resource's timing sub-record is
    corrupted (see module docstring for the detection rule).

    The `context` kwargs (domain, url, media_type, protocol, mode,
    ip_version) are optional and only used to make the CSV report/stderr
    summary readable -- pass whatever a given script already has on hand
    at the call site, in whatever combination makes sense there.
    """

    def __init__(self, script_name):
        self.script_name = script_name
        self.n_resources_seen = 0
        self.n_resources_flagged = 0
        self.flagged_rows = []
        # (protocol, mode) -> count, for the stderr/txt breakdown.
        self.counts_by_context = defaultdict(int)

    def clean(self, resource, domain=None, url=None, media_type=None,
              protocol=None, mode=None, ip_version=None):
        self.n_resources_seen += 1
        raw = {field: resource.get(field) for field in TIMING_FIELDS}

        total_time = raw["total_time"]
        is_corrupt = (total_time is not None and total_time < 0) or any(
            v is not None and v < 0 for v in raw.values()
        )
        if not is_corrupt:
            return raw

        self.n_resources_flagged += 1
        self.counts_by_context[(protocol, mode)] += 1
        row = {
            "script": self.script_name,
            "domain": domain or "",
            "url": url or "",
            "media_type": media_type or "",
            "protocol": protocol or "",
            "mode": mode or "",
            "ip_version": ip_version or "",
        }
        for field in TIMING_FIELDS:
            row[f"raw_{field}"] = raw[field] if raw[field] is not None else ""
        self.flagged_rows.append(row)

        return {field: None for field in TIMING_FIELDS}

    def write_report(self, output_dir):
        """
        Write invalid_timing_resources_{script}.csv (one row per flagged
        resource) and invalid_timing_summary_{script}.txt (the same text
        printed to stderr), and return (csv_path, txt_path). Safe to call
        even when nothing was flagged -- both files are still written, so
        a clean run leaves an explicit "0 flagged" record rather than
        just silence.
        """
        csv_path = os.path.join(output_dir, f"invalid_timing_resources_{self.script_name}.csv")
        fieldnames = ["script", "domain", "url", "media_type", "protocol", "mode", "ip_version"] + \
            [f"raw_{field}" for field in TIMING_FIELDS]
        with open(csv_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in self.flagged_rows:
                writer.writerow(row)

        pct = 100 * self.n_resources_flagged / self.n_resources_seen if self.n_resources_seen else 0.0
        lines = [
            f"Timing sanity check ({self.script_name}):",
            f"  {self.n_resources_flagged}/{self.n_resources_seen} resource(s) "
            f"({pct:.3f}%) had a corrupted timing sub-record (total_time == -1 "
            "sentinel, or a negative dns/tcp/ssl/ttfb/download/total field) and had "
            "ALL 6 timing fields dropped (set to None/excluded from every median, "
            "CDF, boxplot, etc.). The resource itself is still kept wherever timing "
            "isn't involved (sample counts, size/hop-count breakdowns, ...).",
        ]
        if self.counts_by_context:
            lines.append("  Breakdown by (protocol, mode):")
            for (protocol, mode), n in sorted(self.counts_by_context.items(), key=lambda kv: -kv[1]):
                lines.append(f"    {protocol or '-'} / {mode or '-'}: {n}")
        lines.append(f"  Full list of flagged resources written to {csv_path}")
        summary_text = "\n".join(lines)

        print(summary_text, file=sys.stderr)

        txt_path = os.path.join(output_dir, f"invalid_timing_summary_{self.script_name}.txt")
        with open(txt_path, "w") as f:
            f.write(summary_text + "\n")

        return csv_path, txt_path
