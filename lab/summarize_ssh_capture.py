#!/usr/bin/env python3
"""Summarize bounded SSH PCAP transport metadata without emitting endpoint IDs.

Input PCAP stays local. Run this only on a consented, filtered capture.
No IP/MAC addresses, ports, payloads, usernames, commands or PCAP paths are output.
"""
import argparse
import json
import subprocess
from collections import Counter
from decimal import Decimal, InvalidOperation
from pathlib import Path


FIELDS = ("frame.time_relative", "tcp.flags.syn", "tcp.flags.ack",
          "tcp.flags.fin", "tcp.flags.reset")


def parse_tshark_rows(text):
    """Return bounded aggregate facts. Reject malformed or non-TCP records."""
    times = []
    counts = Counter()
    for line_number, line in enumerate(text.splitlines(), start=1):
        values = line.split("\t")
        if len(values) != len(FIELDS):
            raise ValueError(f"Unexpected field count on frame row {line_number}")
        try:
            t = Decimal(values[0])
        except InvalidOperation as exc:
            raise ValueError(f"Invalid frame timestamp on row {line_number}") from exc
        if not t.is_finite() or t < 0:
            raise ValueError(f"Invalid frame timestamp on row {line_number}")
        flags = values[1:]
        if any(value not in ("0", "1", "True", "False") for value in flags):
            raise ValueError(f"Invalid TCP flag on row {line_number}")
        times.append(t)
        for flag_name, value in zip(FIELDS[1:], flags):
            if value in ("1", "True"):
                counts[flag_name.rsplit(".", 1)[1]] += 1
        if len(times) > 150:
            raise ValueError("More than 150 TCP packets; capture outside bounded scope")
    if not times:
        raise ValueError("No matching TCP frames found")
    if times != sorted(times):
        raise ValueError("Nonmonotonic relative timestamps")
    return {
        "evidence_class": "authorized_live_capture_operator_review_required",
        "status": "local_transport_metadata_only",
        "tcp_frames": len(times),
        "relative_first_seconds": str(times[0]),
        "relative_last_seconds": str(times[-1]),
        "relative_span_seconds": str(times[-1] - times[0]),
        "tcp_flags_set_count": {name: counts[name] for name in ("syn", "ack", "fin", "reset")},
        "limitations": [
            "This summary does not identify users, prove SSH authentication, or show encrypted command contents.",
            "Operator must correlate separately with local authentication/audit records.",
            "PCAP source, filter, provenance and integrity must be reviewed locally before publication."
        ]
    }


def summarize(pcap, tshark="tshark"):
    if not Path(pcap).is_file():
        raise ValueError("Input capture does not exist")
    result = subprocess.run(
        [tshark, "-r", str(pcap), "-n", "-Y", "tcp",
         "-T", "fields", "-E", "separator=/t",
         *[item for field in FIELDS for item in ("-e", field)]],
        check=True, capture_output=True, text=True,
    )
    return parse_tshark_rows(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", help="Private filtered capture path (never printed)")
    parser.add_argument("--tshark", default="tshark", help="TShark binary")
    args = parser.parse_args()
    # Do not log exceptions or command arguments containing private paths.
    try:
        data = summarize(args.pcap, args.tshark)
    except (OSError, ValueError, subprocess.CalledProcessError):
        parser.exit(1, "ERROR: local PCAP analysis failed; inspect privately\n")
    print(json.dumps(data, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
