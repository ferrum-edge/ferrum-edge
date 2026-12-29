#!/usr/bin/env python3
"""Report arithmetic and `--json` entries for run_payload_test.sh.

The runner used to shell out to `bc` for latency formatting, direct-baseline
overhead and the Ferrum-vs-Envoy winner. Without `bc` every comparison
silently evaluated false, so unequal runs were reported as `TIE 0.0%` and
latencies as `0.00ms` (#7615). Python 3 is already a stated prerequisite, so
the arithmetic lives here and a malformed value is an error, not a zero.

Usage:
    payload_report.py latency <microseconds>
    payload_report.py overhead <direct_rps> <gateway_rps>
    payload_report.py compare <ferrum_rps> <envoy_rps>   # prints WINNER|OVERHEAD
    payload_report.py report < bench_output              # prints strict JSON
    payload_report.py leg <name> <content_type> <protocol> <size> <leg> < report
"""

import json
import math
import sys


def number(text):
    """Parse a finite, non-negative measurement or raise ValueError."""
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"not a finite non-negative measurement: {text!r}")
    return value


def format_latency_us(us):
    us = number(us)
    if us >= 1_000_000:
        return f"{us / 1_000_000:.2f}s"
    if us >= 1000:
        return f"{us / 1000:.2f}ms"
    return f"{us:.0f}us"


def direct_overhead(direct_rps, gateway_rps):
    """Gateway throughput loss relative to the direct baseline."""
    direct_rps, gateway_rps = number(direct_rps), number(gateway_rps)
    if direct_rps == 0:
        return "N/A"
    return f"{(direct_rps - gateway_rps) / direct_rps * 100:.1f}%"


def compare(ferrum_rps, envoy_rps):
    """Return (winner, overhead) for two valid runs.

    TIE is reserved for equal throughput; any difference names a winner.
    """
    ferrum_rps, envoy_rps = number(ferrum_rps), number(envoy_rps)
    if ferrum_rps > envoy_rps:
        if envoy_rps == 0:
            return "FERRUM", "N/A"
        return "FERRUM", f"+{(ferrum_rps - envoy_rps) / envoy_rps * 100:.1f}%"
    if envoy_rps > ferrum_rps:
        if ferrum_rps == 0:
            return "ENVOY", "N/A"
        return "ENVOY", f"-{(envoy_rps - ferrum_rps) / ferrum_rps * 100:.1f}%"
    return "TIE", "0.0%"


def normalize_report(output):
    """Return a bench report as strict JSON.

    The saved files and the `--json` document must stay readable for any JSON
    parser, so output that is not a JSON object, or that holds a non-finite
    number, is replaced by an invalid report.
    """
    try:
        report = json.loads(output)
        if isinstance(report, dict):
            return json.dumps(report, allow_nan=False)
    except ValueError:
        pass
    return json.dumps(
        {"valid": False, "invalid_reasons": ["payload_bench printed a malformed report"]}
    )


def leg_entry(name, content_type, protocol, size, leg, report):
    """Return one entry of the runner's `--json` document."""
    return json.dumps(
        {
            "name": name,
            "content_type": content_type,
            "protocol": protocol,
            "size": size,
            "leg": leg,
            "report": json.loads(report),
        },
        allow_nan=False,
    )


def main(argv):
    commands = {
        "latency": (1, lambda a: format_latency_us(a[0])),
        "overhead": (2, lambda a: direct_overhead(a[0], a[1])),
        "compare": (2, lambda a: "|".join(compare(a[0], a[1]))),
        "report": (0, lambda a: normalize_report(sys.stdin.buffer.read())),
        "leg": (5, lambda a: leg_entry(*a, sys.stdin.buffer.read())),
    }
    if len(argv) < 2 or argv[1] not in commands or len(argv) - 2 != commands[argv[1]][0]:
        print(__doc__.strip(), file=sys.stderr)
        return 64
    run = commands[argv[1]][1]
    try:
        print(run(argv[2:]))
    except ValueError as exc:
        print(f"payload_report.py {argv[1]}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
