"""Command-line interface for first15."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path

from first15 import __version__
from first15.brief import Config, analyze, render_human, render_markdown
from first15.events import InputError, load_paths


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _positive_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    try:
        timedelta(hours=value)
    except OverflowError:
        raise argparse.ArgumentTypeError("value is too large") from None
    return value


def _non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return value


def _non_negative_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    try:
        timedelta(minutes=value)
    except OverflowError:
        raise argparse.ArgumentTypeError("value is too large") from None
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="first15",
        description=(
            "Turn Windows Security/System and Sysmon exports into a plain-English "
            "incident brief: logon story, privilege changes, process activity, "
            "persistence, and tamper signals, each with evidence events."
        ),
        epilog=(
            "Input formats: JSONL or a JSON array of flat event objects, Windows "
            "Event XML (wevtutil / python-evtx output), flat CSV with headers such "
            "as Timestamp,EventID,Channel,Computer,TargetUserName,LogonType,IpAddress, "
            'or binary .evtx with the optional extra (pip install "first15[evtx]"). '
            "Directories are scanned non-recursively for supported files. "
            "Malformed items are excluded and counted; they never become findings. "
            "Exit codes: 0 = no findings at LOW or above, 1 = at least one LOW+ "
            "finding, 2 = usage or input error."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="INPUT",
        help="Event export file (.json/.jsonl/.ndjson/.xml/.csv/.evtx) or a directory of them",
    )
    parser.add_argument(
        "--format",
        choices=["human", "markdown", "json"],
        default="human",
        help="Output format (default: human)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout (same as --format json)",
    )
    parser.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Write the brief to FILE instead of stdout",
    )
    parser.add_argument(
        "--burst-threshold",
        type=_positive_int,
        default=10,
        metavar="N",
        help="Failures for one account/source before a success counts as a burst-then-success "
        "(default: 10)",
    )
    parser.add_argument(
        "--spray-threshold",
        type=_positive_int,
        default=10,
        metavar="N",
        help="Distinct accounts failed from one source before it counts as spraying (default: 10)",
    )
    parser.add_argument(
        "--window-hours",
        type=_positive_float,
        default=24.0,
        metavar="HOURS",
        help="Window for burst, spray, pre-auth and lateral-movement checks, and how far "
        "before a success to count its preceding failures (default: 24)",
    )
    parser.add_argument(
        "--gap-minutes",
        type=_non_negative_float,
        default=30.0,
        metavar="MINUTES",
        help="Flag silences longer than this (and ten times the host/channel group's "
        "typical event spacing) in one log, and check for EventRecordID holes "
        "(default: 30). 0 disables both gap checks",
    )
    parser.add_argument(
        "--lateral-threshold",
        type=_positive_int,
        default=3,
        metavar="N",
        help="Distinct hosts (or accounts, per source) with successful network logons "
        "in the window before lateral movement is flagged (default: 3)",
    )
    parser.add_argument(
        "--top-pairs",
        type=_non_negative_int,
        default=10,
        metavar="N",
        help="Parent->child process pairs to list (default: 10)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = load_paths(args.inputs)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not result.events:
        detail = f" ({len(result.errors)} malformed item(s) excluded)" if result.errors else ""
        print(f"error: no parseable events in the input{detail}", file=sys.stderr)
        for err in result.errors[:5]:
            print(f"  {err}", file=sys.stderr)
        return 2

    config = Config(
        burst_threshold=args.burst_threshold,
        spray_threshold=args.spray_threshold,
        window_hours=args.window_hours,
        top_pairs=args.top_pairs,
        gap_minutes=args.gap_minutes,
        lateral_threshold=args.lateral_threshold,
    )
    analysis = analyze(
        result.events, config, result.files, result.errors, result.duplicates_excluded
    )

    fmt = "json" if args.json_output else args.format
    if fmt == "json":
        payload = {"tool": "first15", "version": __version__}
        payload.update(analysis.to_dict())
        text = json.dumps(payload, indent=2)
    elif fmt == "markdown":
        text = render_markdown(analysis, "first15", __version__)
    else:
        text = render_human(analysis, "first15", __version__)

    if args.output:
        try:
            Path(args.output).write_text(
                text.rstrip() + "\n",
                encoding="utf-8",
                errors="backslashreplace",
                newline="\n",
            )
        except OSError as exc:
            print(f"error: cannot write output: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError, OSError):
            pass
        print(text)

    has_finding = any(f.severity != "INFO" for f in analysis.findings)
    return 1 if has_finding else 0


if __name__ == "__main__":
    raise SystemExit(main())
