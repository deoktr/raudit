#!/usr/bin/env python3
"""Compare a raudit JSON output against a list of expected check statuses.

The expected list is a text file, one check per line:

    # id       status   reason (optional)
    SSH_001    pass
    SSH_038    fail     openssh 9.2 has no mlkem768x25519-sha256

`status` is `pass`, `fail` or `warning`; the reason is free text explaining why
a check does not pass. Blank lines and `#` comments are ignored. Every check
raudit reports must be listed with the right status, and every listed check
must be reported.
"""

import argparse
import difflib
import json
import logging
import sys

logger = logging.getLogger(__name__)

STATUSES = ("pass", "fail", "warning")


def finding_status(finding) -> str:
    """Status of a finding: pass, fail or warning (OCSF compliance status)."""

    return finding["compliance"]["status"].lower()


def output_statuses(output) -> tuple[dict[str, str], list[str]]:
    """Map check id to status from a raudit JSON output, and the duplicate ids."""

    statuses = {}
    duplicates = []
    for finding in output["findings"]:
        uid = finding["finding_info"]["uid"]
        if uid in statuses:
            duplicates.append(uid)
        statuses[uid] = finding_status(finding)
    return statuses, duplicates


def parse_expected(text, path="<expected>") -> dict[str, tuple[str, str]]:
    """Parse an expected list into a map of check id to (status, reason)."""

    expected = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            raise ValueError(f"{path}:{lineno}: missing status: {raw!r}")
        uid, status = parts[0], parts[1].lower()
        reason = parts[2] if len(parts) > 2 else ""
        if status not in STATUSES:
            raise ValueError(f"{path}:{lineno}: invalid status {status!r} for {uid}")
        if uid in expected:
            raise ValueError(f"{path}:{lineno}: duplicate check {uid}")
        expected[uid] = (status, reason)
    return expected


def load_expected(path) -> dict[str, tuple[str, str]]:
    with open(path) as f:
        return parse_expected(f.read(), path)


def compare_expected(expected, output) -> int:
    """Compare a raudit JSON output against the expected statuses.

    Return the number of differences: wrong status, unexpected check (reported
    but not listed), missing check (listed but not reported), duplicate id.
    """

    actual, duplicates = output_statuses(output)
    errors = 0

    for uid in duplicates:
        logger.warning(f"duplicate finding id: {uid}")
        errors += 1

    for uid, (status, reason) in expected.items():
        if uid not in actual:
            logger.warning(f"missing check {uid}: expected {status}, not reported")
            errors += 1
        elif actual[uid] != status:
            why = f" ({reason})" if reason else ""
            logger.warning(f"check {uid}: expected {status}{why}, got {actual[uid]}")
            errors += 1

    for uid, status in actual.items():
        if uid not in expected:
            logger.warning(f"unexpected check {uid}: {status}, not in the expected list")
            errors += 1

    return errors


def render_expected(output, previous=None) -> str:
    """Render the expected list for an output, keeping the reasons of a
    previous list for the checks whose status did not change."""

    previous = previous or {}
    actual, _ = output_statuses(output)
    lines = ["# id  status  reason (why the check does not pass)"]
    width = max((len(uid) for uid in actual), default=0)
    for uid in sorted(actual):
        status = actual[uid]
        reason = ""
        if uid in previous and previous[uid][0] == status:
            reason = previous[uid][1]
        line = f"{uid:<{width}}  {status:<7}  {reason}".rstrip()
        lines.append(line)
    return "\n".join(lines) + "\n"


def propose_expected(path, output, tag) -> bool:
    """Show the diff between the expected list and the one the output gives,
    and write it when the user accepts. Return True if written."""

    try:
        with open(path) as f:
            old_text = f.read()
    except FileNotFoundError:
        old_text = ""
    previous = parse_expected(old_text, path) if old_text else {}
    new_text = render_expected(output, previous)

    if new_text == old_text:
        logger.info(f"[{tag}] expected list unchanged: {path}")
        return False

    diff = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"{path} (current)",
        tofile=f"{path} (proposed)",
    )
    sys.stdout.writelines(diff)
    if not sys.stdin.isatty():
        logger.warning(f"[{tag}] not a terminal, proposed list not written")
        return False
    if input(f"\nWrite proposed list for {tag}? y/[n] ").lower() != "y":
        return False
    with open(path, "w") as f:
        f.write(new_text)
    logger.info(f"[{tag}] expected list written: {path}")
    return True


def setup_logging(log_level: str = "INFO"):
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(levelname)s %(message)s\x1b[39m")
    logging.addLevelName(logging.DEBUG, "\x1b[36m[*]")
    logging.addLevelName(logging.INFO, "\x1b[32m[+]")
    logging.addLevelName(logging.WARNING, "\x1b[33m[?]")
    logging.addLevelName(logging.ERROR, "\x1b[31m[!]")
    logging.addLevelName(logging.CRITICAL, "\x1b[31m[!!!]")
    handler.setFormatter(formatter)
    logging.basicConfig(level=getattr(logging, log_level.upper()), handlers=[handler])


def cli() -> int:
    parser = argparse.ArgumentParser(
        description="%(prog)s compare a raudit JSON output to an expected list."
    )
    parser.add_argument("--logging", default="info", help="logging level")
    parser.add_argument("-e", "--expected", required=True, help="expected list (.txt)")
    parser.add_argument("-o", "--output", required=True, help="raudit JSON output")
    parser.add_argument(
        "--update", action="store_true", help="propose an updated expected list"
    )
    args = parser.parse_args()
    setup_logging(args.logging)

    try:
        with open(args.output) as f:
            output = json.load(f)
        if args.update:
            propose_expected(args.expected, output, args.expected)
            return 0
        errors = compare_expected(load_expected(args.expected), output)
    except Exception as e:
        logger.error(str(e))
        return 1

    if errors:
        logger.error(f"invalid, {errors} differences")
        return 1
    logger.info("valid, all checks have the expected status")
    return 0


if __name__ == "__main__":
    sys.exit(cli())
