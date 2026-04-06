#!/usr/bin/env python3
"""
checklogipt.py

Created April 6, 2026 by Robert Patrick

This script is released to the public domain

Purpose:
    Parse iptables log events from either:
      1) a syslog-style logfile such as /var/log/syslog
      2) the systemd journal via journalctl

    The script summarizes selected fields and can optionally send an email alert
    containing the summary when matching iptables log events are found.

Supported execution models:
    - Manual, operator-invoked runs
    - Recurring scheduled runs via cron or systemd timer

Supported input modes:
    - file    : parse a syslog file
    - journal : parse the systemd journal using journalctl

Supported output formats:
    - table
    - csv
    - json

Output field order across all formats:
    1. timestamp
    2. input_interface
    3. protocol
    4. source_port
    5. destination_port
    6. source_address
    7. destination_address

Port normalization:
    For protocols that do not use ports (ICMP, ICMPv6, ESP, AH, GRE, IPIP, etc.),
    source and destination port are emitted as the configured null-port value,
    which defaults to "-".

State tracking:
    - File mode uses inode + byte offset
    - Journal mode uses journal cursor

Journal mode first-run behavior with state enabled:
    - The script initializes the journal cursor and does not emit historical
      entries. This avoids flooding output or email with old journal data.

Optional whitelist support:
    - A whitelist file may be provided with --whitelist-file PATH
    - If an event source IP address matches an entry in the whitelist, that
      event is suppressed and not reported in output or email
    - Matching supports:
        * exact IPv4 addresses
        * exact IPv6 addresses
        * IPv4 CIDR ranges
        * IPv6 CIDR ranges
    - This is intended for approved scanners, monitoring systems, or other
      known/expected sources that should not trigger reporting

Whitelist file format:
    - One address or CIDR per line
    - Blank lines ignored
    - Lines starting with # are comments
    - Inline comments after # are also ignored

Examples:
    192.0.2.10
    2001:db8::25
    198.51.100.0/24
    2001:db8:abcd::/48
    # approved monitoring scanner
    203.0.113.44

Operational note:
    - Whitelist suppression happens after the event is parsed and after port
      normalization logic is applied
    - Suppressed events do not appear in output, do not count toward MATCH_COUNT,
      and do not trigger email content

Dependencies:
    - Python 3 standard library only
    - For file mode: readable logfile
    - For journal mode: journalctl
    - For email mode: mail, mailx, or sendmail (e.g., from postfix package)

Notes:
    - Reading /var/log/syslog or the systemd journal may require root privileges
    - Writing temporary state to /dev/shm may require root privileges
===============================================================================
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

VERSION = "2026.04.06"

SCRIPT_NAME = os.path.basename(sys.argv[0])

# ------------------------------------------------------------------------------
# Default configuration
#
# These defaults are used unless overridden by command-line options.
# ------------------------------------------------------------------------------

DEFAULT_INPUT_MODE = "file"
DEFAULT_LOG_FILE = "/var/log/syslog"
DEFAULT_STATE_FILE = f"/dev/shm/{SCRIPT_NAME}.state"
DEFAULT_NULL_PORT_VALUE = "-"
DEFAULT_OUTPUT_FORMAT = "table"
DEFAULT_EMAIL_SUBJECT = "[iptables] Matching log events detected"
DEFAULT_JOURNAL_MATCH = "iptables:"
DEFAULT_WHITELIST_FILE = ""


# ------------------------------------------------------------------------------
# Data model
#
# Using a dataclass makes each parsed event explicit and keeps formatting logic
# easier to follow.
# ------------------------------------------------------------------------------

@dataclass
class EventRecord:
    """
    Represents one parsed iptables log event in normalized form.

    Field order intentionally matches across all output formats.
    """
    timestamp: str
    input_interface: str
    protocol: str
    source_port: str
    destination_port: str
    source_address: str
    destination_address: str


# ------------------------------------------------------------------------------
# Logging helpers
#
# Emitted informational and error output; useful when run from CLI or debugging.
# ------------------------------------------------------------------------------

def log_info(message: str, quiet: bool) -> None:
    """Emit an informational message unless quiet mode is enabled."""
    if not quiet:
        print(f"[INFO] {message}", file=sys.stderr)


def log_error(message: str) -> None:
    """Emit an error message to stderr."""
    print(f"[ERROR] {message}", file=sys.stderr)


def die(message: str, exit_code: int = 1) -> None:
    """Print an error message and terminate execution."""
    log_error(message)
    sys.exit(exit_code)


# ------------------------------------------------------------------------------
# Argument parsing
#
# argparse is the standard-library method to implement robust CLI handling.
# ------------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    """Construct and return the argument parser."""
    parser = argparse.ArgumentParser(
        prog="checklogipt.py",
        description=(
            "Summarize iptables log events from a syslog file or from journald."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        "--input-mode",
        default=DEFAULT_INPUT_MODE,
        choices=("file", "journal"),
        help="Input mode: file or journal (default: file)",
    )
    parser.add_argument(
        "--file",
        dest="log_file",
        default=DEFAULT_LOG_FILE,
        help=f"Log file to parse in file mode (default: {DEFAULT_LOG_FILE})",
    )
    parser.add_argument(
        "--state-file",
        default=DEFAULT_STATE_FILE,
        help=f"State file path for incremental processing (default: {DEFAULT_STATE_FILE})",
    )
    parser.add_argument(
        "--no-state",
        action="store_true",
        help="Disable state tracking and parse all available input",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        default=DEFAULT_OUTPUT_FORMAT,
        choices=("table", "csv", "json"),
        help="Output format: table, csv, json (default: table)",
    )
    parser.add_argument(
        "--null-port",
        default=DEFAULT_NULL_PORT_VALUE,
        help=f'Value to use for protocols without ports (default: "{DEFAULT_NULL_PORT_VALUE}")',
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress informational output when no matches found",
    )
    parser.add_argument(
        "--journal-match",
        default=DEFAULT_JOURNAL_MATCH,
        help=f'String used to identify journal entries of interest (default: "{DEFAULT_JOURNAL_MATCH}")',
    )
    parser.add_argument(
        "--whitelist-file",
        default=DEFAULT_WHITELIST_FILE,
        help="Optional file containing source IPs or CIDR ranges to suppress from reporting",
    )
    parser.add_argument(
        "--email-to",
        default="",
        help="Send email alert to recipient when matches exist",
    )
    parser.add_argument(
        "--email-from",
        default="",
        help="Optional From address for email alert",
    )
    parser.add_argument(
        "--email-subject",
        default=DEFAULT_EMAIL_SUBJECT,
        help="Override email subject",
    )
    parser.add_argument(
        "--email-command",
        default="auto",
        choices=("auto", "mail", "mailx", "sendmail"),
        help="Force email backend: auto, mail, mailx, sendmail",
    )

    return parser


# ------------------------------------------------------------------------------
# Environment and dependency validation
#
# The Python script itself uses only standard libraries, but the operating model
# depends on some external system tools for journald and email delivery.
# ------------------------------------------------------------------------------

def require_command(command_name: str) -> None:
    """
    Ensure an external command exists in PATH.

    This is used only for capabilities that still require OS-level helpers,
    such as journalctl or local mail tools.
    """
    if shutil.which(command_name) is None:
        die(f"Required command not found: {command_name}")


def validate_environment(args: argparse.Namespace) -> None:
    """
    Validate input source, state-file location, and optional whitelist file.

    File mode:
        The configured logfile must exist and be readable.

    Journal mode:
        journalctl must exist and be readable with current privileges.

    State mode:
        If state tracking is enabled, the state-file directory must exist and be
        writable, or the file itself must already exist and be writable.

    Whitelist mode:
        If a whitelist file is supplied, it must exist and be readable.
    """
    if args.input_mode == "file":
        if not os.path.isfile(args.log_file):
            die(f"Log file does not exist: {args.log_file}")
        if not os.access(args.log_file, os.R_OK):
            die(f"Log file is not readable: {args.log_file}")

    elif args.input_mode == "journal":
        require_command("journalctl")
        try:
            subprocess.run(
                ["journalctl", "--no-pager", "-n", "1"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                text=True,
            )
        except subprocess.CalledProcessError:
            die("Unable to read systemd journal; run with sufficient privileges")

    if not args.no_state:
        state_dir = os.path.dirname(args.state_file) or "."
        if not os.path.isdir(state_dir):
            die(f"State file directory does not exist: {state_dir}")

        if os.path.exists(args.state_file):
            if not os.access(args.state_file, os.W_OK):
                die(f"State file is not writable: {args.state_file}")
        else:
            if not os.access(state_dir, os.W_OK):
                die(f"State file directory is not writable: {state_dir}")

    if args.whitelist_file:
        if not os.path.isfile(args.whitelist_file):
            die(f"Whitelist file does not exist: {args.whitelist_file}")
        if not os.access(args.whitelist_file, os.R_OK):
            die(f"Whitelist file is not readable: {args.whitelist_file}")


# ------------------------------------------------------------------------------
# State handling
#
# The state file uses a simple KEY=VALUE format and is used to keep a pointer
# across subsequent runs to avoid alerting on previously identified events.
#
# File mode state:
#   MODE=file
#   INODE=<inode>
#   OFFSET=<byte_offset>
#
# Journal mode state:
#   MODE=journal
#   CURSOR=<journal_cursor>
# ------------------------------------------------------------------------------

def parse_state_file(state_file: str) -> dict:
    """
    Load the state file into a simple dictionary.

    The file format is intentionally plain text and easy for operators to inspect.
    Unknown keys are ignored by callers.
    """
    state = {}
    if not os.path.exists(state_file):
        return state

    try:
        with open(state_file, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                state[key.strip()] = value.strip()
    except OSError as exc:
        die(f"Failed to read state file {state_file}: {exc}")

    return state


def write_state_file(state_file: str, kv_pairs: Sequence[Tuple[str, str]]) -> None:
    """
    Write the state file atomically.

    Writing via a temporary file and then replacing the target reduces the risk
    of leaving a partial state file behind if the script is interrupted.
    """
    state_dir = os.path.dirname(state_file) or "."
    temp_path = os.path.join(state_dir, f".{os.path.basename(state_file)}.tmp")

    try:
        with open(temp_path, "w", encoding="utf-8") as fh:
            for key, value in kv_pairs:
                fh.write(f"{key}={value}\n")
        os.replace(temp_path, state_file)
    except OSError as exc:
        die(f"Failed to write state file {state_file}: {exc}")


def load_file_state(state_file: str) -> Tuple[str, int]:
    """
    Load file-mode state.

    Returns:
        (previous_inode, previous_offset)

    The offset is returned as an integer byte position. Missing or invalid values
    default to zero.
    """
    state = parse_state_file(state_file)

    prev_mode = state.get("MODE", "")
    if prev_mode and prev_mode != "file":
        die(f"State file mode mismatch: expected MODE=file in {state_file}")

    prev_inode = state.get("INODE", "")
    prev_offset_text = state.get("OFFSET", "0")

    try:
        prev_offset = int(prev_offset_text)
        if prev_offset < 0:
            prev_offset = 0
    except ValueError:
        prev_offset = 0

    return prev_inode, prev_offset


def write_file_state(state_file: str, inode: int, offset: int) -> None:
    """Persist file-mode state."""
    write_state_file(
        state_file,
        [
            ("MODE", "file"),
            ("INODE", str(inode)),
            ("OFFSET", str(offset)),
        ],
    )


def load_journal_state(state_file: str) -> str:
    """
    Load journal-mode state.

    Returns:
        the previously stored journal cursor, or empty string if none exists.
    """
    state = parse_state_file(state_file)

    prev_mode = state.get("MODE", "")
    if prev_mode and prev_mode != "journal":
        die(f"State file mode mismatch: expected MODE=journal in {state_file}")

    return state.get("CURSOR", "")


def write_journal_state(state_file: str, cursor: str) -> None:
    """Persist journal-mode state."""
    write_state_file(
        state_file,
        [
            ("MODE", "journal"),
            ("CURSOR", cursor),
        ],
    )


# ------------------------------------------------------------------------------
# Whitelist handling
#
# Optionally read in a list of IPv4 and IPv6 addresses and CIDR ranges, where
# this list is used as a whitelist of known or trusted addresses not to report
# when log events match these addresses as sources. Suppress, don't alert.
#
# Implementation details:
#   - A line such as "192.0.2.10" is treated as a single-host network
#   - A line such as "192.0.2.0/24" is treated as a network
#   - Same behavior applies to IPv6
# ------------------------------------------------------------------------------

def normalize_whitelist_lines(whitelist_path: str) -> List[str]:
    """
    Load and normalize whitelist lines from the supplied file.

    Normalization performed:
        - strip inline comments beginning with '#'
        - trim leading/trailing whitespace
        - remove blank lines
    """
    normalized = []

    try:
        with open(whitelist_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.split("#", 1)[0].strip()
                if line:
                    normalized.append(line)
    except OSError as exc:
        die(f"Failed to read whitelist file {whitelist_path}: {exc}")

    return normalized


def load_whitelist_networks(whitelist_path: str, quiet: bool) -> List[ipaddress._BaseNetwork]:
    """
    Parse whitelist entries into ipaddress network objects.

    Supported inputs:
        - single IPv4 address
        - single IPv6 address
        - IPv4 CIDR range
        - IPv6 CIDR range

    Single IP addresses are converted to /32 or /128 networks respectively.

    Invalid entries are skipped with an informational warning rather than
    aborting the whole script. That is safer operationally for a long-lived
    whitelist file where one bad line should not stop alerting entirely.
    """
    if not whitelist_path:
        return []

    networks: List[ipaddress._BaseNetwork] = []
    entries = normalize_whitelist_lines(whitelist_path)

    for entry in entries:
        try:
            if "/" in entry:
                network = ipaddress.ip_network(entry, strict=False)
            else:
                addr = ipaddress.ip_address(entry)
                if addr.version == 4:
                    network = ipaddress.ip_network(f"{entry}/32", strict=False)
                else:
                    network = ipaddress.ip_network(f"{entry}/128", strict=False)
            networks.append(network)
        except ValueError:
            log_info(
                f"Ignoring invalid whitelist entry: {entry}",
                quiet=quiet,
            )

    return networks


def source_is_whitelisted(source_ip: str, whitelist_networks: Sequence[ipaddress._BaseNetwork]) -> bool:
    """
    Determine whether a source IP falls within any configured whitelist entry.

    If the log line has no valid source IP, the event cannot be whitelisted by
    address/range and therefore returns False.
    """
    if not whitelist_networks:
        return False

    try:
        src_addr = ipaddress.ip_address(source_ip)
    except ValueError:
        return False

    for network in whitelist_networks:
        # Comparing IPv4 against IPv6 networks or vice versa is safe here.
        if src_addr.version == network.version and src_addr in network:
            return True

    return False


# ------------------------------------------------------------------------------
# File metadata helpers
#
# File mode state tracking uses inode and byte offset. This allows the script to
# detect normal append behavior versus rotation or truncation.
# ------------------------------------------------------------------------------

def get_file_inode(path: str) -> int:
    """Return the inode number for a file."""
    return os.stat(path).st_ino


def get_file_size(path: str) -> int:
    """Return the file size in bytes."""
    return os.stat(path).st_size


# ------------------------------------------------------------------------------
# Input preparation - file mode
#
# Behavior:
#   --no-state:
#       Read the full configured logfile.
#
#   state enabled, first run:
#       Read the full configured logfile and initialize state.
#
#   state enabled, subsequent runs:
#       Read only newly appended bytes using the stored byte offset.
#
#   rotation/truncation:
#       If inode changes or file shrinks, read the full current logfile and
#       refresh the state.
# ------------------------------------------------------------------------------

def prepare_input_slice_file(log_file: str, state_file: str, use_state: bool) -> str:
    """
    Return the relevant input slice from the logfile as text.

    The input slice is the exact portion of the file that should be parsed
    during this invocation.
    """
    if not use_state:
        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError as exc:
            die(f"Failed to read log file {log_file}: {exc}")

    current_inode = get_file_inode(log_file)
    current_size = get_file_size(log_file)

    prev_inode, prev_offset = load_file_state(state_file)

    # First stateful run in file mode:
    # read the full current file, then save the inode and current size.
    if not prev_inode:
        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
            write_file_state(state_file, current_inode, current_size)
            return content
        except OSError as exc:
            die(f"Failed to read log file {log_file}: {exc}")

    # Normal append case:
    # same inode and stored offset is within current file size.
    if prev_inode == str(current_inode) and prev_offset <= current_size:
        try:
            with open(log_file, "rb") as fh:
                fh.seek(prev_offset)
                new_bytes = fh.read()
            write_file_state(state_file, current_inode, current_size)
            return new_bytes.decode("utf-8", errors="replace")
        except OSError as exc:
            die(f"Failed to read log file incrementally {log_file}: {exc}")

    # Rotation or truncation case:
    # read the full current file and refresh state.
    try:
        with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        write_file_state(state_file, current_inode, current_size)
        return content
    except OSError as exc:
        die(f"Failed to read log file {log_file}: {exc}")


# ------------------------------------------------------------------------------
# Input preparation - journal mode
#
# Behavior:
#   --no-state:
#       Read all retained matching kernel journal entries.
#
#   state enabled, first run:
#       Initialize the cursor only and produce no input or output.
#
#   state enabled, subsequent runs:
#       Read only entries after the stored cursor.
# ------------------------------------------------------------------------------

CURSOR_PATTERN = re.compile(r"^-- cursor: (.+)$", re.MULTILINE)


def extract_last_cursor(journal_text: str) -> str:
    """
    Extract the last journal cursor from journalctl output with --show-cursor.

    journalctl appends a line such as:
        -- cursor: s=...
    """
    matches = CURSOR_PATTERN.findall(journal_text)
    return matches[-1].strip() if matches else ""


def run_journalctl(command: Sequence[str]) -> str:
    """Run journalctl and return decoded stdout text."""
    try:
        result = subprocess.run(
            list(command),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            text=True,
        )
        return result.stdout
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if exc.stderr else str(exc)
        die(f"journalctl command failed: {stderr}")
        raise  # unreachable, kept for type checkers


def prepare_input_slice_journal(
    journal_match: str,
    state_file: str,
    use_state: bool,
) -> str:
    """
    Return the relevant input slice from the systemd journal as text.

    Journal mode always reads kernel log lines in short ISO output format to
    remain consistent with the original shell script.
    """
    if not use_state:
        output = run_journalctl(
            ["journalctl", "-k", "--no-pager", "-o", "short-iso"]
        )
        return "\n".join(
            line for line in output.splitlines() if journal_match in line
        )

    prev_cursor = load_journal_state(state_file)

    # First stateful journal run:
    # initialize cursor only, emit no historical entries.
    if not prev_cursor:
        output = run_journalctl(
            ["journalctl", "-k", "--no-pager", "-n", "1", "--show-cursor"]
        )
        init_cursor = extract_last_cursor(output)
        if init_cursor:
            write_journal_state(state_file, init_cursor)
        return ""

    # Subsequent journal runs:
    # read only entries after stored cursor, then update cursor to the newest
    # returned position.
    output = run_journalctl(
        [
            "journalctl",
            "-k",
            "--no-pager",
            "-o",
            "short-iso",
            f"--after-cursor={prev_cursor}",
            "--show-cursor",
        ]
    )

    new_cursor = extract_last_cursor(output)
    if new_cursor:
        write_journal_state(state_file, new_cursor)

    return "\n".join(
        line for line in output.splitlines()
        if journal_match in line and not line.startswith("-- cursor: ")
    )


def prepare_input_slice(args: argparse.Namespace) -> str:
    """Select the correct input preparation path based on input mode."""
    use_state = not args.no_state

    if args.input_mode == "file":
        return prepare_input_slice_file(
            log_file=args.log_file,
            state_file=args.state_file,
            use_state=use_state,
        )

    return prepare_input_slice_journal(
        journal_match=args.journal_match,
        state_file=args.state_file,
        use_state=use_state,
    )


# ------------------------------------------------------------------------------
# Parsing and normalization
#
# This section converts raw log lines into structured EventRecord objects.
#
# The parser intentionally focuses on these fields:
#   - IN=
#   - PROTO=
#   - SPT=
#   - DPT=
#   - SRC=
#   - DST=
#
# A line is considered relevant if it contains the marker "iptables:".
# ------------------------------------------------------------------------------

FIELD_REGEXES = {
    "input_interface": re.compile(r"\bIN=([^\s]*)"),
    "protocol": re.compile(r"\bPROTO=([^\s]*)"),
    "source_port": re.compile(r"\bSPT=([^\s]*)"),
    "destination_port": re.compile(r"\bDPT=([^\s]*)"),
    "source_address": re.compile(r"\bSRC=([^\s]*)"),
    "destination_address": re.compile(r"\bDST=([^\s]*)"),
}

PORT_PROTOCOLS = {"TCP", "UDP", "UDPLITE", "SCTP", "DCCP"}


def protocol_uses_ports(protocol_upper: str) -> bool:
    """
    Return True if the protocol normally uses source/destination ports.

    This mirrors the shell implementation and preserves normalization behavior.
    """
    return protocol_upper in PORT_PROTOCOLS


def extract_timestamp(line: str) -> str:
    """
    Extract the timestamp from the beginning of a log line.

    Assuming each event starts with timestamp, select the first
    whitespace-delimited token and truncate it to 16 characters
    when long enough.

    Examples:
        2026-04-06T10:20:30-0500 ... -> 2026-04-06T10:20
        Apr  6 ...                   -> first token only
    """
    first_token = line.split(maxsplit=1)[0] if line.split() else "-"
    return first_token[:16] if len(first_token) >= 16 else first_token


def extract_field(line: str, field_name: str, default: str) -> str:
    """
    Extract one iptables key=value field from a line.

    If the field is absent or empty, return the provided default.
    """
    match = FIELD_REGEXES[field_name].search(line)
    if not match:
        return default

    value = match.group(1)
    return value if value else default


def parse_event_line(line: str, null_port_value: str) -> Optional[EventRecord]:
    """
    Parse one raw log line into an EventRecord.

    Returns:
        EventRecord for matching iptables line
        None for non-matching lines
    """
    if "iptables:" not in line:
        return None

    timestamp = extract_timestamp(line)
    input_interface = extract_field(line, "input_interface", "-")
    protocol = extract_field(line, "protocol", "-").upper() or "-"
    source_port = extract_field(line, "source_port", null_port_value)
    destination_port = extract_field(line, "destination_port", null_port_value)
    source_address = extract_field(line, "source_address", "-")
    destination_address = extract_field(line, "destination_address", "-")

    if not protocol_uses_ports(protocol):
        source_port = null_port_value
        destination_port = null_port_value
    else:
        if not source_port or source_port == "-":
            source_port = null_port_value
        if not destination_port or destination_port == "-":
            destination_port = null_port_value

    return EventRecord(
        timestamp=timestamp,
        input_interface=input_interface,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        source_address=source_address,
        destination_address=destination_address,
    )


def generate_summary(
    input_text: str,
    null_port_value: str,
    whitelist_networks: Sequence[ipaddress._BaseNetwork],
) -> Tuple[List[EventRecord], int]:
    """
    Parse raw input text into normalized records and count suppressed events.

    Whitelist operation:
        - If whitelist is enabled and the parsed source address falls within one
          of the configured whitelist networks, the event is suppressed.
        - Suppressed events do not appear in output and are not included in the
          returned record list.
    """
    records: List[EventRecord] = []
    suppressed_count = 0

    for line in input_text.splitlines():
        record = parse_event_line(line, null_port_value)
        if record is None:
            continue

        if source_is_whitelisted(record.source_address, whitelist_networks):
            suppressed_count += 1
            continue

        records.append(record)

    return records, suppressed_count


# ------------------------------------------------------------------------------
# Output rendering
#
# Output field order is identical across:
#   - table
#   - csv
#   - json
#
# Output order:
#   timestamp
#   input_interface
#   protocol
#   source_port
#   destination_port
#   source_address
#   destination_address
# ------------------------------------------------------------------------------

def render_table(records: Sequence[EventRecord]) -> str:
    """
    Render records in a fixed-width table.

    Widths are intentionally chosen to accomodate long IPv6 addresses.
    """
    if not records:
        return ""

    header = (
        f"{'TIMESTAMP':<16} "
        f"{'IN_IF':<10} "
        f"{'PROTO':<8} "
        f"{'SRC_PORT':<10} "
        f"{'DST_PORT':<10} "
        f"{'SRC_ADDR':<39} "
        f"{'DST_ADDR':<39}"
    )

    rows = [header]
    for r in records:
        rows.append(
            f"{r.timestamp:<16} "
            f"{r.input_interface:<10} "
            f"{r.protocol:<8} "
            f"{r.source_port:<10} "
            f"{r.destination_port:<10} "
            f"{r.source_address:<39} "
            f"{r.destination_address:<39}"
        )

    return "\n".join(rows)


def render_csv(records: Sequence[EventRecord]) -> str:
    """
    Render records as CSV.

    The standard-library csv module handles quoting safely.
    """
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")

    writer.writerow([
        "timestamp",
        "input_interface",
        "protocol",
        "source_port",
        "destination_port",
        "source_address",
        "destination_address",
    ])

    for r in records:
        writer.writerow([
            r.timestamp,
            r.input_interface,
            r.protocol,
            r.source_port,
            r.destination_port,
            r.source_address,
            r.destination_address,
        ])

    return output.getvalue().rstrip("\n")


def render_json(records: Sequence[EventRecord]) -> str:
    """
    Render records as JSON.

    json.dumps from the standard library handles character escaping safely.
    """
    payload = [
        {
            "timestamp": r.timestamp,
            "input_interface": r.input_interface,
            "protocol": r.protocol,
            "source_port": r.source_port,
            "destination_port": r.destination_port,
            "source_address": r.source_address,
            "destination_address": r.destination_address,
        }
        for r in records
    ]
    return json.dumps(payload, indent=2)


def render_output(records: Sequence[EventRecord], output_format: str) -> str:
    """Dispatch output rendering to the selected format."""
    if output_format == "table":
        return render_table(records)
    if output_format == "csv":
        return render_csv(records)
    if output_format == "json":
        return render_json(records)

    die(f"Unsupported output format: {output_format}")
    return ""


# ------------------------------------------------------------------------------
# Email backend selection and delivery
#
# Email capability is intentionally implemented through local mail backends.
# This preserves expected Linux behavior in environments where a local MTA or
# mail utility is already configured.
# ------------------------------------------------------------------------------

def resolve_email_backend(requested_backend: str) -> str:
    """
    Resolve which email backend to use.

    If the caller explicitly requested a backend, ensure it exists.
    Otherwise auto-select the first available supported backend.
    """
    if requested_backend != "auto":
        require_command(requested_backend)
        return requested_backend

    for candidate in ("mail", "mailx", "sendmail"):
        if shutil.which(candidate):
            return candidate

    die("No supported email backend found. Install mail, mailx, or sendmail (postfix).")
    return ""


def build_email_body(
    args: argparse.Namespace,
    match_count: int,
    suppressed_count: int,
    rendered_output: str,
) -> str:
    """
    Build the email body text.

    Suppressed whitelist matches are not included in the event output because
    they were removed before rendering.
    """
    host_name = ""
    try:
        host_name = socket.gethostname()
    except Exception:
        host_name = "unknown-host"

    source_desc = args.log_file if args.input_mode == "file" else "journald (kernel journal)"

    lines = [
        f"iptables log events detected on host: {host_name}",
        f"Input mode: {args.input_mode}",
        f"Input source: {source_desc}",
        f"Matching events reported: {match_count}",
    ]

    if args.whitelist_file:
        lines.append(f"Whitelist file: {args.whitelist_file}")
        lines.append(f"Whitelisted events suppressed: {suppressed_count}")

    lines.append("")
    lines.append(rendered_output)
    lines.append("")

    return "\n".join(lines)


def send_email_alert(
    backend: str,
    args: argparse.Namespace,
    match_count: int,
    suppressed_count: int,
    rendered_output: str,
) -> None:
    """
    Send an email alert when matches exist.

    This function does nothing if email sending was not requested or if there
    are no matching events.
    """
    if not args.email_to:
        return

    if match_count <= 0:
        return

    body = build_email_body(args, match_count, suppressed_count, rendered_output)

    try:
        if backend in ("mail", "mailx"):
            command = [backend, "-s", args.email_subject]
            if args.email_from:
                command.extend(["-r", args.email_from])
            command.append(args.email_to)

            subprocess.run(
                command,
                input=body,
                text=True,
                check=True,
            )
            return

        if backend == "sendmail":
            message_lines = [
                f"To: {args.email_to}",
            ]
            if args.email_from:
                message_lines.append(f"From: {args.email_from}")
            message_lines.extend([
                f"Subject: {args.email_subject}",
                "Content-Type: text/plain; charset=UTF-8",
                "",
                body,
            ])
            message = "\n".join(message_lines)

            subprocess.run(
                ["sendmail", "-t"],
                input=message,
                text=True,
                check=True,
            )
            return

        die(f"Unsupported email backend: {backend}")

    except subprocess.CalledProcessError as exc:
        die(f"Failed to send email using {backend}: {exc}")


# ------------------------------------------------------------------------------
# Main control flow
#
# Execution sequence:
#   1. Parse CLI arguments
#   2. Validate environment, source access, and state-file conditions
#   3. Resolve email backend if email mode requested
#   4. Load and normalize whitelist if enabled
#   5. Build normalized input slice from file or journal
#   6. Parse and render summary
#   7. Print suppression info if applicable
#   8. Print output if matches exist
#   9. Send email if requested
# ------------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    """Program entry point."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    validate_environment(args)

    email_backend = ""
    if args.email_to:
        email_backend = resolve_email_backend(args.email_command)

    whitelist_networks = []
    if args.whitelist_file:
        whitelist_networks = load_whitelist_networks(args.whitelist_file, quiet=args.quiet)

    input_text = prepare_input_slice(args)
    records, suppressed_count = generate_summary(
        input_text=input_text,
        null_port_value=args.null_port,
        whitelist_networks=whitelist_networks,
    )

    match_count = len(records)

    if args.whitelist_file and suppressed_count > 0 and not args.quiet:
        log_info(
            f"Suppressed {suppressed_count} whitelisted event(s) based on source address/range.",
            quiet=args.quiet,
        )

    if match_count == 0:
        if not args.quiet:
            print("No matching iptables events found.")
        return 0

    rendered_output = render_output(records, args.output_format)
    print(rendered_output)

    if args.email_to:
        send_email_alert(
            backend=email_backend,
            args=args,
            match_count=match_count,
            suppressed_count=suppressed_count,
            rendered_output=rendered_output,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
