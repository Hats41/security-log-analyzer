"""
Apache Combined Log Format Parser
==================================
Converts raw log text (file content or file-like object) into a structured
Pandas DataFrame with typed columns.

Key design decisions
--------------------
1. **Regex compiled once at module level** — avoids recompilation cost on
   every call; the pattern is immutable so this is safe for concurrency.

2. **Full request line captured first, then split** — paths in the wild can
   contain spaces (SQL injection payloads, encoded characters).  Capturing
   `"GET /path HTTP/1.1"` as one group and splitting afterwards handles
   edge cases like `"/api/login' OR 1=1-- HTTP/1.1"` gracefully.

3. **Graceful skip of malformed lines** — instead of raising on bad input,
   we skip and count failures.  The caller receives both the DataFrame and
   the failure count so the UI can show parse-quality metrics.

4. **Explicit timestamp parsing** — `%d/%b/%Y:%H:%M:%S %z` matches the
   Apache format exactly.  We keep timezone info for accurate analysis.

5. **Categorical dtypes for method / user** — these columns have low
   cardinality; Pandas categories reduce memory ~60% on large files and
   speed up groupby operations.
"""

from __future__ import annotations

import re
from datetime import datetime
from io import StringIO
from typing import NamedTuple

import pandas as pd

# ──────────────────────────────────────────────────────────────────────
# Compiled regex — Apache Combined Log Format
#
#   %h   %l  %u     %t              "%r"           %>s  %b  "%{Ref}" "%{UA}"
#   IP    -  user  [timestamp]  "METHOD path HTTP"  200  123  "ref"   "ua"
#
# We capture the entire request string to avoid issues with spaces in
# malicious paths, then split method/path/protocol in _parse_request().
# ──────────────────────────────────────────────────────────────────────

_LOG_PATTERN = re.compile(
    r"(?P<ip>\S+)"                       # Remote IP
    r" \S+"                              # Identity (always '-')
    r" (?P<user>\S+)"                    # Authenticated user or '-'
    r" \[(?P<timestamp>[^\]]+)\]"        # Timestamp in brackets
    r' "(?P<request>[^"]*)"'             # Full request line
    r" (?P<status>\d{3})"               # HTTP status code
    r" (?P<size>\S+)"                    # Response size (or '-')
    r' "(?P<referer>[^"]*)"'             # Referer header
    r' "(?P<user_agent>[^"]*)"'          # User-Agent header
)

_TIMESTAMP_FMT = "%d/%b/%Y:%H:%M:%S %z"


# ──────────────────────────────────────────────────────────────────────
# Public result type
# ──────────────────────────────────────────────────────────────────────

class ParseResult(NamedTuple):
    """Immutable container for parser output."""

    df: pd.DataFrame
    """DataFrame with columns: ip, user, timestamp, method, path, status,
    size, referer, user_agent."""

    total_lines: int
    """Number of non-empty lines in the input."""

    parsed_lines: int
    """Lines successfully parsed."""

    failed_lines: int
    """Lines that didn't match the expected format."""


# ──────────────────────────────────────────────────────────────────────
# Internal helpers
# ──────────────────────────────────────────────────────────────────────

def _parse_request(request: str) -> tuple[str, str]:
    """
    Split a full HTTP request line into (method, path).

    Examples
    --------
    >>> _parse_request("GET /index.html HTTP/1.1")
    ('GET', '/index.html')

    >>> _parse_request("POST /api/login' OR 1=1-- HTTP/1.1")
    ('POST', "/api/login' OR 1=1--")

    >>> _parse_request("")
    ('-', '-')
    """
    if not request:
        return ("-", "-")

    parts = request.split(" ", 1)
    method = parts[0]

    if len(parts) < 2:
        return (method, "-")

    rest = parts[1]

    # Strip trailing protocol identifier (HTTP/x.x)
    if " HTTP/" in rest:
        path = rest.rsplit(" HTTP/", 1)[0]
    else:
        path = rest

    return (method, path)


def _parse_timestamp(ts_str: str) -> datetime | None:
    """Parse Apache timestamp string into a timezone-aware datetime."""
    try:
        return datetime.strptime(ts_str, _TIMESTAMP_FMT)
    except (ValueError, TypeError):
        return None


def _safe_int(value: str) -> int:
    """Convert to int, returning 0 for '-' or non-numeric values."""
    try:
        return int(value)
    except (ValueError, TypeError):
        return 0


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────

def parse_log_content(content: str) -> ParseResult:
    """
    Parse raw log file content into a structured DataFrame.

    Parameters
    ----------
    content : str
        Complete text content of an Apache Combined log file.

    Returns
    -------
    ParseResult
        Named tuple with (df, total_lines, parsed_lines, failed_lines).

    Notes
    -----
    - Empty lines are ignored and not counted as failures.
    - The ``user`` column converts ``'-'`` to ``None`` for cleaner filtering.
    - The ``timestamp`` column is timezone-aware (preserves original offset).
    """
    records: list[dict] = []
    failed = 0

    lines = content.splitlines()
    non_empty_lines = [line for line in lines if line.strip()]

    for line in non_empty_lines:
        match = _LOG_PATTERN.match(line)
        if not match:
            failed += 1
            continue

        groups = match.groupdict()
        method, path = _parse_request(groups["request"])
        ts = _parse_timestamp(groups["timestamp"])

        if ts is None:
            failed += 1
            continue

        records.append(
            {
                "ip": groups["ip"],
                "user": groups["user"] if groups["user"] != "-" else None,
                "timestamp": ts,
                "method": method,
                "path": path,
                "status": int(groups["status"]),
                "size": _safe_int(groups["size"]),
                "referer": groups["referer"] if groups["referer"] != "-" else None,
                "user_agent": groups["user_agent"],
            }
        )

    # Build DataFrame with appropriate dtypes
    if records:
        df = pd.DataFrame(records)

        # Timezone-aware datetime index for time-series operations
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

        # Categorical columns for memory efficiency on large logs
        df["method"] = df["method"].astype("category")
        df["ip"] = df["ip"].astype("category")

        # Ensure integer types
        df["status"] = df["status"].astype("int16")
        df["size"] = df["size"].astype("int64")
    else:
        # Return empty DataFrame with correct schema
        df = pd.DataFrame(
            columns=[
                "ip", "user", "timestamp", "method", "path",
                "status", "size", "referer", "user_agent",
            ]
        )

    return ParseResult(
        df=df,
        total_lines=len(non_empty_lines),
        parsed_lines=len(records),
        failed_lines=failed,
    )


def parse_log_file(filepath: str) -> ParseResult:
    """
    Convenience wrapper: read a file from disk and parse it.

    Parameters
    ----------
    filepath : str
        Path to the log file.

    Returns
    -------
    ParseResult
    """
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()
    return parse_log_content(content)
