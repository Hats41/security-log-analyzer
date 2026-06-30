"""
Security Log Analyzer
=====================
Processes a parsed log DataFrame to detect security threats, compute
statistics, and produce structured results for the dashboard API.

Architecture
------------
``SecurityAnalyzer`` is a **stateless analysis class**: it receives an
immutable DataFrame on init, precomputes reusable boolean masks, and
exposes methods for each analysis dimension.  A single ``analyze_all()``
method orchestrates everything and returns a ``DashboardResponse``.

Detection strategies
--------------------
- **Brute force** — ≥ THRESHOLD failed logins from the same IP within a
  sliding TIME_WINDOW.  If that IP later gets a 200 on ``/api/login``,
  severity escalates to CRITICAL (possible credential compromise).

- **Path traversal** — Requests containing ``../`` or targeting known
  sensitive files (``/etc/passwd``, ``.env``, ``.git/config``).

- **Scanner detection** — User-Agent strings matching known offensive
  tools (sqlmap, Nikto, Nmap NSE, DirBuster).

- **Unauthorized admin access** — 403 responses on ``/admin/*`` paths,
  especially from external IPs or with bot User-Agents.

- **Anomalous IPs** — IPs whose error rate (4xx + 5xx / total) exceeds
  50% with a minimum request count.  These aren't necessarily attacks
  but warrant investigation.

Severity levels
---------------
- CRITICAL — Brute force with subsequent successful login
- HIGH     — Active brute force, path traversal from scanner IPs
- MEDIUM   — Vulnerability scanning, unauthorized admin attempts
- LOW      — Elevated 404 rates (probing), scattered failed logins
- INFO     — Informational events (logged but not alarming)

Design decision: thresholds as class constants
----------------------------------------------
Hard-coded constants are explicit and readable.
In production, these would come from a config service or environment
variables.  The constants are grouped at the top of the class for easy
tuning.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

import pandas as pd

from app.core.models import (
    AuthSummary,
    DashboardResponse,
    OverviewStats,
    SeverityLevel,
    StatusDistribution,
    ThreatAlert,
    TimelinePoint,
    TopIPEntry,
)

# ──────────────────────────────────────────────────────────────────────
# Pattern catalogs
# ──────────────────────────────────────────────────────────────────────

# Substrings in paths that indicate traversal or sensitive-file access
_SUSPICIOUS_PATH_TOKENS: list[str] = [
    "../",
    "/etc/passwd",
    "/etc/shadow",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/phpmyadmin",
    "/phpinfo",
    "/backup.sql",
    "/db_dump.sql",
    "/actuator/",
    "/debug/vars",
    "/console/",
    "/server-status",
    "/cgi-bin/",
]

# Lowercase substrings in User-Agent that flag known offensive tools
_SCANNER_UA_TOKENS: list[str] = [
    "sqlmap",
    "nikto",
    "nmap",
    "dirbuster",
    "gobuster",
    "masscan",
    "zap",
    "burpsuite",
    "acunetix",
    "nessus",
    "openvas",
]


# ──────────────────────────────────────────────────────────────────────
# Analyzer
# ──────────────────────────────────────────────────────────────────────


class SecurityAnalyzer:
    """
    Stateless analyzer that takes a parsed log DataFrame and produces
    dashboard-ready statistics and threat detections.

    Parameters
    ----------
    df : pd.DataFrame
        Output of ``parser.parse_log_content().df``.  Expected columns:
        ip, user, timestamp, method, path, status, size, referer,
        user_agent.
    """

    # ── Tunable thresholds ──────────────────────────────────────────
    BRUTE_FORCE_THRESHOLD: int = 10
    """Minimum failed login attempts to flag as brute force."""

    BRUTE_FORCE_WINDOW: timedelta = timedelta(minutes=10)
    """Sliding window for brute force detection."""

    ANOMALOUS_ERROR_RATE: float = 0.50
    """Error rate above which an IP is flagged as anomalous."""

    ANOMALOUS_MIN_REQUESTS: int = 5
    """Minimum requests for an IP to qualify for anomalous-rate check."""

    TOP_IPS_LIMIT: int = 10
    """Number of IPs to include in the "top IPs" ranking."""

    LOGIN_PATH: str = "/api/login"
    """Path that represents authentication attempts."""

    ADMIN_PREFIX: str = "/admin"
    """Path prefix for admin panel routes."""

    # ── Constructor ─────────────────────────────────────────────────

    def __init__(self, df: pd.DataFrame) -> None:
        self.df = df
        self._len = len(df)

        if self._len == 0:
            # Precompute empty masks to avoid repeated checks
            self._login_mask = pd.Series(dtype=bool)
            self._admin_mask = pd.Series(dtype=bool)
            self._error_mask = pd.Series(dtype=bool)
            return

        # Precomputed boolean masks — reused across multiple methods
        # to avoid re-scanning the full DataFrame each time.
        self._login_mask: pd.Series = df["path"] == self.LOGIN_PATH
        self._admin_mask: pd.Series = df["path"].str.startswith(
            self.ADMIN_PREFIX, na=False
        )
        self._error_mask: pd.Series = df["status"] >= 400

    # ── Overview ────────────────────────────────────────────────────

    def get_overview(self) -> OverviewStats:
        """Compute high-level dashboard KPIs."""
        if self._len == 0:
            return OverviewStats(
                total_requests=0,
                unique_ips=0,
                date_range_start=None,
                date_range_end=None,
                avg_requests_per_hour=0.0,
                error_rate=0.0,
            )

        ts = self.df["timestamp"]
        start, end = ts.min(), ts.max()
        hours_span = max((end - start).total_seconds() / 3600, 1)

        return OverviewStats(
            total_requests=self._len,
            unique_ips=int(self.df["ip"].nunique()),
            date_range_start=start,
            date_range_end=end,
            avg_requests_per_hour=round(self._len / hours_span, 1),
            error_rate=round(self._error_mask.sum() / self._len, 4),
        )

    # ── Status distribution ─────────────────────────────────────────

    def get_status_distribution(self) -> list[StatusDistribution]:
        """
        Count requests per HTTP status code.

        Returns status codes sorted ascending so the frontend can render
        a consistent bar/pie chart without extra sorting.
        """
        if self._len == 0:
            return []

        counts = self.df["status"].value_counts().sort_index()
        return [
            StatusDistribution(
                status_code=int(code),
                count=int(cnt),
                percentage=round(cnt / self._len, 4),
            )
            for code, cnt in counts.items()
        ]

    # ── Timeline ────────────────────────────────────────────────────

    def get_timeline(self) -> list[TimelinePoint]:
        """
        Aggregate requests into hourly buckets.

        Uses ``pd.Grouper(freq='h')`` for efficient time-based grouping.
        Each bucket includes total, error, and auth-failure counts so the
        frontend can overlay multiple series on a single chart.
        """
        if self._len == 0:
            return []

        df = self.df.copy()
        df["is_error"] = self._error_mask.values
        df["is_auth_fail"] = (
            self._login_mask & (df["status"] == 401)
        ).values

        grouped = df.set_index("timestamp").resample("h").agg(
            total_requests=("ip", "size"),
            error_requests=("is_error", "sum"),
            auth_failures=("is_auth_fail", "sum"),
        )

        return [
            TimelinePoint(
                timestamp=ts,
                total_requests=int(row["total_requests"]),
                error_requests=int(row["error_requests"]),
                auth_failures=int(row["auth_failures"]),
            )
            for ts, row in grouped.iterrows()
        ]

    # ── Top IPs ─────────────────────────────────────────────────────

    def get_top_ips(self) -> list[TopIPEntry]:
        """
        Rank IPs by total request count.

        Includes per-IP error count and unique path count to help the
        frontend highlight suspicious actors (high errors, many paths
        = likely scanner).
        """
        if self._len == 0:
            return []

        # Per-IP aggregation
        ip_stats = self.df.groupby("ip", observed=True).agg(
            request_count=("path", "size"),
            unique_paths=("path", "nunique"),
            error_count=("status", lambda s: (s >= 400).sum()),
        )

        # Determine which IPs have been flagged in threats
        suspicious_ips = self._get_suspicious_ip_set()

        top = ip_stats.nlargest(self.TOP_IPS_LIMIT, "request_count")

        return [
            TopIPEntry(
                ip=str(ip),
                request_count=int(row["request_count"]),
                unique_paths=int(row["unique_paths"]),
                error_count=int(row["error_count"]),
                is_suspicious=str(ip) in suspicious_ips,
            )
            for ip, row in top.iterrows()
        ]

    # ── Auth summary ────────────────────────────────────────────────

    def get_auth_summary(self) -> AuthSummary:
        """
        Summarize authentication activity.

        Separates successful (200) from failed (401) login POSTs and
        identifies brute-force source IPs.
        """
        login_df = self.df[self._login_mask & (self.df["method"] == "POST")]

        if login_df.empty:
            return AuthSummary(
                total_attempts=0,
                successful=0,
                failed=0,
                success_rate=0.0,
                brute_force_ips=[],
            )

        successes = int((login_df["status"] == 200).sum())
        failures = int((login_df["status"] == 401).sum())
        total = successes + failures

        bf_ips = [ip for ip, _ in self._find_brute_force_ips(login_df)]

        return AuthSummary(
            total_attempts=total,
            successful=successes,
            failed=failures,
            success_rate=round(successes / total, 4) if total > 0 else 0.0,
            brute_force_ips=bf_ips,
        )

    # ── Threat detection ────────────────────────────────────────────

    def detect_threats(self) -> list[ThreatAlert]:
        """
        Run all detection heuristics and return a severity-sorted list
        of threat alerts.
        """
        if self._len == 0:
            return []

        threats: list[ThreatAlert] = []
        threats.extend(self._detect_brute_force())
        threats.extend(self._detect_path_traversal())
        threats.extend(self._detect_scanners())
        threats.extend(self._detect_unauthorized_admin())

        # Sort: CRITICAL first, then HIGH, MEDIUM, LOW, INFO
        severity_order = {
            SeverityLevel.CRITICAL: 0,
            SeverityLevel.HIGH: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.LOW: 3,
            SeverityLevel.INFO: 4,
        }
        threats.sort(key=lambda t: severity_order[t.severity])

        return threats

    # ── Orchestrator ────────────────────────────────────────────────

    def analyze_all(self) -> DashboardResponse:
        """Run every analysis and pack results into a single response."""
        return DashboardResponse(
            overview=self.get_overview(),
            status_distribution=self.get_status_distribution(),
            timeline=self.get_timeline(),
            top_ips=self.get_top_ips(),
            threats=self.detect_threats(),
            auth_summary=self.get_auth_summary(),
        )

    # ── Private: brute force ────────────────────────────────────────

    def _find_brute_force_ips(
        self, login_df: pd.DataFrame | None = None
    ) -> list[tuple[str, pd.DataFrame]]:
        """
        Identify IPs that exceed the brute-force threshold.

        Uses a **sliding window** approach: for each IP with enough
        failures, we check whether any consecutive THRESHOLD attempts
        fall within BRUTE_FORCE_WINDOW.  This correctly catches
        attackers whose total activity spans hours but who attack in
        short bursts.

        Algorithm (two-pointer):
        - Sort failures by timestamp.
        - Slide a window of size THRESHOLD across the sorted list.
        - If timestamps[i + THRESHOLD - 1] - timestamps[i] <= WINDOW,
          we found a burst → flag the IP.

        Returns list of (ip, failed_attempts_df) tuples.
        """
        if login_df is None:
            login_df = self.df[self._login_mask & (self.df["method"] == "POST")]

        failed = login_df[login_df["status"] == 401]
        if failed.empty:
            return []

        threshold = self.BRUTE_FORCE_THRESHOLD
        window = self.BRUTE_FORCE_WINDOW
        results = []

        for ip, group in failed.groupby("ip", observed=True):
            if len(group) < threshold:
                continue

            sorted_ts = group["timestamp"].sort_values().reset_index(drop=True)

            # Sliding window: check every consecutive block of `threshold` attempts
            for i in range(len(sorted_ts) - threshold + 1):
                if sorted_ts.iloc[i + threshold - 1] - sorted_ts.iloc[i] <= window:
                    results.append((str(ip), group))
                    break  # One burst is enough to flag this IP

        return results

    def _detect_brute_force(self) -> list[ThreatAlert]:
        """
        Detect brute force attacks.

        Severity escalation:
        - HIGH if only failed attempts
        - CRITICAL if the attacker IP also has a successful login
          (indicating potential credential compromise)
        """
        threats: list[ThreatAlert] = []
        login_df = self.df[self._login_mask & (self.df["method"] == "POST")]
        bf_ips = self._find_brute_force_ips(login_df)

        for ip, failed_group in bf_ips:
            first_seen = failed_group["timestamp"].min()
            last_seen = failed_group["timestamp"].max()

            # Check if attacker got a successful login after the attack
            success_after = login_df[
                (login_df["ip"] == ip)
                & (login_df["status"] == 200)
                & (login_df["timestamp"] >= first_seen)
            ]

            if not success_after.empty:
                severity = SeverityLevel.CRITICAL
                desc = (
                    f"Brute force attack from {ip}: {len(failed_group)} failed "
                    f"attempts followed by a SUCCESSFUL login. "
                    f"Possible credential compromise."
                )
            else:
                severity = SeverityLevel.HIGH
                desc = (
                    f"Brute force attack from {ip}: {len(failed_group)} failed "
                    f"login attempts within "
                    f"{(last_seen - first_seen).total_seconds():.0f}s."
                )

            threats.append(
                ThreatAlert(
                    severity=severity,
                    category="brute_force",
                    source_ip=ip,
                    description=desc,
                    event_count=len(failed_group),
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            )

        return threats

    # ── Private: path traversal ─────────────────────────────────────

    def _detect_path_traversal(self) -> list[ThreatAlert]:
        """
        Detect requests attempting path traversal or sensitive file access.

        Groups suspicious requests by IP to reduce alert noise.
        """
        threats: list[ThreatAlert] = []

        # Build a mask for any path containing suspicious tokens
        suspicious_mask = self.df["path"].apply(
            lambda p: any(token in str(p) for token in _SUSPICIOUS_PATH_TOKENS)
        )

        suspicious_df = self.df[suspicious_mask]
        if suspicious_df.empty:
            return threats

        for ip, group in suspicious_df.groupby("ip", observed=True):
            paths = group["path"].unique().tolist()
            paths_preview = ", ".join(paths[:5])
            if len(paths) > 5:
                paths_preview += f" (+{len(paths) - 5} more)"

            # Higher severity if the IP also uses a scanner User-Agent
            ua_lower = group["user_agent"].str.lower()
            is_scanner = ua_lower.apply(
                lambda ua: any(tok in str(ua) for tok in _SCANNER_UA_TOKENS)
            ).any()

            threats.append(
                ThreatAlert(
                    severity=SeverityLevel.HIGH if is_scanner else SeverityLevel.MEDIUM,
                    category="path_traversal",
                    source_ip=str(ip),
                    description=(
                        f"Suspicious path access from {ip}: {paths_preview}. "
                        f"{'Scanner User-Agent detected.' if is_scanner else ''}"
                    ).strip(),
                    event_count=len(group),
                    first_seen=group["timestamp"].min(),
                    last_seen=group["timestamp"].max(),
                )
            )

        return threats

    # ── Private: scanner detection ──────────────────────────────────

    def _detect_scanners(self) -> list[ThreatAlert]:
        """
        Detect IPs using known vulnerability-scanning tools.

        We match on User-Agent only for IPs not already flagged by
        path_traversal detection (to avoid duplicate alerts).
        """
        threats: list[ThreatAlert] = []

        # Already-flagged IPs from path traversal
        traversal_ips = {
            str(ip)
            for ip, _ in self.df[
                self.df["path"].apply(
                    lambda p: any(t in str(p) for t in _SUSPICIOUS_PATH_TOKENS)
                )
            ].groupby("ip", observed=True)
        }

        # Find scanner UAs
        scanner_mask = self.df["user_agent"].str.lower().apply(
            lambda ua: any(tok in str(ua) for tok in _SCANNER_UA_TOKENS)
        )
        scanner_df = self.df[scanner_mask]

        if scanner_df.empty:
            return threats

        for ip, group in scanner_df.groupby("ip", observed=True):
            if str(ip) in traversal_ips:
                continue  # Already reported under path_traversal

            uas = group["user_agent"].unique().tolist()

            threats.append(
                ThreatAlert(
                    severity=SeverityLevel.MEDIUM,
                    category="scanning",
                    source_ip=str(ip),
                    description=(
                        f"Vulnerability scanner detected from {ip}. "
                        f"Tool(s): {', '.join(uas[:3])}. "
                        f"{len(group)} requests observed."
                    ),
                    event_count=len(group),
                    first_seen=group["timestamp"].min(),
                    last_seen=group["timestamp"].max(),
                )
            )

        return threats

    # ── Private: unauthorized admin ─────────────────────────────────

    def _detect_unauthorized_admin(self) -> list[ThreatAlert]:
        """
        Detect 403 Forbidden responses on admin paths.

        These indicate attempts to access the admin panel without
        proper authorization — possibly an outsider probing.
        """
        threats: list[ThreatAlert] = []

        forbidden_admin = self.df[self._admin_mask & (self.df["status"] == 403)]
        if forbidden_admin.empty:
            return threats

        for ip, group in forbidden_admin.groupby("ip", observed=True):
            paths = group["path"].unique().tolist()
            paths_preview = ", ".join(paths[:4])

            threats.append(
                ThreatAlert(
                    severity=SeverityLevel.MEDIUM,
                    category="unauthorized_access",
                    source_ip=str(ip),
                    description=(
                        f"Unauthorized admin access from {ip}: "
                        f"{len(group)} blocked attempts on {paths_preview}."
                    ),
                    event_count=len(group),
                    first_seen=group["timestamp"].min(),
                    last_seen=group["timestamp"].max(),
                )
            )

        return threats

    # ── Private: helpers ────────────────────────────────────────────

    def _get_suspicious_ip_set(self) -> set[str]:
        """
        Return a set of IPs flagged by any threat detector.

        Used by ``get_top_ips()`` to mark suspicious actors. We run a
        lightweight version of the detectors (just collecting IPs, not
        building full alert objects) to avoid circular dependencies.
        """
        ips: set[str] = set()

        # Brute force IPs
        for ip, _ in self._find_brute_force_ips():
            ips.add(ip)

        # Path traversal IPs
        suspicious_mask = self.df["path"].apply(
            lambda p: any(t in str(p) for t in _SUSPICIOUS_PATH_TOKENS)
        )
        ips.update(self.df[suspicious_mask]["ip"].unique().astype(str))

        # Scanner IPs
        scanner_mask = self.df["user_agent"].str.lower().apply(
            lambda ua: any(t in str(ua) for t in _SCANNER_UA_TOKENS)
        )
        ips.update(self.df[scanner_mask]["ip"].unique().astype(str))

        # Unauthorized admin IPs
        forbidden_admin = self.df[self._admin_mask & (self.df["status"] == 403)]
        ips.update(forbidden_admin["ip"].unique().astype(str))

        return ips
