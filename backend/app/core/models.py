"""
Pydantic Schemas (Models)
=========================
Request and response schemas for the Security Log Analyzer API.

Design decisions
----------------
1. **Pydantic v2 ``model_config``** — uses the new dict-based config
   instead of the deprecated inner ``Config`` class.

2. **Single ``SeverityLevel`` enum** — shared across analyzer and API
   to avoid mapping between internal and external severity values.
   Using ``str, Enum`` allows direct JSON serialization as lowercase
   strings (``"critical"``, ``"high"``, etc.).

3. **ISO 8601 datetime serialization** — all timestamps serialize to
   ISO format with timezone offset.  The frontend can ``new Date()``
   these directly.

4. **Flat ``DashboardResponse``** — mirrors the exact data each
   frontend chart component needs.  No deep nesting that would require
   the frontend to dig into subproperties.  Each field maps to one
   React component.

5. **``UploadResponse`` is separate from ``DashboardResponse``** —
   upload and analysis are decoupled endpoints.  Upload returns a
   ``file_id`` that the frontend uses to request dashboard data.
   This allows future async processing without changing the schema.

6. **Optional ``date_range`` fields** — they are ``None`` when the
   parsed log is empty, allowing the frontend to show an appropriate
   empty state.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, model_validator


# ──────────────────────────────────────────────────────────────────────
# Enums
# ──────────────────────────────────────────────────────────────────────


class SeverityLevel(str, Enum):
    """
    Threat severity classification.

    Ordered from most to least severe.  The string values match what
    the frontend uses for badge colors and filtering.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ──────────────────────────────────────────────────────────────────────
# Upload
# ──────────────────────────────────────────────────────────────────────


class UploadResponse(BaseModel):
    """Returned after a successful log file upload and initial parse."""

    model_config = {"json_schema_extra": {"examples": [
        {
            "file_id": "a1b2c3d4",
            "filename": "access.log",
            "total_lines": 657,
            "parsed_lines": 655,
            "failed_lines": 2,
        }
    ]}}

    file_id: str = Field(
        description="Unique identifier for this upload session."
    )
    filename: str = Field(
        description="Original filename as uploaded by the user."
    )
    total_lines: int = Field(
        ge=0, description="Total non-empty lines in the file."
    )
    parsed_lines: int = Field(
        ge=0, description="Lines successfully parsed."
    )
    failed_lines: int = Field(
        ge=0, description="Lines that could not be parsed."
    )


# ──────────────────────────────────────────────────────────────────────
# Dashboard components
# ──────────────────────────────────────────────────────────────────────


class OverviewStats(BaseModel):
    """High-level KPI cards for the dashboard header."""

    total_requests: int = Field(ge=0)
    unique_ips: int = Field(ge=0)
    date_range_start: datetime | None = Field(
        default=None,
        description="Earliest log entry timestamp (None if log is empty).",
    )
    date_range_end: datetime | None = Field(
        default=None,
        description="Latest log entry timestamp (None if log is empty).",
    )
    avg_requests_per_hour: float = Field(ge=0)
    error_rate: float = Field(
        ge=0,
        le=1,
        description="Ratio of 4xx+5xx responses to total requests.",
    )


class StatusDistribution(BaseModel):
    """One row in the status-code breakdown chart."""

    status_code: int = Field(ge=100, le=599)
    count: int = Field(ge=0)
    percentage: float = Field(
        ge=0,
        le=1,
        description="Fraction of total requests (0.0–1.0).",
    )


class TimelinePoint(BaseModel):
    """Single data point in the hourly timeline chart."""

    timestamp: datetime = Field(
        description="Start of the 1-hour bucket (UTC)."
    )
    total_requests: int = Field(ge=0)
    error_requests: int = Field(ge=0)
    auth_failures: int = Field(ge=0)


class TopIPEntry(BaseModel):
    """One row in the top-IPs table."""

    ip: str
    request_count: int = Field(ge=0)
    unique_paths: int = Field(ge=0)
    error_count: int = Field(ge=0)
    is_suspicious: bool = Field(
        default=False,
        description="True if this IP was flagged by any threat detector.",
    )


class ThreatAlert(BaseModel):
    """A single security threat detected in the log data."""

    severity: SeverityLevel
    category: str = Field(
        description=(
            "Threat category: 'brute_force', 'path_traversal', "
            "'scanning', 'unauthorized_access'."
        )
    )
    source_ip: str
    description: str
    event_count: int = Field(
        ge=1, description="Number of log entries that triggered this alert."
    )
    first_seen: datetime
    last_seen: datetime


class AuthSummary(BaseModel):
    """Authentication activity overview for the auth chart."""

    total_attempts: int = Field(ge=0)
    successful: int = Field(ge=0)
    failed: int = Field(ge=0)
    success_rate: float = Field(
        ge=0,
        le=1,
        description="Ratio of successful to total login attempts (0.0–1.0).",
    )
    brute_force_ips: list[str] = Field(
        default_factory=list,
        description="IPs identified as brute-force sources.",
    )


# ──────────────────────────────────────────────────────────────────────
# Aggregated dashboard response
# ──────────────────────────────────────────────────────────────────────


class DashboardResponse(BaseModel):
    """
    Complete dashboard payload.

    Each top-level field maps directly to a React component:

    - ``overview``            → KPI cards row
    - ``status_distribution`` → Status code bar/pie chart
    - ``timeline``            → Hourly activity line chart
    - ``top_ips``             → Top IPs data table
    - ``threats``             → Threat alerts list
    - ``auth_summary``        → Login success/fail donut chart
    """

    overview: OverviewStats
    status_distribution: list[StatusDistribution]
    timeline: list[TimelinePoint]
    top_ips: list[TopIPEntry]
    threats: list[ThreatAlert]
    auth_summary: AuthSummary
