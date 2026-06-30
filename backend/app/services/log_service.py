"""
Log Service
============
Orchestrates the full pipeline: file upload → parsing → analysis → storage.

This is the **single source of truth** for processed log data.  Routes
never call parser or analyzer directly; they go through this service.

Storage strategy
----------------
In-memory ``dict[file_id, StoredLog]``.  Tradeoffs:

✅ Zero infrastructure (no DB to set up)
✅ Sub-millisecond lookups
✅ Perfect for a portfolio demo with moderate data sizes
❌ Data lost on restart
❌ No horizontal scaling

For production, swap ``_store`` with Redis or a DB-backed repository
while keeping the same interface.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4

import pandas as pd

from app.core.analyzer import SecurityAnalyzer
from app.core.models import DashboardResponse, UploadResponse
from app.core.parser import ParseResult, parse_log_content


# ──────────────────────────────────────────────────────────────────────
# Internal data model
# ──────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class StoredLog:
    """Immutable record of a processed log file."""

    file_id: str
    filename: str
    uploaded_at: datetime
    parse_result: ParseResult
    dashboard: DashboardResponse


# ──────────────────────────────────────────────────────────────────────
# Service
# ──────────────────────────────────────────────────────────────────────


class LogStore:
    """
    In-memory store and processor for uploaded log files.

    Thread safety: FastAPI runs request handlers in an async event loop
    (single-threaded) for ``async def`` endpoints, so dict operations
    are safe without explicit locks.
    """

    def __init__(self) -> None:
        self._store: dict[str, StoredLog] = {}

    # ── Core operations ─────────────────────────────────────────────

    def process_and_store(self, filename: str, content: str) -> UploadResponse:
        """
        Parse raw log content, run security analysis, and store the
        results under a new ``file_id``.

        Parameters
        ----------
        filename : str
            Original filename (for display purposes).
        content : str
            Raw text content of the log file.

        Returns
        -------
        UploadResponse
            Contains the ``file_id`` the frontend needs for subsequent
            dashboard requests.
        """
        file_id = uuid4().hex[:8]

        # 1. Parse
        parse_result = parse_log_content(content)

        # 2. Analyze
        analyzer = SecurityAnalyzer(parse_result.df)
        dashboard = analyzer.analyze_all()

        # 3. Store
        self._store[file_id] = StoredLog(
            file_id=file_id,
            filename=filename,
            uploaded_at=datetime.now(timezone.utc),
            parse_result=parse_result,
            dashboard=dashboard,
        )

        return UploadResponse(
            file_id=file_id,
            filename=filename,
            total_lines=parse_result.total_lines,
            parsed_lines=parse_result.parsed_lines,
            failed_lines=parse_result.failed_lines,
        )

    # ── Queries ─────────────────────────────────────────────────────

    def get_dashboard(self, file_id: str) -> DashboardResponse | None:
        """Return cached dashboard analysis, or None if not found."""
        stored = self._store.get(file_id)
        return stored.dashboard if stored else None

    def get_dataframe(self, file_id: str) -> pd.DataFrame | None:
        """Return the parsed DataFrame for additional ad-hoc queries."""
        stored = self._store.get(file_id)
        return stored.parse_result.df if stored else None

    def get_stored_log(self, file_id: str) -> StoredLog | None:
        """Return the full stored record."""
        return self._store.get(file_id)

    def list_uploads(self) -> list[dict]:
        """Return metadata for all stored uploads (no heavy data)."""
        return [
            {
                "file_id": s.file_id,
                "filename": s.filename,
                "uploaded_at": s.uploaded_at.isoformat(),
                "total_lines": s.parse_result.total_lines,
                "parsed_lines": s.parse_result.parsed_lines,
            }
            for s in self._store.values()
        ]

    def delete(self, file_id: str) -> bool:
        """Remove a stored log.  Returns True if it existed."""
        return self._store.pop(file_id, None) is not None

    @property
    def count(self) -> int:
        """Number of stored log files."""
        return len(self._store)


# ──────────────────────────────────────────────────────────────────────
# Singleton instance
# ──────────────────────────────────────────────────────────────────────

log_store = LogStore()
