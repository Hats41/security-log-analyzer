"""
Dashboard Routes
=================
Read-only endpoints that serve pre-computed analysis results to the
frontend dashboard.

Endpoint design
---------------
- ``GET /api/dashboard/{file_id}``          — Full dashboard payload
- ``GET /api/dashboard/{file_id}/timeline`` — Timeline chart data only
- ``GET /api/dashboard/{file_id}/top-ips``  — Top IPs table only
- ``GET /api/dashboard/{file_id}/threats``  — Threat alerts only
- ``GET /api/dashboard/{file_id}/stats``    — Extra aggregations

The **full endpoint** returns everything the frontend needs in a single
request (optimized for initial page load).  The **sub-endpoints** return
individual slices for cases where the frontend wants to refresh a single
widget without re-fetching everything.

Why cache the full DashboardResponse at upload time?
  The analysis is deterministic — same log always produces the same
  results.  Computing once and serving from memory eliminates redundant
  Pandas operations on every request.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response

from app.api.dependencies import get_log_store
from app.core.models import (
    AuthSummary,
    DashboardResponse,
    OverviewStats,
    ThreatAlert,
    TimelinePoint,
    TopIPEntry,
    StatusDistribution,
)
from app.services import stats_service
from app.services.log_service import LogStore

router = APIRouter(tags=["Dashboard"])


# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────


def _get_dashboard_or_404(
    file_id: str, store: LogStore
) -> DashboardResponse:
    """Fetch dashboard from store or raise 404."""
    dashboard = store.get_dashboard(file_id)
    if dashboard is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No analysis found for file_id '{file_id}'.",
        )
    return dashboard


# ──────────────────────────────────────────────────────────────────────
# Full dashboard
# ──────────────────────────────────────────────────────────────────────


@router.get(
    "/{file_id}",
    response_model=DashboardResponse,
    summary="Get complete dashboard data",
)
async def get_dashboard(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> DashboardResponse:
    """
    Return the full analysis payload for a previously uploaded log file.

    This is the primary endpoint the frontend calls on page load.
    """
    return _get_dashboard_or_404(file_id, store)


# ──────────────────────────────────────────────────────────────────────
# Individual slices
# ──────────────────────────────────────────────────────────────────────


@router.get(
    "/{file_id}/overview",
    response_model=OverviewStats,
    summary="Get overview KPIs",
)
async def get_overview(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> OverviewStats:
    """High-level KPI cards: total requests, unique IPs, error rate, etc."""
    dashboard = _get_dashboard_or_404(file_id, store)
    return dashboard.overview


@router.get(
    "/{file_id}/timeline",
    response_model=list[TimelinePoint],
    summary="Get hourly timeline",
)
async def get_timeline(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> list[TimelinePoint]:
    """Hourly request counts with error and auth-failure overlays."""
    dashboard = _get_dashboard_or_404(file_id, store)
    return dashboard.timeline


@router.get(
    "/{file_id}/top-ips",
    response_model=list[TopIPEntry],
    summary="Get top IPs by request count",
)
async def get_top_ips(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> list[TopIPEntry]:
    """Top N IPs ranked by request volume with suspicious flags."""
    dashboard = _get_dashboard_or_404(file_id, store)
    return dashboard.top_ips


@router.get(
    "/{file_id}/threats",
    response_model=list[ThreatAlert],
    summary="Get security threat alerts",
)
async def get_threats(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> list[ThreatAlert]:
    """Detected security threats sorted by severity (critical first)."""
    dashboard = _get_dashboard_or_404(file_id, store)
    return dashboard.threats


@router.get(
    "/{file_id}/status-distribution",
    response_model=list[StatusDistribution],
    summary="Get HTTP status code distribution",
)
async def get_status_distribution(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> list[StatusDistribution]:
    """Request counts grouped by HTTP status code."""
    dashboard = _get_dashboard_or_404(file_id, store)
    return dashboard.status_distribution


@router.get(
    "/{file_id}/auth",
    response_model=AuthSummary,
    summary="Get authentication summary",
)
async def get_auth_summary(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> AuthSummary:
    """Login success/failure breakdown and brute-force source IPs."""
    dashboard = _get_dashboard_or_404(file_id, store)
    return dashboard.auth_summary


# ──────────────────────────────────────────────────────────────────────
# Extended stats (from stats_service)
# ──────────────────────────────────────────────────────────────────────


@router.get(
    "/{file_id}/stats",
    summary="Get extended statistics",
)
async def get_extended_stats(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> dict:
    """
    Additional aggregations beyond the core dashboard:
    method distribution, top paths, user-agent summary,
    response size stats, and network grouping.
    """
    df = store.get_dataframe(file_id)
    if df is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No analysis found for file_id '{file_id}'.",
        )

    return {
        "methods": stats_service.get_method_distribution(df),
        "top_paths": stats_service.get_top_paths(df),
        "user_agents": stats_service.get_user_agent_summary(df),
        "response_sizes": stats_service.get_request_size_stats(df),
        "networks": stats_service.get_geographic_summary(df),
    }


# ──────────────────────────────────────────────────────────────────────
# PDF Export
# ──────────────────────────────────────────────────────────────────────


@router.get(
    "/{file_id}/export/pdf",
    summary="Export analysis report as PDF",
    responses={
        200: {
            "content": {"application/pdf": {}},
            "description": "Downloadable PDF security report",
        },
        404: {"description": "File not found"},
    },
)
async def export_pdf(
    file_id: str,
    store: LogStore = Depends(get_log_store),
) -> Response:
    """
    Generate and download a complete security analysis report as PDF.

    The report includes: overview KPIs, status distribution, auth summary,
    threat alerts (color-coded by severity), and top IPs.
    """
    from app.services.pdf_service import generate_report_pdf

    stored = store.get_stored_log(file_id)
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No analysis found for file_id '{file_id}'.",
        )

    pdf_bytes = generate_report_pdf(stored.dashboard, stored.filename)

    safe_name = stored.filename.rsplit(".", 1)[0] if "." in stored.filename else stored.filename
    download_name = f"security_report_{safe_name}.pdf"

    return Response(
        content=bytes(pdf_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{download_name}"',
        },
    )

