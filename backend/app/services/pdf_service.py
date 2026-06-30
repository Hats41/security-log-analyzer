"""
PDF Report Service
==================
Generates a professional security analysis PDF from a DashboardResponse.

Uses fpdf2 — a lightweight, pure-Python PDF library with no system
dependencies (unlike WeasyPrint/Cairo).  This makes it Docker-friendly
and easy to deploy.

The report includes:
  1. Header with title and generation metadata
  2. Overview KPIs
  3. Status code distribution table
  4. Authentication summary
  5. Threat alerts table (color-coded by severity)
  6. Top IPs table
"""

from __future__ import annotations

import io
from datetime import datetime, timezone

from fpdf import FPDF

from app.core.models import DashboardResponse, SeverityLevel


# ──────────────────────────────────────────────────────────────────────
# Color palette (RGB tuples)
# ──────────────────────────────────────────────────────────────────────

_COLORS = {
    "bg_dark":     (15, 23, 42),      # slate-900
    "bg_header":   (30, 27, 75),      # brand-950
    "bg_row_even": (241, 245, 249),   # slate-100
    "bg_row_odd":  (255, 255, 255),   # white
    "text_dark":   (30, 41, 59),      # slate-800
    "text_light":  (100, 116, 139),   # slate-500
    "text_white":  (255, 255, 255),
    "accent_blue": (59, 130, 246),    # blue-500
    "border":      (203, 213, 225),   # slate-300
}

_SEVERITY_COLORS: dict[SeverityLevel, tuple[int, int, int]] = {
    SeverityLevel.CRITICAL: (220, 38, 38),    # red-600
    SeverityLevel.HIGH:     (234, 88, 12),    # orange-600
    SeverityLevel.MEDIUM:   (202, 138, 4),    # yellow-600
    SeverityLevel.LOW:      (37, 99, 235),    # blue-600
    SeverityLevel.INFO:     (100, 116, 139),  # slate-500
}

_CATEGORY_LABELS: dict[str, str] = {
    "brute_force":         "Brute Force",
    "path_traversal":      "Path Traversal",
    "scanning":            "Scanning",
    "unauthorized_access": "Unauthorized Access",
}


# ──────────────────────────────────────────────────────────────────────
# PDF Builder
# ──────────────────────────────────────────────────────────────────────


class _ReportPDF(FPDF):
    """Custom FPDF subclass with header/footer branding."""

    def __init__(self, filename: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.filename = filename
        self.set_auto_page_break(auto=True, margin=20)

    def header(self) -> None:
        # Blue accent bar at the top
        self.set_fill_color(*_COLORS["accent_blue"])
        self.rect(0, 0, 210, 3, "F")

        self.set_y(8)
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(*_COLORS["text_dark"])
        self.cell(0, 10, "Security Log Analyzer", new_x="LMARGIN", new_y="NEXT")

        self.set_font("Helvetica", "", 9)
        self.set_text_color(*_COLORS["text_light"])
        self.cell(0, 5, f"Report for: {self.filename}", new_x="LMARGIN", new_y="NEXT")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        self.cell(0, 5, f"Generated: {now}", new_x="LMARGIN", new_y="NEXT")

        # Separator line
        self.set_draw_color(*_COLORS["border"])
        self.line(10, self.get_y() + 3, 200, self.get_y() + 3)
        self.ln(8)

    def footer(self) -> None:
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(*_COLORS["text_light"])
        self.cell(0, 10, f"Security Log Analyzer  |  Page {self.page_no()}/{{nb}}", align="C")

    def section_title(self, title: str) -> None:
        """Render a section heading with accent bar."""
        if self.get_y() > 250:
            self.add_page()
        self.ln(4)
        self.set_fill_color(*_COLORS["accent_blue"])
        self.rect(10, self.get_y(), 2, 7, "F")
        self.set_x(15)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*_COLORS["text_dark"])
        self.cell(0, 7, title, new_x="LMARGIN", new_y="NEXT")
        self.ln(3)

    def kpi_row(self, items: list[tuple[str, str, str]]) -> None:
        """Render a row of KPI boxes. Each item is (label, value, subtitle)."""
        box_w = (190 - (len(items) - 1) * 4) / len(items)
        start_x = 10
        y = self.get_y()

        for i, (label, value, sub) in enumerate(items):
            x = start_x + i * (box_w + 4)
            # Box background
            self.set_fill_color(243, 244, 246)  # gray-100
            self.rect(x, y, box_w, 22, "F")
            # Accent line
            self.set_fill_color(*_COLORS["accent_blue"])
            self.rect(x, y, box_w, 1.5, "F")

            # Label
            self.set_xy(x + 3, y + 3)
            self.set_font("Helvetica", "", 7)
            self.set_text_color(*_COLORS["text_light"])
            self.cell(box_w - 6, 4, label.upper())

            # Value
            self.set_xy(x + 3, y + 8)
            self.set_font("Helvetica", "B", 16)
            self.set_text_color(*_COLORS["text_dark"])
            self.cell(box_w - 6, 8, value)

            # Subtitle
            self.set_xy(x + 3, y + 17)
            self.set_font("Helvetica", "", 7)
            self.set_text_color(*_COLORS["text_light"])
            self.cell(box_w - 6, 4, sub)

        self.set_y(y + 26)

    def data_table(
        self,
        headers: list[str],
        rows: list[list[str]],
        col_widths: list[float],
        col_aligns: list[str] | None = None,
    ) -> None:
        """Render a data table with alternating row colors."""
        if col_aligns is None:
            col_aligns = ["L"] * len(headers)

        # Header row
        self.set_font("Helvetica", "B", 8)
        self.set_fill_color(*_COLORS["bg_dark"])
        self.set_text_color(*_COLORS["text_white"])

        for i, h in enumerate(headers):
            self.cell(col_widths[i], 7, h, border=0, align=col_aligns[i], fill=True)
        self.ln()

        # Data rows
        self.set_font("Helvetica", "", 8)
        for row_idx, row in enumerate(rows):
            if self.get_y() > 265:
                self.add_page()

            if row_idx % 2 == 0:
                self.set_fill_color(*_COLORS["bg_row_even"])
            else:
                self.set_fill_color(*_COLORS["bg_row_odd"])

            self.set_text_color(*_COLORS["text_dark"])

            for i, val in enumerate(row):
                self.cell(col_widths[i], 6, val, border=0, align=col_aligns[i], fill=True)
            self.ln()


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────


def generate_report_pdf(data: DashboardResponse, filename: str) -> bytes:
    """
    Generate a complete security analysis PDF report.

    Parameters
    ----------
    data : DashboardResponse
        The full analysis payload.
    filename : str
        Original log filename (displayed in the report header).

    Returns
    -------
    bytes
        Raw PDF file content ready to stream as an HTTP response.
    """
    pdf = _ReportPDF(filename)
    pdf.alias_nb_pages()
    pdf.add_page()

    overview = data.overview
    auth = data.auth_summary

    # ── 1. Overview KPIs ──────────────────────────────────────────
    pdf.section_title("Overview")

    error_label = "High" if overview.error_rate > 0.3 else "Moderate" if overview.error_rate > 0.1 else "Healthy"
    pdf.kpi_row([
        ("Total Requests", f"{overview.total_requests:,}", f"{overview.avg_requests_per_hour}/hr avg"),
        ("Unique IPs", str(overview.unique_ips), "sources detected"),
        ("Error Rate", f"{overview.error_rate * 100:.1f}%", error_label),
        ("Threats", str(len(data.threats)), f"{len(data.threats)} alerts detected"),
    ])

    # Date range
    if overview.date_range_start and overview.date_range_end:
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(*_COLORS["text_light"])
        start = datetime.fromisoformat(str(overview.date_range_start)).strftime("%b %d, %Y %H:%M")
        end = datetime.fromisoformat(str(overview.date_range_end)).strftime("%b %d, %Y %H:%M")
        pdf.cell(0, 5, f"Log period: {start}  to  {end}", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

    # ── 2. Status Distribution ────────────────────────────────────
    pdf.section_title("HTTP Status Distribution")

    status_rows = [
        [
            str(s.status_code),
            f"{s.count:,}",
            f"{s.percentage * 100:.1f}%",
            _status_description(s.status_code),
        ]
        for s in data.status_distribution
    ]
    pdf.data_table(
        headers=["Code", "Count", "Percentage", "Description"],
        rows=status_rows,
        col_widths=[20, 25, 25, 120],
        col_aligns=["C", "R", "R", "L"],
    )

    # ── 3. Authentication Summary ─────────────────────────────────
    pdf.section_title("Authentication Summary")

    pdf.kpi_row([
        ("Total Attempts", str(auth.total_attempts), "login requests"),
        ("Successful", str(auth.successful), f"{auth.success_rate * 100:.0f}% success rate"),
        ("Failed", str(auth.failed), f"{100 - auth.success_rate * 100:.0f}% failure rate"),
    ])

    if auth.brute_force_ips:
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(220, 38, 38)
        pdf.cell(0, 5, f"Brute Force Sources: {', '.join(auth.brute_force_ips)}", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    # ── 4. Threat Alerts ──────────────────────────────────────────
    pdf.section_title(f"Threat Alerts ({len(data.threats)})")

    if data.threats:
        threat_rows = []
        for t in data.threats:
            first = datetime.fromisoformat(str(t.first_seen)).strftime("%H:%M:%S")
            last = datetime.fromisoformat(str(t.last_seen)).strftime("%H:%M:%S")
            threat_rows.append([
                t.severity.value.upper(),
                _CATEGORY_LABELS.get(t.category, t.category),
                t.source_ip,
                str(t.event_count),
                f"{first} - {last}",
            ])

        pdf.data_table(
            headers=["Severity", "Category", "Source IP", "Events", "Time Range"],
            rows=threat_rows,
            col_widths=[22, 38, 38, 18, 74],
            col_aligns=["C", "L", "L", "C", "L"],
        )

        # Threat descriptions (detailed)
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*_COLORS["text_dark"])
        pdf.cell(0, 5, "Detailed Descriptions", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

        for i, t in enumerate(data.threats):
            if pdf.get_y() > 260:
                pdf.add_page()

            sev_color = _SEVERITY_COLORS.get(t.severity, _COLORS["text_light"])
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_text_color(*sev_color)
            label = f"[{t.severity.value.upper()}] {t.source_ip}"
            pdf.cell(0, 4, label, new_x="LMARGIN", new_y="NEXT")

            pdf.set_font("Helvetica", "", 7.5)
            pdf.set_text_color(*_COLORS["text_light"])
            # Wrap long descriptions
            pdf.multi_cell(190, 3.5, t.description)
            pdf.ln(1)
    else:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(*_COLORS["text_light"])
        pdf.cell(0, 6, "No threats detected.", new_x="LMARGIN", new_y="NEXT")

    # ── 5. Top IPs ────────────────────────────────────────────────
    pdf.section_title(f"Top IPs (by request count)")

    ip_rows = [
        [
            ip.ip,
            f"{ip.request_count:,}",
            str(ip.error_count),
            str(ip.unique_paths),
            "SUSPICIOUS" if ip.is_suspicious else "Normal",
        ]
        for ip in data.top_ips
    ]
    pdf.data_table(
        headers=["IP Address", "Requests", "Errors", "Paths", "Status"],
        rows=ip_rows,
        col_widths=[45, 28, 22, 20, 75],
        col_aligns=["L", "R", "R", "R", "L"],
    )

    # ── Output ────────────────────────────────────────────────────
    return pdf.output()


def _status_description(code: int) -> str:
    """Human-readable HTTP status description."""
    descriptions = {
        200: "OK",
        201: "Created",
        202: "Accepted",
        301: "Moved Permanently",
        302: "Found (Redirect)",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }
    return descriptions.get(code, f"HTTP {code}")
