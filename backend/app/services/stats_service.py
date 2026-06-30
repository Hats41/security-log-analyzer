"""
Stats Service
==============
Additional aggregation and metric functions that operate on a parsed
DataFrame to provide supplementary dashboard data beyond the core
``DashboardResponse``.

These are accessed via optional ``/api/dashboard/{file_id}/...``
sub-endpoints for frontend components that need extra detail.

Design decision: **stateless functions** instead of a class.
Each function takes a DataFrame and returns a plain dict/list that
FastAPI serializes directly.  This keeps the service thin and testable
without needing to instantiate anything.
"""

from __future__ import annotations

import pandas as pd


def get_method_distribution(df: pd.DataFrame) -> list[dict]:
    """
    Count requests per HTTP method.

    Returns
    -------
    list[dict]
        Each dict has ``method``, ``count``, and ``percentage`` keys.
        Sorted by count descending.
    """
    if df.empty:
        return []

    total = len(df)
    counts = df["method"].value_counts()

    return [
        {
            "method": str(method),
            "count": int(cnt),
            "percentage": round(cnt / total, 4),
        }
        for method, cnt in counts.items()
    ]


def get_top_paths(df: pd.DataFrame, limit: int = 15) -> list[dict]:
    """
    Rank paths by total request count.

    Includes error count per path to highlight problematic endpoints.

    Parameters
    ----------
    limit : int
        Maximum number of paths to return.
    """
    if df.empty:
        return []

    path_stats = df.groupby("path").agg(
        request_count=("ip", "size"),
        error_count=("status", lambda s: (s >= 400).sum()),
        unique_ips=("ip", "nunique"),
    )

    top = path_stats.nlargest(limit, "request_count")

    return [
        {
            "path": str(path),
            "request_count": int(row["request_count"]),
            "error_count": int(row["error_count"]),
            "unique_ips": int(row["unique_ips"]),
        }
        for path, row in top.iterrows()
    ]


def get_user_agent_summary(df: pd.DataFrame) -> dict:
    """
    Classify User-Agent strings into categories.

    Categories:
    - ``browsers``  — standard browser UAs (Chrome, Firefox, Safari, Edge)
    - ``bots``      — known bot/crawler UAs (python-requests, curl, etc.)
    - ``malicious`` — offensive tool UAs (sqlmap, nikto, nmap, etc.)
    - ``other``     — everything else

    Returns a dict with category counts and the top 5 UAs.
    """
    if df.empty:
        return {
            "categories": {},
            "top_user_agents": [],
        }

    ua_col = df["user_agent"].fillna("(empty)")

    # Classification rules (order matters — first match wins)
    browser_tokens = ["mozilla", "chrome", "firefox", "safari", "edge", "opera"]
    bot_tokens = ["python-requests", "curl", "wget", "go-http-client", "httpx", "axios"]
    malicious_tokens = ["sqlmap", "nikto", "nmap", "dirbuster", "gobuster", "masscan"]

    def classify(ua: str) -> str:
        ua_lower = ua.lower()
        if any(t in ua_lower for t in malicious_tokens):
            return "malicious"
        if any(t in ua_lower for t in bot_tokens):
            return "bot"
        if any(t in ua_lower for t in browser_tokens):
            return "browser"
        return "other"

    categories = ua_col.apply(classify).value_counts().to_dict()

    # Top UAs by frequency
    top_uas = ua_col.value_counts().head(5)
    top_list = [
        {"user_agent": str(ua), "count": int(cnt)}
        for ua, cnt in top_uas.items()
    ]

    return {
        "categories": {str(k): int(v) for k, v in categories.items()},
        "top_user_agents": top_list,
    }


def get_request_size_stats(df: pd.DataFrame) -> dict:
    """
    Compute response size statistics.

    Returns min, max, mean, median, and total bytes.
    """
    if df.empty:
        return {
            "min": 0, "max": 0, "mean": 0,
            "median": 0, "total": 0,
        }

    size = df["size"]
    return {
        "min": int(size.min()),
        "max": int(size.max()),
        "mean": round(float(size.mean()), 1),
        "median": round(float(size.median()), 1),
        "total": int(size.sum()),
    }


def get_geographic_summary(df: pd.DataFrame) -> list[dict]:
    """
    Group IPs by their first two octets as a rough network grouping.

    A production system would use a GeoIP database.
    """
    if df.empty:
        return []

    def ip_network(ip: str) -> str:
        parts = str(ip).split(".")
        if len(parts) >= 2:
            return f"{parts[0]}.{parts[1]}.0.0/16"
        return "unknown"

    df_copy = df.copy()
    df_copy["network"] = df_copy["ip"].astype(str).apply(ip_network)

    network_stats = df_copy.groupby("network").agg(
        request_count=("ip", "size"),
        unique_ips=("ip", "nunique"),
        error_count=("status", lambda s: (s >= 400).sum()),
    ).sort_values("request_count", ascending=False)

    return [
        {
            "network": str(net),
            "request_count": int(row["request_count"]),
            "unique_ips": int(row["unique_ips"]),
            "error_count": int(row["error_count"]),
        }
        for net, row in network_stats.iterrows()
    ]
