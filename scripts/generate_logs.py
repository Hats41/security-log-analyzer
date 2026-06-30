#!/usr/bin/env python3
"""
Security Log Generator
======================
Generates realistic Apache Combined Log Format entries for testing
the Security Log Analyzer dashboard.

Scenarios included:
  - Normal browsing traffic
  - Successful logins (POST /api/login -> 200)
  - Failed logins (POST /api/login -> 401)
  - Brute force simulation (rapid failed logins from a single IP)
  - HTTP errors (404, 403, 500, 502)
  - Admin panel access (legitimate and unauthorized)
  - Suspicious scanning / path traversal attempts
  - Bot / crawler traffic

Usage:
  python generate_logs.py                        # 600 entries -> ../data/sample_logs/access.log
  python generate_logs.py -n 1000 -o custom.log  # 1000 entries -> custom.log
"""

import random
import datetime
import argparse
import os
from pathlib import Path

# ──────────────────────────── Configuration ────────────────────────────

SEED = 42  # Reproducible output

# ── IP Address Pools ──
INTERNAL_IPS = [f"192.168.1.{i}" for i in range(10, 55)]
EXTERNAL_IPS = [f"198.51.100.{i}" for i in range(1, 25)]
BRUTE_FORCE_IPS = ["203.0.113.42", "203.0.113.99"]
SCANNER_IPS = ["185.220.101.34", "45.33.32.156", "91.240.118.172"]

# ── Users ──
LEGIT_USERS = ["admin", "jsmith", "mgarcia", "alee", "rjohnson", "kbrown"]
INVALID_USERS = ["root", "administrator", "test", "guest", "user123", "sa"]

# ── User Agents ──
BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
]

BOT_UAS = [
    "python-requests/2.32.0",
    "curl/8.5.0",
    "Go-http-client/2.0",
    "Wget/1.21.4",
]

MALICIOUS_UAS = [
    "sqlmap/1.8.4#stable (https://sqlmap.org)",
    "Nikto/2.5.0",
    "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
    "DirBuster-1.0-RC1 (http://www.owasp.org/)",
]

# ── Request Paths ──
STATIC_PATHS = [
    ("GET", "/css/style.css", 200, (1200, 8500)),
    ("GET", "/js/app.bundle.js", 200, (45000, 120000)),
    ("GET", "/js/vendor.bundle.js", 200, (80000, 250000)),
    ("GET", "/images/logo.png", 200, (5000, 25000)),
    ("GET", "/images/hero-bg.webp", 200, (30000, 95000)),
    ("GET", "/favicon.ico", 200, (1000, 4000)),
    ("GET", "/fonts/inter-regular.woff2", 200, (15000, 45000)),
]

PAGE_PATHS = [
    ("GET", "/", 200, (2500, 8000)),
    ("GET", "/about", 200, (1800, 5500)),
    ("GET", "/contact", 200, (1500, 4500)),
    ("GET", "/products", 200, (3500, 12000)),
    ("GET", "/products/1", 200, (2000, 7000)),
    ("GET", "/products/2", 200, (2000, 7000)),
    ("GET", "/products/3", 200, (2000, 7000)),
    ("GET", "/blog", 200, (4000, 15000)),
    ("GET", "/blog/security-best-practices", 200, (6000, 18000)),
    ("GET", "/api/status", 200, (80, 250)),
    ("GET", "/api/products", 200, (1200, 8000)),
]

ADMIN_PATHS = [
    ("GET", "/admin/dashboard", 200, (3200, 9500)),
    ("GET", "/admin/users", 200, (2800, 11000)),
    ("POST", "/admin/users/create", 201, (120, 350)),
    ("PUT", "/admin/users/5/update", 200, (100, 280)),
    ("DELETE", "/admin/users/8", 200, (60, 150)),
    ("GET", "/admin/settings", 200, (1800, 5500)),
    ("POST", "/admin/settings/update", 200, (90, 250)),
    ("GET", "/admin/logs", 200, (5000, 25000)),
    ("GET", "/admin/reports/security", 200, (4500, 18000)),
]

SUSPICIOUS_PATHS = [
    ("GET", "/etc/passwd"),
    ("GET", "/etc/shadow"),
    ("GET", "/wp-admin/"),
    ("GET", "/wp-login.php"),
    ("GET", "/phpmyadmin/"),
    ("GET", "/phpinfo.php"),
    ("GET", "/.env"),
    ("GET", "/.git/config"),
    ("GET", "/api/v1/../../../etc/passwd"),
    ("GET", "/admin/../../etc/shadow"),
    ("GET", "/backup.sql"),
    ("GET", "/db_dump.sql"),
    ("GET", "/server-status"),
    ("POST", "/cgi-bin/test-cgi"),
    ("GET", "/actuator/env"),
    ("GET", "/debug/vars"),
    ("GET", "/console/"),
]

NOT_FOUND_PATHS = [
    ("GET", "/nonexistent-page"),
    ("GET", "/old-blog/2019/post"),
    ("GET", "/images/missing.jpg"),
    ("GET", "/api/v2/deprecated"),
    ("GET", "/docs/old-guide.pdf"),
    ("GET", "/typo-in-url"),
]

# ── Referers ──
REFERERS = [
    "https://www.google.com/",
    "https://www.google.com/search?q=security+dashboard",
    "https://github.com/security-log-analyzer",
    "https://app.example.com/",
    "https://app.example.com/login",
    "https://app.example.com/dashboard",
    "-",
    "-",
    "-",
]

# ──────────────────────────── Helpers ────────────────────────────


def fmt_timestamp(dt: datetime.datetime) -> str:
    """Format datetime to Apache log timestamp."""
    return dt.strftime("%d/%b/%Y:%H:%M:%S -0500")


def log_line(
    ip: str,
    user: str,
    timestamp: datetime.datetime,
    method: str,
    path: str,
    status: int,
    size: int,
    referer: str,
    ua: str,
) -> tuple[datetime.datetime, str]:
    """Build a single Apache Combined Log Format line and return (timestamp, line)."""
    user_field = user if user else "-"
    line = (
        f'{ip} - {user_field} [{fmt_timestamp(timestamp)}] '
        f'"{method} {path} HTTP/1.1" {status} {size} '
        f'"{referer}" "{ua}"'
    )
    return (timestamp, line)


def rand_delta(minutes_range: tuple[int, int] = (0, 15)) -> datetime.timedelta:
    """Random timedelta in minutes."""
    return datetime.timedelta(
        minutes=random.randint(*minutes_range),
        seconds=random.randint(0, 59),
    )


# ──────────────────────────── Scenario Generators ────────────────────────────


def gen_normal_browsing(base_time: datetime.datetime, count: int) -> list:
    """Generate normal page/static asset requests spread across the day."""
    entries = []
    all_paths = PAGE_PATHS + STATIC_PATHS
    for _ in range(count):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
        ts = base_time + rand_delta((0, 1380))  # spread across ~23 hours
        method, path, status, size_range = random.choice(all_paths)
        size = random.randint(*size_range)
        ua = random.choice(BROWSER_UAS)
        ref = random.choice(REFERERS)
        entries.append(log_line(ip, "-", ts, method, path, status, size, ref, ua))
    return entries


def gen_successful_logins(base_time: datetime.datetime, count: int) -> list:
    """Generate successful login events."""
    entries = []
    for _ in range(count):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS[:5])
        user = random.choice(LEGIT_USERS)
        ts = base_time + rand_delta((360, 1200))  # during work hours 6am-8pm
        ua = random.choice(BROWSER_UAS)
        # POST /api/login -> 200
        entries.append(
            log_line(ip, user, ts, "POST", "/api/login", 200, random.randint(180, 450), "https://app.example.com/login", ua)
        )
        # Follow-up: redirect to dashboard
        ts2 = ts + datetime.timedelta(seconds=random.randint(1, 3))
        entries.append(
            log_line(ip, user, ts2, "GET", "/dashboard", 200, random.randint(3500, 9500), "-", ua)
        )
    return entries


def gen_failed_logins(base_time: datetime.datetime, count: int) -> list:
    """Generate scattered failed login attempts (typos, wrong password)."""
    entries = []
    for _ in range(count):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
        # Mix of valid usernames (wrong password) and invalid usernames
        user = random.choice(LEGIT_USERS + INVALID_USERS)
        ts = base_time + rand_delta((0, 1380))
        ua = random.choice(BROWSER_UAS)
        entries.append(
            log_line(ip, user, ts, "POST", "/api/login", 401, random.randint(90, 200), "https://app.example.com/login", ua)
        )
    return entries


def gen_brute_force(base_time: datetime.datetime) -> list:
    """
    Simulate a brute force attack: rapid sequential login attempts from
    a single IP, trying multiple usernames over a short time window.
    Generates ~50-80 entries.
    """
    entries = []
    attacker_ip = random.choice(BRUTE_FORCE_IPS)
    ua = random.choice(MALICIOUS_UAS[:2])  # sqlmap or nikto
    # Attack window: 2-5 minutes starting at a random time
    attack_start = base_time + rand_delta((120, 600))  # somewhere in the night
    targets = LEGIT_USERS + INVALID_USERS

    attempt = 0
    for cycle in range(random.randint(8, 13)):
        for user in random.sample(targets, k=min(len(targets), random.randint(4, 8))):
            ts = attack_start + datetime.timedelta(seconds=attempt * random.randint(1, 4))
            entries.append(
                log_line(attacker_ip, user, ts, "POST", "/api/login", 401, random.randint(90, 160), "-", ua)
            )
            attempt += 1

    # Optionally one success at the end (attacker got lucky) — 30% chance
    if random.random() < 0.3:
        ts = attack_start + datetime.timedelta(seconds=attempt * 2)
        entries.append(
            log_line(attacker_ip, "admin", ts, "POST", "/api/login", 200, random.randint(180, 400), "-", ua)
        )
    return entries


def gen_second_brute_force(base_time: datetime.datetime) -> list:
    """A second, smaller brute force wave from a different IP later in the day."""
    entries = []
    attacker_ip = [ip for ip in BRUTE_FORCE_IPS if ip != "203.0.113.42"][0]
    ua = random.choice(BOT_UAS)
    attack_start = base_time + rand_delta((780, 960))  # afternoon

    for i in range(random.randint(25, 40)):
        user = random.choice(LEGIT_USERS[:3] + INVALID_USERS)
        ts = attack_start + datetime.timedelta(seconds=i * random.randint(2, 5))
        entries.append(
            log_line(attacker_ip, user, ts, "POST", "/api/login", 401, random.randint(90, 160), "-", ua)
        )
    return entries


def gen_http_errors(base_time: datetime.datetime, count: int) -> list:
    """Generate various HTTP error responses (404, 500, 502, 503)."""
    entries = []

    # 404 Not Found
    for _ in range(int(count * 0.6)):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
        ts = base_time + rand_delta((0, 1380))
        method, path = random.choice(NOT_FOUND_PATHS)
        ua = random.choice(BROWSER_UAS)
        entries.append(
            log_line(ip, "-", ts, method, path, 404, random.randint(200, 600), random.choice(REFERERS), ua)
        )

    # 500 Internal Server Error (occasional backend issues)
    for _ in range(int(count * 0.2)):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
        ts = base_time + rand_delta((0, 1380))
        method, path, _, _ = random.choice(PAGE_PATHS)
        ua = random.choice(BROWSER_UAS)
        entries.append(
            log_line(ip, "-", ts, method, path, 500, random.randint(300, 800), "-", ua)
        )

    # 502 Bad Gateway (simulated backend downtime window ~10 min)
    downtime_start = base_time + rand_delta((600, 900))
    for i in range(int(count * 0.12)):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
        ts = downtime_start + datetime.timedelta(seconds=random.randint(0, 600))
        ua = random.choice(BROWSER_UAS)
        entries.append(
            log_line(ip, "-", ts, "GET", "/", 502, random.randint(200, 400), "-", ua)
        )

    # 503 Service Unavailable
    for _ in range(int(count * 0.08)):
        ip = random.choice(EXTERNAL_IPS)
        ts = downtime_start + datetime.timedelta(seconds=random.randint(0, 300))
        ua = random.choice(BROWSER_UAS)
        entries.append(
            log_line(ip, "-", ts, "GET", random.choice(["/", "/api/status"]), 503, random.randint(150, 350), "-", ua)
        )

    return entries


def gen_admin_access(base_time: datetime.datetime, count: int) -> list:
    """Generate legitimate admin panel access."""
    entries = []
    admin_users = ["admin", "jsmith"]  # Only admins
    for _ in range(count):
        ip = random.choice(INTERNAL_IPS[:5])  # Admin from internal IPs only
        user = random.choice(admin_users)
        ts = base_time + rand_delta((480, 1080))  # work hours
        method, path, status, size_range = random.choice(ADMIN_PATHS)
        size = random.randint(*size_range)
        ua = random.choice(BROWSER_UAS[:4])  # Desktop browsers
        entries.append(
            log_line(ip, user, ts, method, path, status, size, "https://app.example.com/admin/dashboard", ua)
        )
    return entries


def gen_unauthorized_admin(base_time: datetime.datetime, count: int) -> list:
    """Generate unauthorized attempts to access admin paths -> 403."""
    entries = []
    for _ in range(count):
        ip = random.choice(EXTERNAL_IPS + SCANNER_IPS)
        user = random.choice(["-"] * 3 + INVALID_USERS)
        ts = base_time + rand_delta((0, 1380))
        method, path, _, _ = random.choice(ADMIN_PATHS)
        ua = random.choice(BROWSER_UAS + BOT_UAS)
        entries.append(
            log_line(ip, user, ts, method, path, 403, random.randint(180, 450), "-", ua)
        )
    return entries


def gen_suspicious_scanning(base_time: datetime.datetime) -> list:
    """Generate scanner/vulnerability probing traffic."""
    entries = []
    for scanner_ip in SCANNER_IPS:
        ua = random.choice(MALICIOUS_UAS)
        scan_start = base_time + rand_delta((60, 360))

        for i, (method, path) in enumerate(random.sample(SUSPICIOUS_PATHS, k=min(len(SUSPICIOUS_PATHS), random.randint(8, 14)))):
            ts = scan_start + datetime.timedelta(seconds=i * random.randint(2, 8))
            status = random.choice([400, 403, 404, 404, 404])
            entries.append(
                log_line(scanner_ip, "-", ts, method, path, status, random.randint(150, 500), "-", ua)
            )
    return entries


def gen_api_traffic(base_time: datetime.datetime, count: int) -> list:
    """Generate normal API traffic (authenticated GET/POST requests)."""
    entries = []
    api_endpoints = [
        ("GET", "/api/products", 200, (800, 5000)),
        ("GET", "/api/products/1", 200, (300, 1200)),
        ("POST", "/api/products/search", 200, (400, 3000)),
        ("GET", "/api/users/me", 200, (200, 600)),
        ("PUT", "/api/users/me/preferences", 200, (100, 300)),
        ("GET", "/api/notifications", 200, (150, 2000)),
        ("POST", "/api/reports/generate", 202, (80, 200)),
        ("GET", "/api/health", 200, (40, 100)),
    ]
    for _ in range(count):
        ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS[:10])
        user = random.choice(LEGIT_USERS)
        ts = base_time + rand_delta((360, 1200))
        method, path, status, size_range = random.choice(api_endpoints)
        size = random.randint(*size_range)
        ua = random.choice(BROWSER_UAS)
        entries.append(
            log_line(ip, user, ts, method, path, status, size, "https://app.example.com/dashboard", ua)
        )
    return entries


# ──────────────────────────── Main Generator ────────────────────────────


def generate_all_logs(num_entries: int = 600) -> list[str]:
    """
    Orchestrate all scenario generators and return sorted log lines.
    The total will be approximately `num_entries` (±10%).
    """
    random.seed(SEED)

    # Base date: yesterday at midnight
    base_time = datetime.datetime(2026, 6, 27, 0, 0, 0)

    # Calculate proportions
    all_entries = []

    # ── Scenario distribution ──
    all_entries.extend(gen_normal_browsing(base_time, count=int(num_entries * 0.30)))        # ~30% normal traffic
    all_entries.extend(gen_successful_logins(base_time, count=int(num_entries * 0.08)))       # ~8% successful logins (x2 entries each)
    all_entries.extend(gen_failed_logins(base_time, count=int(num_entries * 0.06)))           # ~6% failed logins
    all_entries.extend(gen_brute_force(base_time))                                            # ~50-80 brute force entries
    all_entries.extend(gen_second_brute_force(base_time))                                     # ~25-40 second wave
    all_entries.extend(gen_http_errors(base_time, count=int(num_entries * 0.10)))             # ~10% HTTP errors
    all_entries.extend(gen_admin_access(base_time, count=int(num_entries * 0.07)))            # ~7% legit admin
    all_entries.extend(gen_unauthorized_admin(base_time, count=int(num_entries * 0.05)))      # ~5% unauthorized admin
    all_entries.extend(gen_suspicious_scanning(base_time))                                     # ~30-45 scanner entries
    all_entries.extend(gen_api_traffic(base_time, count=int(num_entries * 0.15)))             # ~15% API traffic

    # Sort by timestamp
    all_entries.sort(key=lambda x: x[0])

    # Return only the log lines
    return [entry[1] for entry in all_entries]


def main():
    parser = argparse.ArgumentParser(
        description="Generate realistic security log files in Apache Combined Log Format.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python generate_logs.py                           # Default: 600 entries
  python generate_logs.py -n 1000                   # 1000 entries
  python generate_logs.py -n 2000 -o big_log.log    # Custom output path
  python generate_logs.py --stats                   # Show breakdown after generation
        """,
    )
    parser.add_argument(
        "-n", "--num-entries",
        type=int,
        default=600,
        help="Approximate number of log entries to generate (default: 600)",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Output file path (default: ../data/sample_logs/access.log)",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Print a summary of generated log statistics",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility (default: 42)",
    )

    args = parser.parse_args()

    global SEED
    SEED = args.seed

    # Determine output path
    if args.output:
        output_path = Path(args.output)
    else:
        script_dir = Path(__file__).parent
        output_path = script_dir / ".." / "data" / "sample_logs" / "access.log"

    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Generate
    print(f"🔧 Generating ~{args.num_entries} log entries (seed={SEED})...")
    lines = generate_all_logs(num_entries=args.num_entries)

    # Write
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"✅ Generated {len(lines)} log entries -> {output_path}")

    # Stats
    if args.stats:
        print_stats(lines)


def print_stats(lines: list[str]) -> None:
    """Print a breakdown of the generated log data."""
    status_counts: dict[str, int] = {}
    method_counts: dict[str, int] = {}
    login_success = 0
    login_fail = 0
    admin_access = 0
    unique_ips: set[str] = set()

    for line in lines:
        parts = line.split('"')
        ip = line.split(" ")[0]
        unique_ips.add(ip)

        # Extract status code
        if len(parts) >= 3:
            after_request = parts[2].strip().split(" ")
            if after_request:
                status = after_request[0]
                status_counts[status] = status_counts.get(status, 0) + 1

        # Extract method
        if len(parts) >= 2:
            request_parts = parts[1].split(" ")
            if request_parts:
                method = request_parts[0]
                method_counts[method] = method_counts.get(method, 0) + 1
                if len(request_parts) >= 2:
                    path = request_parts[1]
                    if path == "/api/login":
                        if "200" in parts[2]:
                            login_success += 1
                        elif "401" in parts[2]:
                            login_fail += 1
                    if path.startswith("/admin"):
                        admin_access += 1

    print("\n" + "=" * 55)
    print("📊  LOG GENERATION SUMMARY")
    print("=" * 55)
    print(f"  Total entries:      {len(lines)}")
    print(f"  Unique IPs:         {len(unique_ips)}")
    print()
    print("  HTTP Status Codes:")
    for status in sorted(status_counts.keys()):
        bar = "█" * (status_counts[status] // 5)
        print(f"    {status}: {status_counts[status]:>4}  {bar}")
    print()
    print("  HTTP Methods:")
    for method in sorted(method_counts.keys()):
        print(f"    {method:>7}: {method_counts[method]:>4}")
    print()
    print(f"  Login attempts:     {login_success + login_fail}")
    print(f"    ✅ Successful:    {login_success}")
    print(f"    ❌ Failed:        {login_fail}")
    print(f"  Admin access:       {admin_access}")
    print("=" * 55)


if __name__ == "__main__":
    main()
