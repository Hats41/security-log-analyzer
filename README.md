# Security Log Analyzer

A full-stack web application that parses Apache Combined log files and visualizes security analytics in a real-time dashboard — detecting brute force attacks, vulnerability scanning, unauthorized access attempts, and more.

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React_19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![Tailwind](https://img.shields.io/badge/Tailwind_CSS_3-06B6D4?logo=tailwindcss&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)

---

## Features

- **Drag & Drop Upload** — Upload `.log`, `.txt`, or `.csv` files with instant feedback
- **Smart Parsing** — Regex-based Apache Combined Log Format parser with malformed-line tolerance
- **Threat Detection** — Identifies brute force attacks, path traversal, vulnerability scanning, and unauthorized admin access
- **Severity Classification** — Alerts ranked as Critical, High, Medium, Low, or Info
- **Interactive Dashboard** — KPI cards, timeline charts, status distribution, auth analysis, top IPs table, and expandable threat alerts
- **In-Memory Processing** — No database required; logs are parsed and analyzed with Pandas in real time
- **Dark Theme** — Premium glassmorphism UI with smooth animations

## Architecture

```
┌────────────────────────┐      ┌──────────────────────────┐
│   React + Vite + TS    │ ──── │  FastAPI + Pandas         │
│   Tailwind + Recharts  │ REST │  In-memory processing     │
│   Port 5173            │ API  │  Port 8000                │
└────────────────────────┘      └──────────────────────────┘
         │                                │
         └───── nginx (port 80) ──────────┘
                 Reverse proxy
```

**Backend pipeline:**
```
Upload (.log) → Regex Parser → DataFrame → Security Analyzer → JSON Response
```

**Threat detectors:**
| Detector | Method | Severity |
|----------|--------|----------|
| Brute Force | Sliding window: ≥10 failed logins from same IP in 10 min | HIGH → CRITICAL if login succeeds |
| Path Traversal | Pattern matching (`../`, `/etc/passwd`, `.env`, etc.) | MEDIUM → HIGH with scanner UA |
| Scanner Detection | User-Agent matching (sqlmap, Nikto, Nmap, DirBuster) | MEDIUM |
| Unauthorized Admin | 403 responses on `/admin/*` paths | MEDIUM |

## Quick Start

### Prerequisites

- Python 3.12+
- Node.js 20+
- (Optional) Docker & Docker Compose

### Local Development

**1. Clone and generate sample data:**

```bash
git clone https://github.com/hats41/security-log-analyzer.git
cd security-log-analyzer
python scripts/generate_logs.py --stats
```

**2. Start the backend:**

```bash
cd backend
python -m venv .venv
.venv/Scripts/activate     # Windows
# source .venv/bin/activate  # macOS/Linux
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

**3. Start the frontend:**

```bash
cd frontend
npm install
npm run dev
```

**4. Open** http://localhost:5173 and upload `data/sample_logs/access.log`

### Docker

```bash
docker compose up --build
# Open http://localhost
```

## Project Structure

```
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI entrypoint, CORS, routers
│   │   ├── config.py            # Pydantic Settings
│   │   ├── api/routes/
│   │   │   ├── upload.py        # POST /api/upload
│   │   │   └── dashboard.py     # GET /api/dashboard/{id}/*
│   │   ├── core/
│   │   │   ├── parser.py        # Regex → DataFrame
│   │   │   ├── analyzer.py      # Threat detection engine
│   │   │   └── models.py        # Pydantic schemas
│   │   └── services/
│   │       ├── log_service.py   # Pipeline orchestrator
│   │       └── stats_service.py # Extended aggregations
│   ├── Dockerfile
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── Dashboard/       # KPI cards, page layout
│   │   │   ├── Charts/          # Timeline, Status, Auth, Threats, TopIPs
│   │   │   ├── Upload/          # Drag & drop zone
│   │   │   └── Layout/          # Header
│   │   ├── hooks/               # useUpload, useDashboard
│   │   ├── services/api.ts      # Typed fetch client
│   │   └── types/index.ts       # TypeScript interfaces
│   ├── Dockerfile
│   └── package.json
│
├── scripts/
│   └── generate_logs.py         # Realistic log generator (600+ entries)
├── data/sample_logs/            # Generated test data
├── nginx/nginx.conf             # Reverse proxy config
└── docker-compose.yml
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check |
| `POST` | `/api/upload` | Upload log file → returns `file_id` |
| `GET` | `/api/dashboard/{id}` | Full dashboard payload |
| `GET` | `/api/dashboard/{id}/timeline` | Hourly request timeline |
| `GET` | `/api/dashboard/{id}/top-ips` | Top IPs by request count |
| `GET` | `/api/dashboard/{id}/threats` | Security threat alerts |
| `GET` | `/api/dashboard/{id}/status-distribution` | HTTP status breakdown |
| `GET` | `/api/dashboard/{id}/auth` | Authentication summary |
| `GET` | `/api/dashboard/{id}/stats` | Extended aggregations |

Interactive docs at http://localhost:8000/docs (Swagger UI)

## Sample Log Generator

The included generator creates realistic Apache Combined logs with configurable scenarios:

```bash
python scripts/generate_logs.py -n 1000 --stats --seed 42
```

| Scenario | Description |
|----------|-------------|
| Normal browsing | Page views, static assets, API calls |
| Successful logins | `POST /api/login → 200` |
| Failed logins | `POST /api/login → 401` |
| Brute force | Rapid sequential failures from single IP |
| HTTP errors | 404, 500, 502, 503 |
| Admin access | Legitimate and unauthorized (403) |
| Vulnerability scanning | Path traversal, sqlmap/Nikto User-Agents |

## Tech Stack

| Layer | Technology | Why |
|-------|------------|-----|
| **Backend** | Python, FastAPI | Async, auto-docs, Pydantic integration |
| **Data** | Pandas | Vectorized operations for log analysis |
| **Frontend** | React 19, TypeScript | Type safety, component architecture |
| **Build** | Vite 6 | Sub-second HMR, fast builds |
| **Styling** | Tailwind CSS 3 | Utility-first, dark theme |
| **Charts** | Recharts | React-native charting, responsive |
| **Icons** | Lucide React | Consistent icon set |
| **Infra** | Docker, nginx | Production-ready containerization |

## License

MIT