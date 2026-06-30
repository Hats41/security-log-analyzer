"""
Security Log Analyzer — FastAPI Entrypoint
==========================================
Creates and configures the FastAPI application:

1. CORS middleware (allows frontend at localhost:5173)
2. Router registration (upload + dashboard)
3. Health check endpoint
4. OpenAPI metadata for auto-generated docs

Run with::

    uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

The interactive API docs are available at:
- Swagger UI: http://localhost:8000/docs
- ReDoc:      http://localhost:8000/redoc
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import dashboard, upload
from app.config import settings

# ──────────────────────────────────────────────────────────────────────
# App factory
# ──────────────────────────────────────────────────────────────────────

app = FastAPI(
    title=settings.app_name,
    description=(
        "REST API that parses Apache Combined log files and returns "
        "security analytics: brute-force detection, suspicious IP "
        "identification, threat classification, and traffic statistics."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# ──────────────────────────────────────────────────────────────────────
# Middleware
# ──────────────────────────────────────────────────────────────────────

# CORS — allow the Vite dev server (and any other configured origins)
# to make requests to this API.
#
# Why allow_credentials=True?
#   Even though we don't use cookies/auth yet, setting this now avoids
#   a common gotcha when adding auth later.  The browser won't send
#   credentials unless the server explicitly allows it.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ──────────────────────────────────────────────────────────────────────
# Routers
# ──────────────────────────────────────────────────────────────────────

app.include_router(upload.router, prefix="/api")
app.include_router(dashboard.router, prefix="/api/dashboard")

# ──────────────────────────────────────────────────────────────────────
# Root & Health
# ──────────────────────────────────────────────────────────────────────


@app.get("/", include_in_schema=False)
async def root():
    """Redirect root to API docs."""
    return {
        "app": settings.app_name,
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get(
    "/api/health",
    tags=["System"],
    summary="Health check",
)
async def health_check():
    """
    Returns service status. Used by Docker healthcheck and
    monitoring systems.
    """
    from app.services.log_service import log_store

    return {
        "status": "healthy",
        "app": settings.app_name,
        "environment": settings.app_env,
        "stored_analyses": log_store.count,
    }
