"""
Shared API Dependencies
========================
FastAPI dependency injection functions used across multiple routes.

Design decision: ``get_log_store()`` returns the module-level singleton
from ``log_service``.  Using ``Depends(get_log_store)`` instead of
importing the singleton directly makes routes testable — in tests you
can override this dependency with a mock store.
"""

from app.services.log_service import LogStore, log_store


def get_log_store() -> LogStore:
    """
    Provide the application-wide LogStore instance.

    Usage in routes::

        @router.get("/example")
        async def example(store: LogStore = Depends(get_log_store)):
            ...
    """
    return log_store
