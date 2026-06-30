"""
Upload Route
=============
``POST /api/upload`` — receives a log file via multipart form data,
processes it through the parser → analyzer pipeline, and returns an
``UploadResponse`` with the ``file_id`` the frontend needs to fetch
dashboard data.

Validation
----------
- File size checked against ``MAX_UPLOAD_SIZE_MB`` from settings.
- File extension must be ``.log``, ``.txt``, or ``.csv``.
- Content must be UTF-8 decodable text.

Why ``UploadFile`` instead of raw bytes?
  FastAPI's ``UploadFile`` wraps Starlette's implementation which spools
  large files to disk automatically (>1MB), preventing memory exhaustion
  on huge uploads.  For our use case (<50MB), in-memory is fine but we
  still get the nice API.
"""

from fastapi import APIRouter, Depends, HTTPException, UploadFile, status

from app.api.dependencies import get_log_store
from app.config import settings
from app.core.models import UploadResponse
from app.services.log_service import LogStore

router = APIRouter(tags=["Upload"])

# Allowed file extensions
_ALLOWED_EXTENSIONS = {".log", ".txt", ".csv"}


def _validate_extension(filename: str | None) -> str:
    """Validate and return the filename, or raise 400."""
    if not filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename is required.",
        )

    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in _ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Invalid file type '{ext}'. "
                f"Allowed: {', '.join(sorted(_ALLOWED_EXTENSIONS))}"
            ),
        )
    return filename


@router.post(
    "/upload",
    response_model=UploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a log file for analysis",
    responses={
        400: {"description": "Invalid file type or encoding"},
        413: {"description": "File too large"},
    },
)
async def upload_log_file(
    file: UploadFile,
    store: LogStore = Depends(get_log_store),
) -> UploadResponse:
    """
    Upload an Apache Combined Log Format file for security analysis.

    Returns a ``file_id`` that can be used to query dashboard endpoints.
    """
    # 1. Validate extension
    filename = _validate_extension(file.filename)

    # 2. Read content
    raw_bytes = await file.read()

    # 3. Validate size
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum size of {settings.max_upload_size_mb}MB.",
        )

    # 4. Decode as UTF-8
    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be UTF-8 encoded text.",
        )

    # 5. Reject empty files
    if not content.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File is empty.",
        )

    # 6. Process and store
    upload_response = store.process_and_store(filename, content)

    return upload_response
