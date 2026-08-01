# ============================================
# MalRes - FastAPI Application Entry Point
# Main application factory and startup/shutdown hooks
# ============================================

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, FileResponse

from backend.app.config import settings
from backend.app.database import init_db
from backend.app.api.routes import router as api_router
from backend.app.utils.logging_config import setup_logging, get_logger
from backend.app.utils.file_utils import cleanup_upload_dir

import os

# ============================================
# Application Startup / Shutdown
# ============================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.
    Runs setup on startup, cleanup on shutdown.
    """
    # --- STARTUP ---
    # Initialize logging
    setup_logging(log_level=settings.LOG_LEVEL, log_dir=settings.LOG_DIR)
    logger = get_logger("main")

    logger.info("=" * 60)
    logger.info("  🔬 MalRes - Malware Research System v%s", settings.APP_VERSION)
    logger.info("=" * 60)

    # Create required directories
    settings.ensure_directories()
    logger.info("Directories initialized")

    # Initialize database
    await init_db()

    # Cleanup old uploaded files on startup
    cleanup_upload_dir(settings.UPLOAD_DIR, max_age_hours=24)

    # Store startup time for health check
    app.state.start_time = time.time()

    logger.info("Server starting on http://%s:%d", settings.HOST, settings.PORT)
    logger.info("Frontend: http://localhost:%d", settings.PORT)
    logger.info("API Docs: http://localhost:%d/docs", settings.PORT)
    logger.info("=" * 60)

    yield

    # --- SHUTDOWN ---
    logger.info("MalRes shutting down...")


# ============================================
# FastAPI Application
# ============================================

app = FastAPI(
    title=settings.APP_NAME,
    description=settings.APP_DESCRIPTION,
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ============================================
# Middleware
# ============================================

# CORS - Allow frontend to communicate with API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, restrict to specific origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Add security headers to all responses."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.middleware("http")
async def request_size_limit(request: Request, call_next):
    """Limit request body size to prevent abuse."""
    # Only apply to file upload endpoints
    if request.url.path == "/api/analyze" and request.method == "POST":
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > settings.max_file_size_bytes + 1024 * 1024:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request too large. Maximum: {settings.MAX_FILE_SIZE_MB}MB"}
            )
    return await call_next(request)


# ============================================
# API Routes
# ============================================

app.include_router(api_router)


# ============================================
# Static Files (Frontend)
# ============================================

# Determine frontend path relative to this file
_current_dir = os.path.dirname(os.path.abspath(__file__))
_frontend_dir = os.path.join(os.path.dirname(os.path.dirname(_current_dir)), "frontend")

if os.path.exists(_frontend_dir):
    app.mount("/static", StaticFiles(directory=_frontend_dir), name="static")


@app.get("/")
async def serve_frontend():
    """Serve the frontend index.html."""
    index_path = os.path.join(_frontend_dir, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return JSONResponse(
        content={
            "message": "MalRes API is running",
            "docs": "/docs",
            "version": settings.APP_VERSION,
        }
    )


# ============================================
# Global Exception Handler
# ============================================

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch-all exception handler for unhandled errors."""
    logger = get_logger("main")
    logger.error(
        "Unhandled exception on %s %s: %s",
        request.method, request.url.path, str(exc),
        exc_info=True
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "error_type": type(exc).__name__,
        }
    )
