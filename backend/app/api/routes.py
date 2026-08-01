# ============================================
# MalRes - API Routes
# FastAPI endpoint definitions
# ============================================

import json
import asyncio
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, UploadFile, File, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
import io

from backend.app.database import get_db
from backend.app.models import Analysis, AnalysisStatus, AnalysisSummary, AnalysisDetail, AnalysisListResponse
from backend.app.config import settings
from backend.app.utils.file_utils import save_upload_file
from backend.app.utils.security import sanitize_filename, validate_file_size, check_dangerous_file
from backend.app.utils.logging_config import get_logger
from backend.app.analyzers.analysis_engine import analysis_engine
from backend.app.integrations.virustotal import vt_client
from backend.app.reporting.json_report import generate_json_report
from backend.app.reporting.pdf_report import generate_pdf_report
from backend.app.api.websocket import ws_manager

logger = get_logger("api")

router = APIRouter(prefix="/api", tags=["analysis"])


# ============================================
# File Upload & Analysis
# ============================================

@router.post("/analyze", response_class=JSONResponse)
async def upload_and_analyze(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db)
):
    """
    Upload a file for malware analysis.
    
    The file is saved temporarily, analyzed by all modules,
    and the results are stored in the database.
    File is auto-deleted after analysis for security.
    
    Returns the analysis ID for tracking progress via WebSocket.
    """
    # --- Validate filename ---
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")
    
    original_filename = sanitize_filename(file.filename)
    logger.info("Upload received: %s", original_filename)

    # --- Read file content ---
    try:
        file_content = await file.read()
    except Exception as e:
        logger.error("Failed to read uploaded file: %s", str(e))
        raise HTTPException(status_code=400, detail="Failed to read file")

    # --- Validate file size ---
    if not validate_file_size(len(file_content), settings.max_file_size_bytes):
        raise HTTPException(
            status_code=413,
            detail=f"File too large. Maximum size: {settings.MAX_FILE_SIZE_MB}MB"
        )

    if len(file_content) == 0:
        raise HTTPException(status_code=400, detail="Empty file")

    # --- Check for dangerous file warning ---
    danger_warning = check_dangerous_file(file_content)

    # --- Save file to disk ---
    try:
        file_path, uuid_name = await save_upload_file(
            file_content, original_filename, settings.UPLOAD_DIR
        )
    except Exception as e:
        logger.error("Failed to save file: %s", str(e))
        raise HTTPException(status_code=500, detail="Failed to save file")

    # --- Create database record ---
    try:
        analysis = Analysis(
            filename=original_filename,
            file_size=len(file_content),
            status=AnalysisStatus.PENDING.value,
        )
        db.add(analysis)
        await db.commit()
        await db.refresh(analysis)
        analysis_id = analysis.id
    except Exception as e:
        logger.error("Database error: %s", str(e))
        raise HTTPException(status_code=500, detail="Database error")

    # --- Start analysis in background ---
    asyncio.create_task(
        _run_analysis_task(analysis_id, file_path, original_filename)
    )

    return JSONResponse(
        status_code=202,
        content={
            "message": "Analysis started",
            "analysis_id": analysis_id,
            "filename": original_filename,
            "file_size": len(file_content),
            "status": "pending",
            "warning": danger_warning,
            "websocket_url": f"/ws/analysis/{analysis_id}",
        }
    )


async def _run_analysis_task(analysis_id: int, file_path: str, filename: str):
    """
    Background task that runs the analysis pipeline.
    Updates the database and sends WebSocket progress.
    """
    from backend.app.database import async_session

    async with async_session() as db:
        try:
            # Update status to RUNNING
            analysis = await db.get(Analysis, analysis_id)
            if analysis:
                analysis.status = AnalysisStatus.RUNNING.value
                await db.commit()

            # Progress callback for WebSocket
            async def progress_callback(step, status, message, percent):
                await ws_manager.send_progress(analysis_id, step, status, message, percent)

            # Run analysis
            results = await analysis_engine.run_analysis(
                file_path=file_path,
                original_filename=filename,
                progress_callback=progress_callback
            )

            # VirusTotal lookup (if configured)
            hash_data = results.get("analysis_results", {}).get("hash_calculator", {})
            if hash_data.get("success") and vt_client.enabled:
                sha256 = hash_data.get("data", {}).get("sha256")
                if sha256:
                    vt_result = await vt_client.lookup_hash(sha256)
                    results["virustotal"] = vt_result

            # Update database with results
            analysis = await db.get(Analysis, analysis_id)
            if analysis:
                analysis.status = AnalysisStatus.COMPLETED.value
                analysis.completed_at = datetime.utcnow()
                analysis.risk_score = results.get("risk_score", 0)
                analysis.results_json = json.dumps(results, default=str)

                # Store hash values
                hashes = hash_data.get("data", {})
                analysis.md5 = hashes.get("md5")
                analysis.sha1 = hashes.get("sha1")
                analysis.sha256 = hashes.get("sha256")

                # Store file type
                file_id = results.get("analysis_results", {}).get("file_identifier", {})
                if file_id.get("success"):
                    analysis.file_type = file_id.get("data", {}).get("file_type", "Unknown")

                await db.commit()

            # Send completion notification
            await ws_manager.send_complete(analysis_id, results)

            logger.info("Analysis #%d completed successfully", analysis_id)

        except Exception as e:
            logger.error("Analysis #%d failed: %s", analysis_id, str(e), exc_info=True)

            analysis = await db.get(Analysis, analysis_id)
            if analysis:
                analysis.status = AnalysisStatus.FAILED.value
                analysis.error_message = str(e)
                analysis.completed_at = datetime.utcnow()
                await db.commit()

            await ws_manager.send_progress(
                analysis_id, "error", "failed", str(e), 0
            )


# ============================================
# Analysis Results
# ============================================

@router.get("/analysis/{analysis_id}")
async def get_analysis(analysis_id: int, db: AsyncSession = Depends(get_db)):
    """Get full analysis results by ID."""
    analysis = await db.get(Analysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    results = None
    if analysis.results_json:
        try:
            results = json.loads(analysis.results_json)
        except json.JSONDecodeError:
            results = None

    return {
        "id": analysis.id,
        "filename": analysis.filename,
        "file_size": analysis.file_size,
        "file_type": analysis.file_type,
        "md5": analysis.md5,
        "sha1": analysis.sha1,
        "sha256": analysis.sha256,
        "status": analysis.status,
        "risk_score": analysis.risk_score,
        "results": results,
        "error_message": analysis.error_message,
        "created_at": analysis.created_at.isoformat() if analysis.created_at else None,
        "completed_at": analysis.completed_at.isoformat() if analysis.completed_at else None,
    }


@router.get("/analyses")
async def list_analyses(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db)
):
    """List all analyses with pagination."""
    # Count total
    total_query = select(func.count(Analysis.id))
    total_result = await db.execute(total_query)
    total = total_result.scalar() or 0

    # Fetch page
    offset = (page - 1) * per_page
    query = (
        select(Analysis)
        .order_by(desc(Analysis.created_at))
        .offset(offset)
        .limit(per_page)
    )
    result = await db.execute(query)
    analyses = result.scalars().all()

    return {
        "total": total,
        "page": page,
        "per_page": per_page,
        "analyses": [
            {
                "id": a.id,
                "filename": a.filename,
                "file_size": a.file_size,
                "file_type": a.file_type,
                "sha256": a.sha256,
                "status": a.status,
                "risk_score": a.risk_score,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "completed_at": a.completed_at.isoformat() if a.completed_at else None,
            }
            for a in analyses
        ]
    }


@router.delete("/analysis/{analysis_id}")
async def delete_analysis(analysis_id: int, db: AsyncSession = Depends(get_db)):
    """Delete an analysis record."""
    analysis = await db.get(Analysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    await db.delete(analysis)
    await db.commit()

    return {"message": f"Analysis #{analysis_id} deleted"}


# ============================================
# Report Export
# ============================================

@router.get("/analysis/{analysis_id}/report/json")
async def export_json_report(analysis_id: int, db: AsyncSession = Depends(get_db)):
    """Export analysis results as a JSON report file."""
    analysis = await db.get(Analysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    if analysis.status != AnalysisStatus.COMPLETED.value:
        raise HTTPException(status_code=400, detail="Analysis not yet completed")

    results = json.loads(analysis.results_json) if analysis.results_json else {}
    report_json = generate_json_report(results)

    return StreamingResponse(
        io.BytesIO(report_json.encode("utf-8")),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="malres_report_{analysis_id}.json"'
        }
    )


@router.get("/analysis/{analysis_id}/report/pdf")
async def export_pdf_report(analysis_id: int, db: AsyncSession = Depends(get_db)):
    """Export analysis results as a PDF report file."""
    analysis = await db.get(Analysis, analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    if analysis.status != AnalysisStatus.COMPLETED.value:
        raise HTTPException(status_code=400, detail="Analysis not yet completed")

    results = json.loads(analysis.results_json) if analysis.results_json else {}
    
    try:
        pdf_bytes = generate_pdf_report(results)
    except Exception as e:
        logger.error("PDF generation failed: %s", str(e))
        raise HTTPException(status_code=500, detail="PDF generation failed")

    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="malres_report_{analysis_id}.pdf"'
        }
    )


# ============================================
# Health Check
# ============================================

@router.get("/health")
async def health_check(db: AsyncSession = Depends(get_db)):
    """API health check endpoint."""
    total_query = select(func.count(Analysis.id))
    total_result = await db.execute(total_query)
    total = total_result.scalar() or 0

    return {
        "status": "healthy",
        "version": settings.APP_VERSION,
        "total_analyses": total,
        "vt_enabled": vt_client.enabled,
        "max_file_size_mb": settings.MAX_FILE_SIZE_MB,
        "ws_connections": ws_manager.get_active_connections_count(),
    }


# ============================================
# WebSocket Endpoint
# ============================================

@router.websocket("/ws/analysis/{analysis_id}")
async def websocket_endpoint(websocket: WebSocket, analysis_id: int):
    """WebSocket endpoint for real-time analysis progress updates."""
    await ws_manager.connect(websocket, analysis_id)
    try:
        while True:
            # Keep connection alive, wait for client messages
            data = await websocket.receive_text()
            # Client can send "ping" to keep alive
            if data == "ping":
                await websocket.send_text('{"type": "pong"}')
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket, analysis_id)
    except Exception:
        await ws_manager.disconnect(websocket, analysis_id)
