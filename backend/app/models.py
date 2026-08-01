# ============================================
# MalRes - Data Models
# SQLAlchemy ORM models + Pydantic schemas
# ============================================

from datetime import datetime
from typing import Optional, Dict, Any, List
from enum import Enum

from sqlalchemy import String, Integer, DateTime, Text, Float
from sqlalchemy.orm import Mapped, mapped_column
from pydantic import BaseModel, Field

from backend.app.database import Base


# =============================================
# Enums
# =============================================

class AnalysisStatus(str, Enum):
    """Possible states for an analysis job."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class FileType(str, Enum):
    """Recognized file types for analysis."""
    PE = "PE"              # Windows Portable Executable
    ELF = "ELF"            # Linux Executable
    MACHO = "Mach-O"       # macOS Executable
    PDF = "PDF"
    OFFICE = "Office"      # MS Office documents
    SCRIPT = "Script"      # Python, PowerShell, Batch, etc.
    ARCHIVE = "Archive"    # ZIP, RAR, 7z, etc.
    UNKNOWN = "Unknown"


# =============================================
# SQLAlchemy ORM Model
# =============================================

class Analysis(Base):
    """
    Database model for storing analysis results.
    Each row represents one file analysis job.
    """
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    
    # File metadata
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    file_type: Mapped[str] = mapped_column(String(50), default=FileType.UNKNOWN.value)
    
    # Hashes
    md5: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    sha1: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    
    # Analysis state
    status: Mapped[str] = mapped_column(
        String(20), 
        default=AnalysisStatus.PENDING.value,
        nullable=False
    )
    
    # Risk assessment (0.0 - 10.0)
    risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    
    # Full results stored as JSON text
    results_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    # Error message if analysis failed
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:
        return f"<Analysis(id={self.id}, file='{self.filename}', status='{self.status}')>"


# =============================================
# Pydantic Schemas (API Request/Response)
# =============================================

class AnalysisProgress(BaseModel):
    """WebSocket message for real-time analysis progress."""
    analysis_id: int
    step: str
    status: str  # "running", "completed", "failed"
    message: str
    progress_percent: int = Field(ge=0, le=100)


class AnalysisSummary(BaseModel):
    """Compact analysis info for list views."""
    id: int
    filename: str
    file_size: int
    file_type: str
    sha256: Optional[str] = None
    status: str
    risk_score: Optional[float] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class AnalysisDetail(BaseModel):
    """Full analysis result with all findings."""
    id: int
    filename: str
    file_size: int
    file_type: str
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    status: str
    risk_score: Optional[float] = None
    results: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class AnalysisListResponse(BaseModel):
    """Paginated list of analyses."""
    total: int
    page: int
    per_page: int
    analyses: List[AnalysisSummary]


class HealthResponse(BaseModel):
    """Health check response."""
    status: str = "healthy"
    version: str
    uptime_seconds: float
    total_analyses: int
