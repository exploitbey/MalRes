# ============================================
# MalRes - Database Configuration
# Async SQLite with SQLAlchemy
# ============================================

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from backend.app.config import settings
from backend.app.utils.logging_config import get_logger

logger = get_logger("database")


class Base(DeclarativeBase):
    """SQLAlchemy declarative base for all models."""
    pass


# Async engine - SQLite with aiosqlite driver
engine = create_async_engine(
    settings.database_url,
    echo=settings.DEBUG,
    connect_args={"check_same_thread": False}  # Required for SQLite
)

# Async session factory
async_session = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False
)


async def init_db() -> None:
    """
    Initialize database: create all tables if they don't exist.
    Called during application startup.
    """
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        logger.info("Database initialized successfully at: %s", settings.DB_PATH)
    except Exception as e:
        logger.error("Failed to initialize database: %s", str(e))
        raise


async def get_db() -> AsyncSession:
    """
    Dependency injection for FastAPI routes.
    Provides an async database session that auto-closes.
    
    Usage:
        @router.get("/example")
        async def example(db: AsyncSession = Depends(get_db)):
            ...
    """
    async with async_session() as session:
        try:
            yield session
        finally:
            await session.close()
