# ============================================
# MalRes - Logging Configuration
# Structured logging with file rotation and console output
# ============================================

import logging
import logging.handlers
import sys
from pathlib import Path
from datetime import datetime


def setup_logging(log_level: str = "INFO", log_dir: str = "./logs") -> logging.Logger:
    """
    Configure application-wide logging with both console and file handlers.
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir: Directory for log files
        
    Returns:
        Configured root logger for MalRes
    """
    # Ensure log directory exists
    Path(log_dir).mkdir(parents=True, exist_ok=True)

    # Create the main logger
    logger = logging.getLogger("malres")
    logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    # Prevent duplicate handlers on re-initialization
    if logger.handlers:
        logger.handlers.clear()

    # --- Log Format ---
    console_format = logging.Formatter(
        fmt="%(asctime)s │ %(levelname)-8s │ %(name)-20s │ %(message)s",
        datefmt="%H:%M:%S"
    )
    file_format = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)-25s | %(funcName)-20s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # --- Console Handler (colored output) ---
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    console_handler.setFormatter(console_format)
    logger.addHandler(console_handler)

    # --- File Handler (rotating, max 10MB per file, keep 5 backups) ---
    log_file = Path(log_dir) / f"malres_{datetime.now().strftime('%Y%m%d')}.log"
    file_handler = logging.handlers.RotatingFileHandler(
        filename=str(log_file),
        maxBytes=10 * 1024 * 1024,  # 10 MB
        backupCount=5,
        encoding="utf-8"
    )
    file_handler.setLevel(logging.DEBUG)  # File always captures everything
    file_handler.setFormatter(file_format)
    logger.addHandler(file_handler)

    # --- Security Event Log (separate file for audit trail) ---
    security_log = Path(log_dir) / "security.log"
    security_handler = logging.handlers.RotatingFileHandler(
        filename=str(security_log),
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8"
    )
    security_handler.setLevel(logging.WARNING)
    security_handler.setFormatter(file_format)

    security_logger = logging.getLogger("malres.security")
    security_logger.addHandler(security_handler)

    logger.info("=" * 60)
    logger.info("MalRes Logging initialized | Level: %s", log_level)
    logger.info("Log file: %s", log_file)
    logger.info("=" * 60)

    return logger


def get_logger(name: str) -> logging.Logger:
    """
    Get a child logger for a specific module.
    
    Usage:
        from backend.app.utils.logging_config import get_logger
        logger = get_logger(__name__)
        logger.info("Analysis started")
    """
    return logging.getLogger(f"malres.{name}")
