# ============================================
# MalRes - Base Analyzer
# Abstract base class for all analysis modules
# ============================================

import time
from abc import ABC, abstractmethod
from typing import Dict, Any

from backend.app.utils.logging_config import get_logger


class BaseAnalyzer(ABC):
    """
    Abstract base class that all analyzers must inherit from.
    Provides a consistent interface and built-in timing/error handling.
    
    Usage:
        class MyAnalyzer(BaseAnalyzer):
            name = "my_analyzer"
            description = "Does something useful"
            
            async def analyze(self, file_path: str) -> Dict[str, Any]:
                return {"result": "data"}
    """

    # Subclasses must define these
    name: str = "base"
    description: str = "Base analyzer"

    def __init__(self):
        self.logger = get_logger(f"analyzer.{self.name}")

    async def run(self, file_path: str) -> Dict[str, Any]:
        """
        Execute the analyzer with timing and error handling.
        This is the public method that the engine calls.
        
        Args:
            file_path: Absolute path to the file to analyze
            
        Returns:
            Dict with 'success', 'data', 'duration_seconds', and optionally 'error'
        """
        start_time = time.time()
        self.logger.info("Starting %s analysis...", self.name)

        try:
            result = await self.analyze(file_path)
            duration = round(time.time() - start_time, 3)

            self.logger.info(
                "%s analysis completed in %.3f seconds",
                self.name, duration
            )

            return {
                "analyzer": self.name,
                "success": True,
                "data": result,
                "duration_seconds": duration
            }

        except Exception as e:
            duration = round(time.time() - start_time, 3)
            self.logger.error(
                "%s analysis FAILED after %.3f seconds: %s",
                self.name, duration, str(e),
                exc_info=True
            )

            return {
                "analyzer": self.name,
                "success": False,
                "data": None,
                "error": str(e),
                "duration_seconds": duration
            }

    @abstractmethod
    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Perform the actual analysis. Subclasses implement this.
        
        Args:
            file_path: Absolute path to the file to analyze
            
        Returns:
            Dictionary containing analysis results
        """
        raise NotImplementedError
