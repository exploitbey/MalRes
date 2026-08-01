# ============================================
# MalRes - JSON Report Generator
# Structured JSON export of analysis results
# ============================================

import json
from datetime import datetime
from typing import Dict, Any

from backend.app.config import settings
from backend.app.utils.logging_config import get_logger

logger = get_logger("report.json")


def generate_json_report(analysis_results: Dict[str, Any]) -> str:
    """
    Generate a clean, structured JSON report from analysis results.
    
    Args:
        analysis_results: Complete analysis results dictionary
        
    Returns:
        JSON string with formatted report
    """
    report = {
        "report_metadata": {
            "tool": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "report_format_version": "1.0",
        },
        "file_info": analysis_results.get("file_info", {}),
        "risk_assessment": {
            "score": analysis_results.get("risk_score", 0),
            "level": analysis_results.get("risk_level", "UNKNOWN"),
            "max_score": 10.0,
        },
        "warnings": analysis_results.get("warnings", []),
        "analysis_duration_seconds": analysis_results.get("analysis_duration_seconds", 0),
        "results": {},
    }

    # Add each analyzer's results
    analysis_data = analysis_results.get("analysis_results", {})
    for analyzer_name, result in analysis_data.items():
        if result.get("success") and result.get("data"):
            # Convert sets to lists for JSON serialization
            clean_data = _make_json_serializable(result["data"])
            report["results"][analyzer_name] = {
                "data": clean_data,
                "duration_seconds": result.get("duration_seconds", 0),
            }
        elif not result.get("success"):
            report["results"][analyzer_name] = {
                "error": result.get("error", "Unknown error"),
                "duration_seconds": result.get("duration_seconds", 0),
            }

    # Add VirusTotal results if present
    vt_data = analysis_results.get("virustotal")
    if vt_data:
        report["results"]["virustotal"] = vt_data

    return json.dumps(report, indent=2, ensure_ascii=False, default=str)


def _make_json_serializable(obj):
    """Recursively convert non-serializable types (sets, bytes, etc.)."""
    if isinstance(obj, dict):
        return {k: _make_json_serializable(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_make_json_serializable(item) for item in obj]
    elif isinstance(obj, set):
        return list(obj)
    elif isinstance(obj, bytes):
        return obj.hex()
    elif isinstance(obj, datetime):
        return obj.isoformat()
    return obj
