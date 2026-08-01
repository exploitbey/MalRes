# ============================================
# MalRes - VirusTotal Integration
# Hash-based malware lookup via VirusTotal API v3
# ============================================

import asyncio
from typing import Dict, Any, Optional

import httpx

from backend.app.config import settings
from backend.app.utils.logging_config import get_logger

logger = get_logger("virustotal")


class VirusTotalClient:
    """
    VirusTotal API v3 client for hash-based file lookups.
    
    IMPORTANT: This only queries by hash. No files are uploaded to VT.
    Free tier API: 4 requests/minute, 500 requests/day.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"
    TIMEOUT = 30  # seconds

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.VT_API_KEY
        self.enabled = bool(self.api_key)

        if not self.enabled:
            logger.info("VirusTotal API key not configured. VT lookups disabled.")

    async def lookup_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query VirusTotal for a file hash (MD5, SHA1, or SHA256).
        
        Args:
            file_hash: Hash of the file to look up
            
        Returns:
            {
                "found": true/false,
                "detection_ratio": "45/72",
                "detections": 45,
                "total_engines": 72,
                "scan_date": "2024-01-15",
                "permalink": "https://...",
                "engine_results": [...],
                "community_score": 5,
                "tags": [...]
            }
        """
        if not self.enabled:
            return {
                "found": False,
                "error": "VirusTotal API key not configured",
                "enabled": False,
            }

        url = f"{self.BASE_URL}/files/{file_hash}"
        headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=self.TIMEOUT) as client:
                response = await client.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                return self._parse_response(data, file_hash)
            
            elif response.status_code == 404:
                logger.info("Hash not found on VirusTotal: %s", file_hash)
                return {
                    "found": False,
                    "enabled": True,
                    "message": "File not found in VirusTotal database",
                }
            
            elif response.status_code == 429:
                logger.warning("VirusTotal rate limit exceeded")
                return {
                    "found": False,
                    "enabled": True,
                    "error": "API rate limit exceeded. Free tier: 4 requests/minute.",
                }
            
            elif response.status_code == 401:
                logger.error("Invalid VirusTotal API key")
                return {
                    "found": False,
                    "enabled": True,
                    "error": "Invalid API key",
                }
            
            else:
                logger.error("VT API error: %d - %s", response.status_code, response.text[:200])
                return {
                    "found": False,
                    "enabled": True,
                    "error": f"API error: HTTP {response.status_code}",
                }

        except httpx.TimeoutException:
            logger.error("VirusTotal request timed out")
            return {"found": False, "enabled": True, "error": "Request timed out"}
        except httpx.ConnectError:
            logger.error("Could not connect to VirusTotal API")
            return {"found": False, "enabled": True, "error": "Connection failed"}
        except Exception as e:
            logger.error("VirusTotal lookup failed: %s", str(e))
            return {"found": False, "enabled": True, "error": str(e)}

    def _parse_response(self, data: Dict, file_hash: str) -> Dict[str, Any]:
        """Parse VirusTotal API v3 response into clean format."""
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + undetected + stats.get("harmless", 0) + stats.get("timeout", 0)

        # Get individual engine results (top detections only)
        engine_results = []
        analysis_results = attributes.get("last_analysis_results", {})
        
        for engine_name, result in analysis_results.items():
            if result.get("category") == "malicious":
                engine_results.append({
                    "engine": engine_name,
                    "result": result.get("result", "Unknown"),
                    "category": result.get("category"),
                })

        # Sort by engine name for consistency
        engine_results.sort(key=lambda x: x["engine"])

        result = {
            "found": True,
            "enabled": True,
            "detection_ratio": f"{malicious}/{total}",
            "detections": malicious,
            "suspicious": suspicious,
            "total_engines": total,
            "detection_percentage": round(malicious / max(total, 1) * 100, 1),
            "scan_date": attributes.get("last_analysis_date"),
            "first_seen": attributes.get("first_submission_date"),
            "community_score": attributes.get("reputation", 0),
            "tags": attributes.get("tags", []),
            "type_description": attributes.get("type_description", ""),
            "file_names": attributes.get("names", [])[:10],
            "permalink": f"https://www.virustotal.com/gui/file/{file_hash}",
            "engine_detections": engine_results[:30],  # Top 30 detections
            "stats": stats,
        }

        logger.info(
            "VT result: %s - %d/%d detections (%.1f%%)",
            file_hash[:16], malicious, total,
            result["detection_percentage"]
        )

        return result


# Global client instance
vt_client = VirusTotalClient()
