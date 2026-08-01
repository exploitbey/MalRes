# ============================================
# MalRes - Entropy Analyzer
# Shannon entropy calculation for packing/encryption detection
# ============================================

import math
from collections import Counter
from typing import Dict, Any, List

from backend.app.analyzers.base import BaseAnalyzer


class EntropyAnalyzer(BaseAnalyzer):
    """
    Calculate Shannon entropy for files and individual sections.
    High entropy (>7.0) typically indicates packed, encrypted, or compressed data.
    Low entropy (<1.0) indicates sparse or repetitive data.
    """

    name = "entropy_analyzer"
    description = "Calculate entropy to detect packing/encryption"

    # Block size for entropy histogram (256 bytes)
    BLOCK_SIZE = 256

    # Entropy thresholds
    THRESHOLD_PACKED = 7.0
    THRESHOLD_HIGH = 6.0
    THRESHOLD_NORMAL = 4.0

    async def analyze(self, file_path: str) -> Dict[str, Any]:
        """
        Calculate file-wide and block-level entropy.
        
        Returns:
            {
                "overall_entropy": 6.5,
                "entropy_classification": "high",
                "is_likely_packed": false,
                "block_entropy": [5.2, 6.1, 7.8, ...],
                "histogram": {...},
                "high_entropy_regions": [...]
            }
        """
        with open(file_path, "rb") as f:
            data = f.read()

        if not data:
            return {
                "overall_entropy": 0.0,
                "entropy_classification": "empty",
                "is_likely_packed": False,
            }

        # Overall file entropy
        overall = self._shannon_entropy(data)

        # Block-level entropy (for visualization)
        block_entropies = self._block_entropy(data)

        # Find high entropy regions
        high_regions = self._find_high_entropy_regions(block_entropies)

        # Byte frequency distribution (for histogram visualization)
        byte_distribution = self._byte_distribution(data)

        # Classification
        classification = self._classify(overall)
        is_likely_packed = overall >= self.THRESHOLD_PACKED

        # Calculate percentage of high entropy blocks
        if block_entropies:
            high_pct = sum(1 for e in block_entropies if e > self.THRESHOLD_PACKED) / len(block_entropies) * 100
        else:
            high_pct = 0

        result = {
            "overall_entropy": round(overall, 4),
            "entropy_classification": classification,
            "is_likely_packed": is_likely_packed,
            "block_count": len(block_entropies),
            "block_entropy_summary": {
                "min": round(min(block_entropies), 4) if block_entropies else 0,
                "max": round(max(block_entropies), 4) if block_entropies else 0,
                "avg": round(sum(block_entropies) / len(block_entropies), 4) if block_entropies else 0,
                "high_entropy_percentage": round(high_pct, 1),
            },
            "high_entropy_regions": high_regions,
            "byte_distribution": byte_distribution,
            # Downsample block entropies for chart visualization (max 256 points)
            "block_entropies_chart": self._downsample(block_entropies, 256),
        }

        self.logger.info(
            "Entropy: %.4f (%s) | Packed: %s | High blocks: %.1f%%",
            overall, classification, is_likely_packed, high_pct
        )

        return result

    def _shannon_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of a byte sequence.
        
        Formula: H(X) = -Σ p(x) * log2(p(x))
        Range: 0.0 (uniform) to 8.0 (maximum randomness)
        """
        if not data:
            return 0.0

        length = len(data)
        freq = Counter(data)
        entropy = 0.0

        for count in freq.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _block_entropy(self, data: bytes) -> List[float]:
        """
        Calculate entropy for each block of BLOCK_SIZE bytes.
        Used for entropy visualization and packed region detection.
        """
        entropies = []
        for i in range(0, len(data), self.BLOCK_SIZE):
            block = data[i:i + self.BLOCK_SIZE]
            if len(block) >= self.BLOCK_SIZE // 2:  # Skip tiny trailing blocks
                entropies.append(round(self._shannon_entropy(block), 4))
        return entropies

    def _find_high_entropy_regions(self, block_entropies: List[float]) -> List[Dict[str, Any]]:
        """
        Identify contiguous regions of high entropy.
        These are likely packed/encrypted sections.
        """
        regions = []
        in_region = False
        start = 0

        for i, entropy in enumerate(block_entropies):
            if entropy >= self.THRESHOLD_PACKED:
                if not in_region:
                    start = i
                    in_region = True
            else:
                if in_region:
                    regions.append({
                        "start_block": start,
                        "end_block": i - 1,
                        "offset_start": start * self.BLOCK_SIZE,
                        "offset_end": i * self.BLOCK_SIZE,
                        "avg_entropy": round(
                            sum(block_entropies[start:i]) / (i - start), 4
                        ),
                        "block_count": i - start,
                    })
                    in_region = False

        # Handle region that extends to end of file
        if in_region:
            end = len(block_entropies)
            regions.append({
                "start_block": start,
                "end_block": end - 1,
                "offset_start": start * self.BLOCK_SIZE,
                "offset_end": end * self.BLOCK_SIZE,
                "avg_entropy": round(
                    sum(block_entropies[start:end]) / (end - start), 4
                ),
                "block_count": end - start,
            })

        return regions[:20]  # Limit output

    def _byte_distribution(self, data: bytes) -> Dict[str, Any]:
        """
        Calculate byte value frequency distribution.
        Useful for visualization and detecting patterns.
        """
        freq = Counter(data)
        total = len(data)

        # Top 10 most common bytes
        top_bytes = [
            {"byte": hex(byte), "count": count, "percentage": round(count/total*100, 2)}
            for byte, count in freq.most_common(10)
        ]

        # Calculate chi-squared statistic (uniformity test)
        expected = total / 256
        chi_squared = sum((freq.get(i, 0) - expected) ** 2 / expected for i in range(256))

        return {
            "unique_bytes": len(freq),
            "top_bytes": top_bytes,
            "chi_squared": round(chi_squared, 2),
            "is_uniform": chi_squared < 300,  # Rough threshold
        }

    def _classify(self, entropy: float) -> str:
        """Classify entropy level with human-readable description."""
        if entropy < 1.0:
            return "very_low (repetitive/sparse data)"
        elif entropy < self.THRESHOLD_NORMAL:
            return "low (plain text or simple data)"
        elif entropy < self.THRESHOLD_HIGH:
            return "normal (typical executable)"
        elif entropy < self.THRESHOLD_PACKED:
            return "high (compressed or obfuscated)"
        else:
            return "very_high (likely packed/encrypted)"

    def _downsample(self, data: List[float], max_points: int) -> List[float]:
        """Downsample data for chart visualization."""
        if len(data) <= max_points:
            return data

        step = len(data) / max_points
        return [
            round(data[int(i * step)], 4)
            for i in range(max_points)
            if int(i * step) < len(data)
        ]
