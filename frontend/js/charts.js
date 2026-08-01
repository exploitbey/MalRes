/* ============================================
   MalRes - Canvas Charts
   Vanilla JS chart rendering for entropy visualization
   ============================================ */

/**
 * Draw an entropy bar chart on a canvas element.
 * Shows block-level entropy with color coding.
 * 
 * @param {string} canvasId - ID of the canvas element
 * @param {number[]} data - Array of entropy values (0-8)
 * @param {string} title - Chart title
 */
function drawEntropyChart(canvasId, data, title = "Block Entropy Distribution") {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !data || data.length === 0) return;

    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;

    // Set canvas size accounting for device pixel ratio
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    ctx.scale(dpr, dpr);

    const width = rect.width;
    const height = rect.height;
    const padding = { top: 35, right: 20, bottom: 30, left: 45 };
    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;

    // Clear canvas
    ctx.clearRect(0, 0, width, height);

    // Background
    ctx.fillStyle = "rgba(0, 0, 0, 0.2)";
    ctx.fillRect(0, 0, width, height);

    // Title
    ctx.fillStyle = "#f1f5f9";
    ctx.font = "600 13px Inter, sans-serif";
    ctx.textAlign = "left";
    ctx.fillText(title, padding.left, 20);

    // Draw grid lines
    ctx.strokeStyle = "rgba(148, 163, 184, 0.1)";
    ctx.lineWidth = 1;

    const yLabels = [0, 2, 4, 6, 8];
    ctx.font = "11px 'JetBrains Mono', monospace";
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "right";

    for (const val of yLabels) {
        const y = padding.top + chartHeight - (val / 8) * chartHeight;
        ctx.beginPath();
        ctx.moveTo(padding.left, y);
        ctx.lineTo(width - padding.right, y);
        ctx.stroke();
        ctx.fillText(val.toString(), padding.left - 8, y + 4);
    }

    // Draw threshold line at 7.0 (packed indicator)
    const thresholdY = padding.top + chartHeight - (7.0 / 8) * chartHeight;
    ctx.strokeStyle = "rgba(239, 68, 68, 0.4)";
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(padding.left, thresholdY);
    ctx.lineTo(width - padding.right, thresholdY);
    ctx.stroke();
    ctx.setLineDash([]);

    // Label threshold
    ctx.fillStyle = "rgba(239, 68, 68, 0.6)";
    ctx.font = "10px 'JetBrains Mono', monospace";
    ctx.textAlign = "right";
    ctx.fillText("packed →", width - padding.right - 4, thresholdY - 4);

    // Draw bars
    const barWidth = Math.max(1, chartWidth / data.length);

    for (let i = 0; i < data.length; i++) {
        const val = data[i];
        const barHeight = (val / 8) * chartHeight;
        const x = padding.left + (i / data.length) * chartWidth;
        const y = padding.top + chartHeight - barHeight;

        // Color based on entropy value
        if (val >= 7.0) {
            ctx.fillStyle = "rgba(239, 68, 68, 0.8)"; // Red - packed
        } else if (val >= 6.0) {
            ctx.fillStyle = "rgba(245, 158, 11, 0.8)"; // Orange - high
        } else if (val >= 4.0) {
            ctx.fillStyle = "rgba(6, 214, 160, 0.8)";  // Cyan - normal
        } else {
            ctx.fillStyle = "rgba(59, 130, 246, 0.6)"; // Blue - low
        }

        ctx.fillRect(x, y, Math.max(barWidth - 0.5, 1), barHeight);
    }

    // X-axis label
    ctx.fillStyle = "#64748b";
    ctx.font = "10px Inter, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("File Offset →", width / 2, height - 5);
}

/**
 * Draw a donut chart for detection ratios.
 * 
 * @param {string} canvasId - ID of the canvas element
 * @param {number} detected - Number of detections
 * @param {number} total - Total engines
 */
function drawDetectionDonut(canvasId, detected, total) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;

    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;

    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    ctx.scale(dpr, dpr);

    const width = rect.width;
    const height = rect.height;
    const centerX = width / 2;
    const centerY = height / 2;
    const radius = Math.min(width, height) / 2 - 20;
    const innerRadius = radius * 0.65;

    // Clear
    ctx.clearRect(0, 0, width, height);

    const percentage = total > 0 ? detected / total : 0;
    const detectedAngle = percentage * 2 * Math.PI;

    // Clean segment
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, detectedAngle - Math.PI / 2, 1.5 * Math.PI);
    ctx.arc(centerX, centerY, innerRadius, 1.5 * Math.PI, detectedAngle - Math.PI / 2, true);
    ctx.closePath();
    ctx.fillStyle = "rgba(34, 197, 94, 0.3)";
    ctx.fill();

    // Detected segment
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, -Math.PI / 2, detectedAngle - Math.PI / 2);
    ctx.arc(centerX, centerY, innerRadius, detectedAngle - Math.PI / 2, -Math.PI / 2, true);
    ctx.closePath();

    // Color based on detection %
    if (percentage > 0.5) {
        ctx.fillStyle = "rgba(239, 68, 68, 0.8)";
    } else if (percentage > 0.2) {
        ctx.fillStyle = "rgba(245, 158, 11, 0.8)";
    } else if (percentage > 0) {
        ctx.fillStyle = "rgba(245, 158, 11, 0.5)";
    } else {
        ctx.fillStyle = "rgba(34, 197, 94, 0.5)";
    }
    ctx.fill();

    // Center text
    ctx.fillStyle = "#f1f5f9";
    ctx.font = "700 20px 'JetBrains Mono', monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(`${detected}/${total}`, centerX, centerY - 6);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "11px Inter, sans-serif";
    ctx.fillText("detections", centerX, centerY + 14);
}

/**
 * Draw section entropy bars for PE analysis.
 * 
 * @param {string} canvasId - Canvas element ID
 * @param {Array} sections - Array of section objects with name and entropy
 */
function drawSectionEntropy(canvasId, sections) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !sections || sections.length === 0) return;

    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;

    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    ctx.scale(dpr, dpr);

    const width = rect.width;
    const height = rect.height;
    const padding = { top: 10, right: 20, bottom: 25, left: 80 };
    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;
    const barHeight = Math.min(25, chartHeight / sections.length - 5);
    const gap = 5;

    // Clear
    ctx.clearRect(0, 0, width, height);

    sections.forEach((section, i) => {
        const y = padding.top + i * (barHeight + gap);
        const barWidth = (section.entropy / 8) * chartWidth;

        // Section name
        ctx.fillStyle = "#94a3b8";
        ctx.font = "12px 'JetBrains Mono', monospace";
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        ctx.fillText(section.name, padding.left - 8, y + barHeight / 2);

        // Background bar
        ctx.fillStyle = "rgba(148, 163, 184, 0.1)";
        ctx.fillRect(padding.left, y, chartWidth, barHeight);

        // Entropy bar
        if (section.entropy >= 7.0) {
            ctx.fillStyle = "rgba(239, 68, 68, 0.8)";
        } else if (section.entropy >= 6.0) {
            ctx.fillStyle = "rgba(245, 158, 11, 0.8)";
        } else {
            ctx.fillStyle = "rgba(6, 214, 160, 0.7)";
        }
        ctx.fillRect(padding.left, y, barWidth, barHeight);

        // Entropy value
        ctx.fillStyle = "#f1f5f9";
        ctx.font = "11px 'JetBrains Mono', monospace";
        ctx.textAlign = "left";
        ctx.fillText(section.entropy.toFixed(2), padding.left + barWidth + 6, y + barHeight / 2);
    });
}
