/* ============================================
   MalRes - Main Application Logic
   File upload, WebSocket progress, result rendering
   ============================================ */

// ============================================
// State
// ============================================
let currentAnalysisId = null;
let currentWebSocket = null;

// ============================================
// Initialization
// ============================================
document.addEventListener("DOMContentLoaded", () => {
    loadHistory();
});

// ============================================
// View Navigation
// ============================================
function showView(view) {
    document.querySelectorAll(".header-btn").forEach(b => b.classList.remove("active"));
    if (view === "analyze") {
        document.getElementById("btn-analyze").classList.add("active");
    } else {
        document.getElementById("btn-history").classList.add("active");
    }
}

// ============================================
// File Upload: Drag & Drop
// ============================================
function handleDragOver(e) {
    e.preventDefault();
    e.stopPropagation();
    document.getElementById("upload-zone").classList.add("dragover");
}

function handleDragLeave(e) {
    e.preventDefault();
    e.stopPropagation();
    document.getElementById("upload-zone").classList.remove("dragover");
}

function handleDrop(e) {
    e.preventDefault();
    e.stopPropagation();
    document.getElementById("upload-zone").classList.remove("dragover");

    const files = e.dataTransfer.files;
    if (files.length > 0) {
        uploadFile(files[0]);
    }
}

function handleFileSelect(e) {
    const files = e.target.files;
    if (files.length > 0) {
        uploadFile(files[0]);
    }
    e.target.value = "";
}

// ============================================
// File Upload: API Call
// ============================================
async function uploadFile(file) {
    // Validate file size (100MB)
    const maxSize = 100 * 1024 * 1024;
    if (file.size > maxSize) {
        showToast("File too large. Maximum size: 100MB", "error");
        return;
    }

    if (file.size === 0) {
        showToast("Cannot analyze empty file", "error");
        return;
    }

    // Show progress section
    showProgress();
    resetProgressSteps();

    const formData = new FormData();
    formData.append("file", file);

    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            body: formData,
        });

        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || `Upload failed: ${response.status}`);
        }

        const data = await response.json();
        currentAnalysisId = data.analysis_id;

        showToast(`Analysis started: ${data.filename}`, "info");

        // Show danger warning if applicable
        if (data.warning) {
            showToast(data.warning, "warning");
        }

        // Connect WebSocket for progress
        connectWebSocket(data.analysis_id);

    } catch (error) {
        showToast(`Upload failed: ${error.message}`, "error");
        hideProgress();
    }
}

// ============================================
// WebSocket: Real-time Progress
// ============================================
function connectWebSocket(analysisId) {
    if (currentWebSocket) {
        currentWebSocket.close();
    }

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/api/ws/analysis/${analysisId}`;

    const ws = new WebSocket(wsUrl);
    currentWebSocket = ws;

    ws.onopen = () => {
        console.log("WebSocket connected for analysis #" + analysisId);
    };

    ws.onmessage = (event) => {
        const data = JSON.parse(event.data);

        if (data.type === "progress") {
            updateProgressStep(data.step, data.status, data.progress_percent);
        } else if (data.type === "complete") {
            updateProgressStep("complete", "completed", 100);
            showToast("Analysis complete!", "success");

            // Load full results after a short delay
            setTimeout(() => {
                loadAnalysisResults(analysisId);
                loadHistory();
            }, 500);
        } else if (data.type === "pong") {
            // Keep-alive response
        }
    };

    ws.onclose = () => {
        console.log("WebSocket disconnected");
        // If we haven't received results, poll for them
        if (currentAnalysisId === analysisId) {
            setTimeout(() => pollForResults(analysisId), 2000);
        }
    };

    ws.onerror = () => {
        console.error("WebSocket error, falling back to polling");
        pollForResults(analysisId);
    };

    // Keep-alive ping every 30 seconds
    const pingInterval = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
            ws.send("ping");
        } else {
            clearInterval(pingInterval);
        }
    }, 30000);
}

// Fallback: Poll API if WebSocket fails
async function pollForResults(analysisId) {
    try {
        const response = await fetch(`/api/analysis/${analysisId}`);
        const data = await response.json();

        if (data.status === "completed") {
            loadAnalysisResults(analysisId);
            loadHistory();
        } else if (data.status === "running" || data.status === "pending") {
            setTimeout(() => pollForResults(analysisId), 3000);
        } else if (data.status === "failed") {
            showToast(`Analysis failed: ${data.error_message || "Unknown error"}`, "error");
            hideProgress();
        }
    } catch (e) {
        setTimeout(() => pollForResults(analysisId), 5000);
    }
}

// ============================================
// Progress UI
// ============================================
function showProgress() {
    document.getElementById("upload-zone").style.display = "none";
    document.getElementById("progress-section").classList.add("active");
    document.getElementById("results-section").classList.remove("active");
}

function hideProgress() {
    document.getElementById("progress-section").classList.remove("active");
    document.getElementById("upload-zone").style.display = "";
}

function resetProgressSteps() {
    document.querySelectorAll(".progress-step").forEach(step => {
        step.className = "progress-step pending";
        step.querySelector(".step-icon").textContent = "⏳";
    });
    document.getElementById("progress-bar").style.width = "0%";
    document.getElementById("progress-percent").textContent = "0%";
}

function updateProgressStep(step, status, percent) {
    // Update progress bar
    document.getElementById("progress-bar").style.width = percent + "%";
    document.getElementById("progress-percent").textContent = percent + "%";

    // Update step status
    const stepEl = document.querySelector(`.progress-step[data-step="${step}"]`);
    if (stepEl) {
        stepEl.className = `progress-step ${status}`;
        const icon = stepEl.querySelector(".step-icon");
        if (status === "running") icon.textContent = "🔄";
        else if (status === "completed") icon.textContent = "✅";
        else if (status === "failed") icon.textContent = "❌";
    }

    // Mark all steps before this one as completed
    if (status === "running") {
        let found = false;
        document.querySelectorAll(".progress-step").forEach(s => {
            if (s.dataset.step === step) {
                found = true;
            } else if (!found && s.classList.contains("pending")) {
                s.className = "progress-step completed";
                s.querySelector(".step-icon").textContent = "✅";
            }
        });
    }
}

// ============================================
// Load & Display Results
// ============================================
async function loadAnalysisResults(analysisId) {
    try {
        const response = await fetch(`/api/analysis/${analysisId}`);
        if (!response.ok) throw new Error("Failed to load results");

        const data = await response.json();
        currentAnalysisId = analysisId;

        renderResults(data);

    } catch (error) {
        showToast(`Failed to load results: ${error.message}`, "error");
    }
}

function renderResults(data) {
    const container = document.getElementById("results-section");
    const results = data.results || {};
    const analysisResults = results.analysis_results || {};

    // Hide upload/progress, show results
    document.getElementById("upload-zone").style.display = "none";
    document.getElementById("progress-section").classList.remove("active");
    container.classList.add("active");

    let html = "";

    // Export bar
    html += `
        <div class="export-bar">
            <a class="export-btn json" href="/api/analysis/${data.id}/report/json" download>
                📄 Export JSON
            </a>
            <a class="export-btn pdf" href="/api/analysis/${data.id}/report/pdf" download>
                📕 Export PDF
            </a>
            <button class="export-btn" onclick="resetToUpload()">
                🔄 New Analysis
            </button>
        </div>
    `;

    // Risk Score Card
    const riskScore = results.risk_score ?? data.risk_score ?? 0;
    const riskLevel = results.risk_level ?? "UNKNOWN";
    const riskClass = riskScore >= 7.5 ? "critical" : riskScore >= 5 ? "high" : riskScore >= 2.5 ? "medium" : "low";

    html += `
        <div class="risk-card risk-${riskClass}">
            <div class="risk-score-value">${riskScore.toFixed(1)}<span class="risk-max"> / 10</span></div>
            <div class="risk-label">${riskLevel}</div>
        </div>
    `;

    // Warnings
    const warnings = results.warnings || [];
    if (warnings.length > 0) {
        html += buildCard("⚠️ Warnings", `
            <ul class="warnings-list">
                ${warnings.map(w => `<li>${escapeHtml(w)}</li>`).join("")}
            </ul>
        `, "badge-red", warnings.length, true);
    }

    // File Info
    const fileId = analysisResults.file_identifier?.data;
    if (fileId && !fileId.skipped) {
        html += buildCard("📄 File Information", `
            <table class="result-table">
                <tr><td>Filename</td><td class="mono">${escapeHtml(data.filename)}</td></tr>
                <tr><td>File Type</td><td>${escapeHtml(fileId.description || "Unknown")}</td></tr>
                <tr><td>MIME Type</td><td class="mono">${escapeHtml(fileId.mime_type || "")}</td></tr>
                <tr><td>File Size</td><td>${escapeHtml(fileId.file_size_human || formatBytes(data.file_size))}</td></tr>
                <tr><td>Executable</td><td>${fileId.is_executable ? '<span class="text-red">Yes ⚠️</span>' : '<span class="text-green">No</span>'}</td></tr>
            </table>
        `, "badge-blue", null, true);
    }

    // Hashes
    const hashes = analysisResults.hash_calculator?.data;
    if (hashes) {
        html += buildCard("🔑 File Hashes", `
            <table class="result-table">
                <tr><td style="width:80px">MD5</td><td class="mono">${hashes.md5 || "N/A"}</td></tr>
                <tr><td>SHA1</td><td class="mono">${hashes.sha1 || "N/A"}</td></tr>
                <tr><td>SHA256</td><td class="mono">${hashes.sha256 || "N/A"}</td></tr>
            </table>
        `, "badge-blue", null, true);
    }

    // PE Analysis
    const peData = analysisResults.pe_analyzer?.data;
    if (peData && !peData.skipped && peData.is_pe) {
        let peHtml = "";

        // Headers
        const headers = peData.headers || {};
        peHtml += `
            <h4 style="color: var(--text-secondary); font-size: 12px; margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.5px;">Headers</h4>
            <table class="result-table">
                <tr><td>Machine</td><td>${escapeHtml(headers.machine_type || "")}</td></tr>
                <tr><td>Subsystem</td><td>${escapeHtml(headers.subsystem_name || "")}</td></tr>
                <tr><td>Entry Point</td><td class="mono">${escapeHtml(headers.entry_point || "")}</td></tr>
                <tr><td>DLL</td><td>${headers.is_dll ? "Yes" : "No"}</td></tr>
                ${headers.security_features ? `
                    <tr><td>ASLR</td><td>${headers.security_features.aslr ? '<span class="text-green">✓</span>' : '<span class="text-red">✗</span>'}</td></tr>
                    <tr><td>DEP/NX</td><td>${headers.security_features.dep ? '<span class="text-green">✓</span>' : '<span class="text-red">✗</span>'}</td></tr>
                ` : ""}
            </table>
        `;

        // Sections
        const sections = peData.sections || [];
        if (sections.length > 0) {
            peHtml += `
                <h4 style="color: var(--text-secondary); font-size: 12px; margin: 16px 0 8px; text-transform: uppercase; letter-spacing: 0.5px;">Sections</h4>
                <table class="result-table">
                    <thead><tr><th>Name</th><th>V.Size</th><th>Raw Size</th><th>Entropy</th><th>Flags</th></tr></thead>
                    <tbody>
                        ${sections.map(s => {
                            const eColor = s.entropy > 7 ? "text-red" : s.entropy > 6 ? "text-orange" : "text-green";
                            let flags = "";
                            if (s.is_readable) flags += "R";
                            if (s.is_writable) flags += "W";
                            if (s.is_executable) flags += "X";
                            return `<tr>
                                <td class="mono">${escapeHtml(s.name)}</td>
                                <td class="mono">${s.virtual_size}</td>
                                <td class="mono">${s.raw_size}</td>
                                <td class="mono ${eColor}">${s.entropy.toFixed(2)}</td>
                                <td class="mono">${flags}</td>
                            </tr>`;
                        }).join("")}
                    </tbody>
                </table>
                <div class="chart-container">
                    <canvas id="section-entropy-chart" style="width:100%; height:${Math.max(100, sections.length * 30 + 20)}px"></canvas>
                </div>
            `;
        }

        // Suspicious imports
        const suspicious = peData.suspicious_imports || [];
        if (suspicious.length > 0) {
            peHtml += `
                <h4 style="color: var(--accent-red); font-size: 12px; margin: 16px 0 8px; text-transform: uppercase; letter-spacing: 0.5px;">⚠️ Suspicious Imports</h4>
                <table class="result-table">
                    <thead><tr><th>Function</th><th>DLL</th><th>Category</th></tr></thead>
                    <tbody>
                        ${suspicious.slice(0, 20).map(s => `<tr>
                            <td class="mono text-red">${escapeHtml(s.function)}</td>
                            <td class="mono">${escapeHtml(s.dll)}</td>
                            <td>${escapeHtml(s.category)}</td>
                        </tr>`).join("")}
                    </tbody>
                </table>
            `;
        }

        // Packer detection
        const packer = peData.packer_detection || {};
        if (packer.is_packed) {
            const packers = (packer.detected_packers || []).join(", ") || "Unknown (high entropy)";
            peHtml += `<div style="margin-top:12px; padding:10px; background:rgba(239,68,68,0.05); border-left:3px solid var(--accent-red); border-radius:0 8px 8px 0; color:#fca5a5; font-size:13px;">
                🔒 <strong>Packer Detected:</strong> ${escapeHtml(packers)} (Confidence: ${packer.confidence})
            </div>`;
        }

        const badge = suspicious.length > 0 ? "badge-red" : "badge-green";
        html += buildCard("🔧 PE Analysis", peHtml, badge, suspicious.length > 0 ? suspicious.length + " suspicious" : "clean", true);
    }

    // Strings
    const stringsData = analysisResults.strings_extractor?.data;
    if (stringsData) {
        const stats = stringsData.statistics || {};
        let strHtml = `
            <table class="result-table">
                <tr><td>ASCII Strings</td><td class="mono">${stats.total_ascii || 0}</td></tr>
                <tr><td>Unicode Strings</td><td class="mono">${stats.total_unicode || 0}</td></tr>
                <tr><td>Unique Strings</td><td class="mono">${stats.total_unique || 0}</td></tr>
                <tr><td>URLs Found</td><td class="mono">${stats.total_urls || 0}</td></tr>
                <tr><td>IP Addresses</td><td class="mono">${stats.total_ips || 0}</td></tr>
                <tr><td>Domains</td><td class="mono">${(stringsData.categorized?.domains || []).length}</td></tr>
                <tr><td>Suspicious</td><td class="mono ${stats.total_suspicious > 0 ? 'text-red' : 'text-green'}">${stats.total_suspicious || 0}</td></tr>
            </table>
        `;

        // Show extracted IOCs
        const categorized = stringsData.categorized || {};
        const iocTypes = ["urls", "ip_addresses", "domains", "email_addresses"];
        for (const type of iocTypes) {
            const items = categorized[type] || [];
            if (items.length > 0) {
                strHtml += `<h4 style="color: var(--accent-cyan); font-size: 12px; margin: 12px 0 6px; text-transform: uppercase;">${type.replace("_", " ")}</h4>
                <div style="font-family: var(--font-mono); font-size: 12px; color: var(--text-secondary);">
                    ${items.slice(0, 10).map(i => `<div style="padding:2px 0;">• ${escapeHtml(i)}</div>`).join("")}
                    ${items.length > 10 ? `<div class="text-muted">...and ${items.length - 10} more</div>` : ""}
                </div>`;
            }
        }

        html += buildCard("📝 Strings & IOCs", strHtml, stats.total_suspicious > 0 ? "badge-orange" : "badge-green",
            `${stats.total_unique || 0} unique`);
    }

    // Entropy
    const entropyData = analysisResults.entropy_analyzer?.data;
    if (entropyData) {
        const overall = entropyData.overall_entropy || 0;
        const eClass = overall >= 7 ? "text-red" : overall >= 6 ? "text-orange" : "text-green";
        let entHtml = `
            <table class="result-table">
                <tr><td>Overall Entropy</td><td class="mono ${eClass}">${overall.toFixed(4)} / 8.0</td></tr>
                <tr><td>Classification</td><td>${escapeHtml(entropyData.entropy_classification || "")}</td></tr>
                <tr><td>Likely Packed</td><td>${entropyData.is_likely_packed ? '<span class="text-red">Yes ⚠️</span>' : '<span class="text-green">No</span>'}</td></tr>
            </table>
            <div class="chart-container">
                <canvas id="entropy-chart" style="width:100%; height:200px"></canvas>
            </div>
        `;
        const badge = entropyData.is_likely_packed ? "badge-red" : "badge-green";
        html += buildCard("📊 Entropy Analysis", entHtml, badge, overall.toFixed(2));
    }

    // YARA
    const yaraData = analysisResults.yara_scanner?.data;
    if (yaraData) {
        const matches = yaraData.matches || [];
        let yaraHtml = "";
        if (matches.length > 0) {
            yaraHtml = `<table class="result-table">
                <thead><tr><th>Rule</th><th>Tags</th><th>Namespace</th></tr></thead>
                <tbody>
                    ${matches.map(m => `<tr>
                        <td class="mono text-red">${escapeHtml(m.rule)}</td>
                        <td>${(m.tags || []).map(t => `<span class="badge-orange" style="display:inline-block;margin:1px;padding:1px 6px;border-radius:8px;font-size:10px;">${escapeHtml(t)}</span>`).join(" ")}</td>
                        <td class="mono text-muted">${escapeHtml(m.namespace)}</td>
                    </tr>`).join("")}
                </tbody>
            </table>`;
        } else {
            yaraHtml = '<p class="text-muted text-sm">No YARA rules matched.</p>';
        }
        const badge = matches.length > 0 ? "badge-red" : "badge-green";
        html += buildCard("🎯 YARA Matches", yaraHtml, badge, matches.length);
    }

    // MITRE
    const mitreData = analysisResults.mitre_mapper?.data;
    if (mitreData) {
        const techniques = mitreData.techniques || [];
        let mitreHtml = "";

        // Risk indicators
        const indicators = mitreData.risk_indicators || [];
        if (indicators.length > 0) {
            mitreHtml += `<ul class="warnings-list" style="margin-bottom:12px;">
                ${indicators.map(i => `<li>${escapeHtml(i)}</li>`).join("")}
            </ul>`;
        }

        if (techniques.length > 0) {
            mitreHtml += `<table class="result-table">
                <thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Confidence</th></tr></thead>
                <tbody>
                    ${techniques.slice(0, 20).map(t => {
                        const confClass = t.confidence === "high" ? "text-red" : t.confidence === "medium" ? "text-orange" : "text-muted";
                        return `<tr>
                            <td><a href="${t.mitre_url || '#'}" target="_blank" class="text-cyan mono" style="text-decoration:none;">${escapeHtml(t.id)}</a></td>
                            <td>${escapeHtml(t.name)}</td>
                            <td>${escapeHtml(t.tactic)}</td>
                            <td class="${confClass}">${t.confidence}</td>
                        </tr>`;
                    }).join("")}
                </tbody>
            </table>`;
        } else {
            mitreHtml += '<p class="text-muted text-sm">No MITRE techniques mapped.</p>';
        }

        const badge = techniques.length > 5 ? "badge-red" : techniques.length > 0 ? "badge-orange" : "badge-green";
        html += buildCard("🗺️ MITRE ATT&CK", mitreHtml, badge, techniques.length + " techniques");
    }

    // VirusTotal
    const vtData = results.virustotal;
    if (vtData && vtData.found) {
        let vtHtml = `
            <table class="result-table">
                <tr><td>Detection Ratio</td><td class="mono ${vtData.detection_percentage > 50 ? 'text-red' : vtData.detection_percentage > 10 ? 'text-orange' : 'text-green'}">${vtData.detection_ratio}</td></tr>
                <tr><td>Detection %</td><td class="mono">${vtData.detection_percentage}%</td></tr>
                <tr><td>Community Score</td><td class="mono">${vtData.community_score}</td></tr>
                <tr><td>Permalink</td><td><a href="${vtData.permalink}" target="_blank" class="text-cyan" style="text-decoration:none;">View on VirusTotal ↗</a></td></tr>
            </table>
            <div class="chart-container" style="text-align:center;">
                <canvas id="vt-donut-chart" style="width:150px; height:150px; margin:0 auto;"></canvas>
            </div>
        `;

        if (vtData.tags && vtData.tags.length > 0) {
            vtHtml += `
                <div style="margin-top: 15px;">
                    <h4 style="color:var(--text-secondary); font-size:11px; margin-bottom:8px; text-transform:uppercase;">VT Tags</h4>
                    <div>
                        ${vtData.tags.map(tag => `<span class="badge badge-orange" style="margin-right: 5px; margin-bottom: 5px; display: inline-block;">${escapeHtml(tag)}</span>`).join("")}
                    </div>
                </div>
            `;
        }

        const detections = vtData.engine_detections || [];
        if (detections.length > 0) {
            vtHtml += `<h4 style="color:var(--accent-red); font-size:12px; margin:12px 0 6px; text-transform:uppercase;">Engine Detections</h4>
                <table class="result-table">
                    <thead><tr><th>Engine</th><th>Detection</th></tr></thead>
                    <tbody>
                        ${detections.slice(0, 15).map(d => `<tr>
                            <td>${escapeHtml(d.engine)}</td>
                            <td class="text-red">${escapeHtml(d.result)}</td>
                        </tr>`).join("")}
                    </tbody>
                </table>`;
        }

        const badge = vtData.detection_percentage > 50 ? "badge-red" : vtData.detection_percentage > 10 ? "badge-orange" : "badge-green";
        html += buildCard("🦠 VirusTotal", vtHtml, badge, vtData.detection_ratio);
    } else if (vtData && !vtData.enabled) {
        html += buildCard("🦠 VirusTotal", '<p class="text-muted text-sm">API key not configured. Set VT_API_KEY in .env to enable.</p>', "badge-blue");
    }

    // Duration
    const duration = results.analysis_duration_seconds || 0;
    html += `<p class="text-muted text-sm mt-4" style="text-align:center;">Analysis completed in ${duration.toFixed(3)} seconds</p>`;

    container.innerHTML = html;

    // Render charts after DOM update
    requestAnimationFrame(() => {
        if (entropyData?.block_entropies_chart) {
            drawEntropyChart("entropy-chart", entropyData.block_entropies_chart);
        }
        if (peData?.sections) {
            drawSectionEntropy("section-entropy-chart", peData.sections);
        }
        if (vtData?.found) {
            drawDetectionDonut("vt-donut-chart", vtData.detections || 0, vtData.total_engines || 0);
        }
    });
}

// ============================================
// Result Card Builder
// ============================================
function buildCard(title, content, badgeClass = "", badgeText = "", openByDefault = false) {
    const openClass = openByDefault ? " open" : "";
    const badgeHtml = badgeText !== null && badgeText !== ""
        ? `<span class="badge ${badgeClass}">${badgeText}</span>` : "";

    return `
        <div class="result-card${openClass}">
            <div class="result-card-header" onclick="toggleCard(this)">
                <h3>${title} ${badgeHtml}</h3>
                <span class="toggle-icon">▼</span>
            </div>
            <div class="result-card-body">
                <div class="result-card-content">${content}</div>
            </div>
        </div>
    `;
}

function toggleCard(header) {
    header.parentElement.classList.toggle("open");
}

// ============================================
// Reset to Upload View
// ============================================
function resetToUpload() {
    document.getElementById("upload-zone").style.display = "";
    document.getElementById("progress-section").classList.remove("active");
    document.getElementById("results-section").classList.remove("active");
    document.getElementById("results-section").innerHTML = "";
    currentAnalysisId = null;
}

// ============================================
// History
// ============================================
async function loadHistory() {
    try {
        const response = await fetch("/api/analyses?per_page=30");
        if (!response.ok) return;

        const data = await response.json();
        const list = document.getElementById("history-list");

        if (!data.analyses || data.analyses.length === 0) {
            list.innerHTML = `
                <div class="history-empty">
                    <div class="empty-icon">📭</div>
                    <p>No analyses yet.<br>Upload a file to get started.</p>
                </div>
            `;
            return;
        }

        list.innerHTML = data.analyses.map(a => {
            const riskClass = a.risk_score >= 7.5 ? "critical" : a.risk_score >= 5 ? "high" :
                a.risk_score >= 2.5 ? "medium" : a.status === "completed" ? "low" : "pending";
            const riskText = a.status === "completed" ? (a.risk_score?.toFixed(1) ?? "?") :
                a.status === "running" ? "..." : a.status === "failed" ? "ERR" : "...";
            const icon = a.file_type === "PE" ? "⚙️" : a.file_type === "ELF" ? "🐧" :
                a.file_type === "PDF" ? "📄" : a.file_type === "Office" ? "📎" : "📦";
            const timeAgo = formatTimeAgo(a.created_at);

            return `
                <div class="history-card" onclick="loadAnalysisResults(${a.id})">
                    <h4 title="${escapeHtml(a.filename)}">${escapeHtml(a.filename)}</h4>
                    <p>${formatBytes(a.file_size)} • ${timeAgo} • <span class="text-${riskClass === 'critical' || riskClass === 'high' ? 'red' : 'green'}">${riskText}</span></p>
                </div>
            `;
        }).join("");

    } catch (e) {
        console.error("Failed to load history:", e);
    }
}

// ============================================
// Toast Notifications
// ============================================
function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    const icons = { success: "✅", error: "❌", warning: "⚠️", info: "ℹ️" };

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.innerHTML = `<span>${icons[type] || ""}</span><span>${escapeHtml(message)}</span>`;

    container.appendChild(toast);

    // Auto-remove after 5 seconds
    setTimeout(() => {
        toast.style.animation = "toastOut 0.3s ease forwards";
        setTimeout(() => toast.remove(), 300);
    }, 5000);
}

// ============================================
// Utilities
// ============================================
function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = String(text);
    return div.innerHTML;
}

function formatBytes(bytes) {
    if (!bytes || bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let size = bytes;
    for (const unit of units) {
        if (size < 1024) return `${size.toFixed(size < 10 ? 1 : 0)} ${unit}`;
        size /= 1024;
    }
    return `${size.toFixed(1)} TB`;
}

function formatTimeAgo(dateStr) {
    if (!dateStr) return "";
    const date = new Date(dateStr);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMs / 3600000);
    const diffDays = Math.floor(diffMs / 86400000);

    if (diffMins < 1) return "just now";
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    if (diffDays < 7) return `${diffDays}d ago`;
    return date.toLocaleDateString();
}
