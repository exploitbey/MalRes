# ============================================
# MalRes - PDF Report Generator
# Professional PDF reports using ReportLab
# ============================================

import io
from datetime import datetime
from typing import Dict, Any, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm, cm
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable
)
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie

from backend.app.config import settings
from backend.app.utils.logging_config import get_logger

logger = get_logger("report.pdf")


# ============================================
# Custom Colors (dark theme inspired)
# ============================================
DARK_BG = colors.HexColor("#1a1a2e")
ACCENT_BLUE = colors.HexColor("#0f3460")
ACCENT_CYAN = colors.HexColor("#16c79a")
ACCENT_RED = colors.HexColor("#e94560")
ACCENT_ORANGE = colors.HexColor("#f5a623")
ACCENT_YELLOW = colors.HexColor("#f7dc6f")
TEXT_WHITE = colors.HexColor("#ecf0f1")
TEXT_GRAY = colors.HexColor("#95a5a6")
TABLE_HEADER_BG = colors.HexColor("#2c3e50")
TABLE_ROW_ALT = colors.HexColor("#f8f9fa")
TABLE_BORDER = colors.HexColor("#dee2e6")


def generate_pdf_report(analysis_results: Dict[str, Any]) -> bytes:
    """
    Generate a professional PDF report from analysis results.
    
    Args:
        analysis_results: Complete analysis results dictionary
        
    Returns:
        PDF file content as bytes
    """
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title=f"MalRes Analysis Report",
        author="MalRes - Malware Research System",
    )

    # Build custom styles
    styles = _build_styles()

    # Build document elements
    elements = []

    # --- Title Page ---
    elements.extend(_build_title_page(styles, analysis_results))
    elements.append(PageBreak())

    # --- Executive Summary ---
    elements.extend(_build_summary(styles, analysis_results))

    # --- File Information ---
    elements.extend(_build_file_info(styles, analysis_results))

    # --- Hash Information ---
    elements.extend(_build_hashes(styles, analysis_results))

    # --- PE Analysis (if applicable) ---
    elements.extend(_build_pe_analysis(styles, analysis_results))

    # --- Strings Analysis ---
    elements.extend(_build_strings(styles, analysis_results))

    # --- Entropy Analysis ---
    elements.extend(_build_entropy(styles, analysis_results))

    # --- YARA Matches ---
    elements.extend(_build_yara(styles, analysis_results))

    # --- MITRE ATT&CK ---
    elements.extend(_build_mitre(styles, analysis_results))

    # --- VirusTotal ---
    elements.extend(_build_virustotal(styles, analysis_results))

    # --- Footer ---
    elements.extend(_build_footer(styles))

    # Build PDF
    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    logger.info("PDF report generated: %d bytes", len(pdf_bytes))
    return pdf_bytes


def _build_styles() -> Dict[str, ParagraphStyle]:
    """Create custom paragraph styles for the report."""
    base = getSampleStyleSheet()

    styles = {
        "title": ParagraphStyle(
            "CustomTitle", parent=base["Title"],
            fontSize=28, textColor=DARK_BG,
            spaceAfter=6 * mm, alignment=TA_CENTER,
            fontName="Helvetica-Bold"
        ),
        "subtitle": ParagraphStyle(
            "CustomSubtitle", parent=base["Normal"],
            fontSize=14, textColor=TEXT_GRAY,
            spaceAfter=3 * mm, alignment=TA_CENTER
        ),
        "h1": ParagraphStyle(
            "H1", parent=base["Heading1"],
            fontSize=18, textColor=ACCENT_BLUE,
            spaceBefore=8 * mm, spaceAfter=4 * mm,
            fontName="Helvetica-Bold",
            borderWidth=1, borderColor=ACCENT_BLUE,
            borderPadding=3, borderRadius=2
        ),
        "h2": ParagraphStyle(
            "H2", parent=base["Heading2"],
            fontSize=14, textColor=DARK_BG,
            spaceBefore=5 * mm, spaceAfter=3 * mm,
            fontName="Helvetica-Bold"
        ),
        "body": ParagraphStyle(
            "CustomBody", parent=base["Normal"],
            fontSize=10, textColor=colors.black,
            spaceAfter=2 * mm
        ),
        "warning": ParagraphStyle(
            "Warning", parent=base["Normal"],
            fontSize=10, textColor=ACCENT_RED,
            fontName="Helvetica-Bold",
            spaceAfter=2 * mm
        ),
        "code": ParagraphStyle(
            "Code", parent=base["Code"],
            fontSize=8, fontName="Courier",
            textColor=colors.black, backColor=colors.HexColor("#f5f5f5"),
            spaceBefore=1 * mm, spaceAfter=1 * mm,
            leftIndent=5 * mm
        ),
        "risk_high": ParagraphStyle(
            "RiskHigh", parent=base["Normal"],
            fontSize=20, textColor=ACCENT_RED,
            fontName="Helvetica-Bold", alignment=TA_CENTER
        ),
        "risk_medium": ParagraphStyle(
            "RiskMedium", parent=base["Normal"],
            fontSize=20, textColor=ACCENT_ORANGE,
            fontName="Helvetica-Bold", alignment=TA_CENTER
        ),
        "risk_low": ParagraphStyle(
            "RiskLow", parent=base["Normal"],
            fontSize=20, textColor=ACCENT_CYAN,
            fontName="Helvetica-Bold", alignment=TA_CENTER
        ),
    }
    return styles


def _make_table(data: List[List], col_widths=None) -> Table:
    """Create a styled table."""
    table = Table(data, colWidths=col_widths)
    style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TABLE_HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, TABLE_BORDER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TABLE_ROW_ALT]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ])
    table.setStyle(style)
    return table


def _build_title_page(styles, results) -> list:
    """Build the title/cover page."""
    elements = []
    elements.append(Spacer(1, 60 * mm))
    elements.append(Paragraph("🔬 MalRes", styles["title"]))
    elements.append(Paragraph("Malware Research System", styles["subtitle"]))
    elements.append(Spacer(1, 10 * mm))
    elements.append(HRFlowable(width="60%", color=ACCENT_BLUE, thickness=2))
    elements.append(Spacer(1, 10 * mm))
    elements.append(Paragraph("MALWARE ANALYSIS REPORT", styles["h2"]))
    elements.append(Spacer(1, 5 * mm))

    filename = results.get("file_info", {}).get("original_filename", "Unknown")
    elements.append(Paragraph(f"File: {filename}", styles["body"]))
    elements.append(Paragraph(
        f"Date: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", 
        styles["body"]
    ))
    elements.append(Paragraph(f"Version: {settings.APP_VERSION}", styles["body"]))

    return elements


def _build_summary(styles, results) -> list:
    """Build executive summary with risk score."""
    elements = []
    elements.append(Paragraph("Executive Summary", styles["h1"]))

    risk_score = results.get("risk_score", 0)
    risk_level = results.get("risk_level", "UNKNOWN")

    # Risk score display
    if risk_score >= 7.5:
        style = styles["risk_high"]
    elif risk_score >= 4.0:
        style = styles["risk_medium"]
    else:
        style = styles["risk_low"]

    elements.append(Paragraph(f"Risk Score: {risk_score} / 10.0 ({risk_level})", style))
    elements.append(Spacer(1, 5 * mm))

    # Warnings
    warnings = results.get("warnings", [])
    if warnings:
        elements.append(Paragraph("Warnings:", styles["h2"]))
        for warning in warnings[:15]:
            elements.append(Paragraph(f"• {warning}", styles["warning"]))

    duration = results.get("analysis_duration_seconds", 0)
    elements.append(Spacer(1, 3 * mm))
    elements.append(Paragraph(f"Analysis Duration: {duration:.3f} seconds", styles["body"]))

    return elements


def _build_file_info(styles, results) -> list:
    """Build file information section."""
    elements = []
    elements.append(Paragraph("File Information", styles["h1"]))

    file_info = results.get("file_info", {})
    analysis = results.get("analysis_results", {})
    file_id = analysis.get("file_identifier", {}).get("data", {})

    if file_id and not file_id.get("skipped"):
        data = [
            ["Property", "Value"],
            ["Filename", file_info.get("original_filename", "N/A")],
            ["File Type", file_id.get("description", "N/A")],
            ["MIME Type", file_id.get("mime_type", "N/A")],
            ["File Size", file_id.get("file_size_human", "N/A")],
            ["Executable", "Yes" if file_id.get("is_executable") else "No"],
        ]
        elements.append(_make_table(data, col_widths=[120, 350]))

    return elements


def _build_hashes(styles, results) -> list:
    """Build hash information section."""
    elements = []
    elements.append(Paragraph("File Hashes", styles["h1"]))

    analysis = results.get("analysis_results", {})
    hashes = analysis.get("hash_calculator", {}).get("data", {})

    if hashes:
        data = [
            ["Algorithm", "Hash Value"],
            ["MD5", hashes.get("md5", "N/A")],
            ["SHA1", hashes.get("sha1", "N/A")],
            ["SHA256", hashes.get("sha256", "N/A")],
        ]
        elements.append(_make_table(data, col_widths=[80, 390]))

    return elements


def _build_pe_analysis(styles, results) -> list:
    """Build PE analysis section."""
    elements = []
    analysis = results.get("analysis_results", {})
    pe_data = analysis.get("pe_analyzer", {}).get("data", {})

    if not pe_data or pe_data.get("skipped") or pe_data.get("error"):
        return elements

    elements.append(Paragraph("PE File Analysis", styles["h1"]))

    # Headers
    headers = pe_data.get("headers", {})
    if headers:
        elements.append(Paragraph("PE Headers", styles["h2"]))
        data = [
            ["Property", "Value"],
            ["Machine", headers.get("machine_type", "N/A")],
            ["Subsystem", headers.get("subsystem_name", "N/A")],
            ["Entry Point", headers.get("entry_point", "N/A")],
            ["Is DLL", "Yes" if headers.get("is_dll") else "No"],
            ["Sections", str(headers.get("number_of_sections", 0))],
        ]

        security = headers.get("security_features", {})
        if security:
            data.append(["ASLR", "Enabled" if security.get("aslr") else "Disabled"])
            data.append(["DEP/NX", "Enabled" if security.get("dep") else "Disabled"])

        elements.append(_make_table(data, col_widths=[120, 350]))

    # Sections
    sections = pe_data.get("sections", [])
    if sections:
        elements.append(Paragraph("Sections", styles["h2"]))
        data = [["Name", "V.Size", "Raw Size", "Entropy", "Flags"]]
        for s in sections:
            flags = []
            if s.get("is_executable"): flags.append("X")
            if s.get("is_writable"): flags.append("W")
            if s.get("is_readable"): flags.append("R")
            data.append([
                s.get("name", ""),
                str(s.get("virtual_size", 0)),
                str(s.get("raw_size", 0)),
                f"{s.get('entropy', 0):.2f}",
                "".join(flags),
            ])
        elements.append(_make_table(data, col_widths=[80, 80, 80, 70, 160]))

    # Suspicious imports
    suspicious = pe_data.get("suspicious_imports", [])
    if suspicious:
        elements.append(Paragraph("Suspicious Imports", styles["h2"]))
        data = [["Function", "DLL", "Category"]]
        for s in suspicious[:20]:
            data.append([s.get("function", ""), s.get("dll", ""), s.get("category", "")])
        elements.append(_make_table(data, col_widths=[160, 160, 150]))

    # Packer detection
    packer = pe_data.get("packer_detection", {})
    if packer.get("is_packed"):
        elements.append(Paragraph("⚠ Packer Detection", styles["h2"]))
        packers = packer.get("detected_packers", [])
        elements.append(Paragraph(
            f"Detected: {', '.join(packers) if packers else 'Unknown packer (high entropy)'} | "
            f"Confidence: {packer.get('confidence', 'N/A')}",
            styles["warning"]
        ))

    return elements


def _build_strings(styles, results) -> list:
    """Build strings analysis section."""
    elements = []
    analysis = results.get("analysis_results", {})
    strings_data = analysis.get("strings_extractor", {}).get("data", {})

    if not strings_data:
        return elements

    elements.append(Paragraph("String Analysis", styles["h1"]))

    # Statistics
    stats = strings_data.get("statistics", {})
    if stats:
        data = [
            ["Metric", "Count"],
            ["ASCII Strings", str(stats.get("total_ascii", 0))],
            ["Unicode Strings", str(stats.get("total_unicode", 0))],
            ["Unique Strings", str(stats.get("total_unique", 0))],
            ["URLs Found", str(stats.get("total_urls", 0))],
            ["IP Addresses", str(stats.get("total_ips", 0))],
            ["Suspicious Strings", str(stats.get("total_suspicious", 0))],
        ]
        elements.append(_make_table(data, col_widths=[150, 320]))

    # IOCs
    categorized = strings_data.get("categorized", {})
    for category in ["urls", "ip_addresses", "domains", "email_addresses"]:
        items = categorized.get(category, [])
        if items:
            elements.append(Paragraph(f"Extracted {category.replace('_', ' ').title()}", styles["h2"]))
            for item in items[:15]:
                elements.append(Paragraph(f"• {item}", styles["code"]))

    return elements


def _build_entropy(styles, results) -> list:
    """Build entropy analysis section."""
    elements = []
    analysis = results.get("analysis_results", {})
    entropy_data = analysis.get("entropy_analyzer", {}).get("data", {})

    if not entropy_data:
        return elements

    elements.append(Paragraph("Entropy Analysis", styles["h1"]))

    overall = entropy_data.get("overall_entropy", 0)
    classification = entropy_data.get("entropy_classification", "N/A")
    is_packed = entropy_data.get("is_likely_packed", False)

    data = [
        ["Metric", "Value"],
        ["Overall Entropy", f"{overall:.4f} / 8.0"],
        ["Classification", classification],
        ["Likely Packed", "Yes ⚠" if is_packed else "No"],
    ]

    summary = entropy_data.get("block_entropy_summary", {})
    if summary:
        data.append(["Min Block Entropy", f"{summary.get('min', 0):.4f}"])
        data.append(["Max Block Entropy", f"{summary.get('max', 0):.4f}"])
        data.append(["Avg Block Entropy", f"{summary.get('avg', 0):.4f}"])
        data.append(["High Entropy Blocks", f"{summary.get('high_entropy_percentage', 0):.1f}%"])

    elements.append(_make_table(data, col_widths=[180, 290]))
    return elements


def _build_yara(styles, results) -> list:
    """Build YARA matches section."""
    elements = []
    analysis = results.get("analysis_results", {})
    yara_data = analysis.get("yara_scanner", {}).get("data", {})

    if not yara_data or not yara_data.get("matches"):
        return elements

    elements.append(Paragraph("YARA Rule Matches", styles["h1"]))

    matches = yara_data.get("matches", [])
    data = [["Rule", "Tags", "Namespace"]]
    for match in matches[:25]:
        data.append([
            match.get("rule", "N/A"),
            ", ".join(match.get("tags", [])),
            match.get("namespace", "N/A"),
        ])
    elements.append(_make_table(data, col_widths=[170, 150, 150]))

    return elements


def _build_mitre(styles, results) -> list:
    """Build MITRE ATT&CK mapping section."""
    elements = []
    analysis = results.get("analysis_results", {})
    mitre_data = analysis.get("mitre_mapper", {}).get("data", {})

    if not mitre_data or not mitre_data.get("techniques"):
        return elements

    elements.append(Paragraph("MITRE ATT&amp;CK Mapping", styles["h1"]))

    # Risk indicators
    indicators = mitre_data.get("risk_indicators", [])
    for indicator in indicators:
        elements.append(Paragraph(indicator, styles["warning"]))

    # Techniques table
    techniques = mitre_data.get("techniques", [])
    data = [["ID", "Technique", "Tactic", "Confidence"]]
    for tech in techniques[:30]:
        data.append([
            tech.get("id", ""),
            tech.get("name", ""),
            tech.get("tactic", ""),
            tech.get("confidence", ""),
        ])
    elements.append(_make_table(data, col_widths=[70, 160, 130, 110]))

    return elements


def _build_virustotal(styles, results) -> list:
    """Build VirusTotal results section."""
    elements = []
    vt_data = results.get("virustotal", {})

    if not vt_data or not vt_data.get("found"):
        return elements

    elements.append(Paragraph("VirusTotal Results", styles["h1"]))

    data = [
        ["Metric", "Value"],
        ["Detection Ratio", vt_data.get("detection_ratio", "N/A")],
        ["Detection %", f"{vt_data.get('detection_percentage', 0)}%"],
        ["Community Score", str(vt_data.get("community_score", "N/A"))],
    ]

    scan_date = vt_data.get("scan_date")
    if scan_date:
        data.append(["Last Scan", str(scan_date)])
    data.append(["Permalink", vt_data.get("permalink", "N/A")])

    elements.append(_make_table(data, col_widths=[120, 350]))

    # Top detections
    detections = vt_data.get("engine_detections", [])
    if detections:
        elements.append(Paragraph("Engine Detections", styles["h2"]))
        det_data = [["Engine", "Detection"]]
        for det in detections[:20]:
            det_data.append([det.get("engine", ""), det.get("result", "")])
        elements.append(_make_table(det_data, col_widths=[150, 320]))

    return elements


def _build_footer(styles) -> list:
    """Build report footer."""
    elements = []
    elements.append(Spacer(1, 15 * mm))
    elements.append(HRFlowable(width="100%", color=TABLE_BORDER, thickness=1))
    elements.append(Spacer(1, 3 * mm))
    elements.append(Paragraph(
        f"Generated by {settings.APP_NAME} v{settings.APP_VERSION} | "
        f"{datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')} | "
        f"For research and educational purposes only.",
        ParagraphStyle("Footer", fontSize=7, textColor=TEXT_GRAY, alignment=TA_CENTER)
    ))
    return elements
