# ============================================
# MalRes - Command Line Interface
# Terminal-based malware analysis using Typer + Rich
# ============================================

import os
import sys
import json
import asyncio
from pathlib import Path

# Enforce UTF-8 encoding for standard output on Windows
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.text import Text
from rich import box

# Add project root to path for imports
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.app.analyzers.analysis_engine import AnalysisEngine
from backend.app.integrations.virustotal import VirusTotalClient
from backend.app.reporting.json_report import generate_json_report
from backend.app.reporting.pdf_report import generate_pdf_report
from backend.app.utils.logging_config import setup_logging

app = typer.Typer(
    name="malres",
    help="🔬 MalRes - Malware Research System\n\nProfessional malware analysis from your terminal.",
    add_completion=False,
    rich_markup_mode="rich",
)
console = Console()


# ============================================
# ASCII Banner
# ============================================
BANNER = """
[bold cyan]
 ███╗   ███╗ █████╗ ██╗     ██████╗ ███████╗███████╗
 ████╗ ████║██╔══██╗██║     ██╔══██╗██╔════╝██╔════╝
 ██╔████╔██║███████║██║     ██████╔╝█████╗  ███████╗
 ██║╚██╔╝██║██╔══██║██║     ██╔══██╗██╔══╝  ╚════██║
 ██║ ╚═╝ ██║██║  ██║███████╗██║  ██║███████╗███████║
 ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝
[/bold cyan]
[dim]Malware Research System v1.0.0 | For research & education only[/dim]
"""


def _get_risk_color(score: float) -> str:
    """Get Rich color based on risk score."""
    if score >= 7.5:
        return "bold red"
    elif score >= 5.0:
        return "bold yellow"
    elif score >= 2.5:
        return "bold orange3"
    else:
        return "bold green"


# ============================================
# ANALYZE Command
# ============================================

@app.command()
def analyze(
    file_path: str = typer.Argument(..., help="Path to the file to analyze"),
    output: str = typer.Option(None, "--output", "-o", help="Save JSON results to file"),
    pdf: str = typer.Option(None, "--pdf", help="Save PDF report to file"),
    no_vt: bool = typer.Option(False, "--no-vt", help="Skip VirusTotal lookup"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output"),
):
    """
    🔍 Analyze a suspicious file for malware indicators.
    
    Performs static analysis including hash calculation, PE parsing,
    string extraction, entropy analysis, YARA scanning, and MITRE mapping.
    """
    if not quiet:
        console.print(BANNER)

    # Validate file exists
    if not os.path.exists(file_path):
        console.print(f"[bold red]Error:[/] File not found: {file_path}")
        raise typer.Exit(code=1)

    file_path = os.path.abspath(file_path)
    filename = os.path.basename(file_path)
    file_size = os.path.getsize(file_path)

    # Safety warning
    console.print(Panel(
        "[bold red]⚠️  WARNING: DO NOT execute suspicious files outside an isolated sandbox![/]\n"
        "[dim]Use a VM or Docker container for dynamic analysis.[/dim]",
        title="Safety Notice",
        border_style="red",
    ))

    console.print(f"\n[bold]Target:[/] {filename}")
    console.print(f"[bold]Size:[/] {file_size:,} bytes ({file_size/1024:.1f} KB)")
    console.print()

    # Run analysis with progress display
    setup_logging(log_level="WARNING")  # Suppress logs in CLI mode
    engine = AnalysisEngine()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:
        task = progress.add_task("Analyzing...", total=100)

        async def progress_callback(step, status, message, percent):
            progress.update(task, completed=percent, description=message)

        async def run():
            return await engine.run_analysis(
                file_path=file_path,
                original_filename=filename,
                progress_callback=progress_callback
            )

        results = asyncio.run(run())

    # VirusTotal lookup
    if not no_vt:
        hashes = results.get("analysis_results", {}).get("hash_calculator", {})
        if hashes.get("success"):
            sha256 = hashes.get("data", {}).get("sha256")
            if sha256:
                console.print("\n[dim]Querying VirusTotal...[/dim]")
                vt_result = asyncio.run(vt_client.lookup_hash(sha256))
                results["virustotal"] = vt_result

    # Display results
    _display_results(results)

    # Save JSON output
    if output:
        report_json = generate_json_report(results)
        with open(output, "w", encoding="utf-8") as f:
            f.write(report_json)
        console.print(f"\n[green]✓[/] JSON report saved: {output}")

    # Save PDF report
    if pdf:
        try:
            pdf_bytes = generate_pdf_report(results)
            with open(pdf, "wb") as f:
                f.write(pdf_bytes)
            console.print(f"[green]✓[/] PDF report saved: {pdf}")
        except Exception as e:
            console.print(f"[red]✗[/] PDF generation failed: {e}")


def _display_results(results: dict):
    """Display analysis results in a rich formatted output."""
    # Risk Score
    risk_score = results.get("risk_score", 0)
    risk_level = results.get("risk_level", "UNKNOWN")
    risk_color = _get_risk_color(risk_score)

    console.print()
    console.print(Panel(
        f"[{risk_color}]{risk_score} / 10.0  ({risk_level})[/{risk_color}]",
        title="🎯 Risk Score",
        border_style=risk_color.replace("bold ", ""),
    ))

    analysis = results.get("analysis_results", {})

    # --- Hashes ---
    hashes = analysis.get("hash_calculator", {}).get("data", {})
    if hashes:
        table = Table(title="🔑 File Hashes", box=box.ROUNDED)
        table.add_column("Algorithm", style="cyan")
        table.add_column("Hash", style="white")
        table.add_row("MD5", hashes.get("md5", "N/A"))
        table.add_row("SHA1", hashes.get("sha1", "N/A"))
        table.add_row("SHA256", hashes.get("sha256", "N/A"))
        console.print(table)

    # --- File Type ---
    file_id = analysis.get("file_identifier", {}).get("data", {})
    if file_id and not file_id.get("skipped"):
        console.print(f"\n[bold]📄 File Type:[/] {file_id.get('description', 'Unknown')} ({file_id.get('mime_type', '')})")

    # --- PE Analysis ---
    pe_data = analysis.get("pe_analyzer", {}).get("data", {})
    if pe_data and not pe_data.get("skipped") and pe_data.get("is_pe"):
        # Sections
        sections = pe_data.get("sections", [])
        if sections:
            table = Table(title="📦 PE Sections", box=box.ROUNDED)
            table.add_column("Name", style="cyan")
            table.add_column("V.Size", justify="right")
            table.add_column("Raw Size", justify="right")
            table.add_column("Entropy", justify="right")
            table.add_column("Flags")
            for s in sections:
                entropy = s.get("entropy", 0)
                e_style = "red" if entropy > 7.0 else "yellow" if entropy > 6.0 else "green"
                flags = ""
                if s.get("is_readable"): flags += "R"
                if s.get("is_writable"): flags += "W"
                if s.get("is_executable"): flags += "X"
                table.add_row(
                    s.get("name", ""),
                    str(s.get("virtual_size", 0)),
                    str(s.get("raw_size", 0)),
                    f"[{e_style}]{entropy:.2f}[/{e_style}]",
                    flags,
                )
            console.print(table)

        # Suspicious imports
        suspicious = pe_data.get("suspicious_imports", [])
        if suspicious:
            table = Table(title="⚠️ Suspicious Imports", box=box.ROUNDED)
            table.add_column("Function", style="red")
            table.add_column("DLL")
            table.add_column("Category", style="yellow")
            for s in suspicious[:15]:
                table.add_row(s.get("function"), s.get("dll"), s.get("category"))
            console.print(table)

        # Packer
        packer = pe_data.get("packer_detection", {})
        if packer.get("is_packed"):
            packers = packer.get("detected_packers", [])
            console.print(f"\n[bold red]🔒 Packer Detected:[/] {', '.join(packers) if packers else 'Unknown (high entropy)'}")

    # --- Entropy ---
    entropy = analysis.get("entropy_analyzer", {}).get("data", {})
    if entropy:
        overall = entropy.get("overall_entropy", 0)
        e_style = "red" if overall > 7.0 else "yellow" if overall > 6.0 else "green"
        console.print(f"\n[bold]📊 Overall Entropy:[/] [{e_style}]{overall:.4f} / 8.0[/{e_style}] ({entropy.get('entropy_classification', '')})")

    # --- YARA ---
    yara = analysis.get("yara_scanner", {}).get("data", {})
    if yara and yara.get("matches"):
        table = Table(title="🎯 YARA Matches", box=box.ROUNDED)
        table.add_column("Rule", style="red bold")
        table.add_column("Tags")
        for match in yara["matches"][:10]:
            table.add_row(match.get("rule"), ", ".join(match.get("tags", [])))
        console.print(table)

    # --- MITRE ---
    mitre = analysis.get("mitre_mapper", {}).get("data", {})
    if mitre and mitre.get("techniques"):
        table = Table(title="🗺️ MITRE ATT&CK Techniques", box=box.ROUNDED)
        table.add_column("ID", style="cyan")
        table.add_column("Technique")
        table.add_column("Tactic", style="yellow")
        table.add_column("Confidence")
        for tech in mitre["techniques"][:15]:
            conf = tech.get("confidence", "")
            c_style = "red" if conf == "high" else "yellow" if conf == "medium" else "dim"
            table.add_row(
                tech.get("id"),
                tech.get("name"),
                tech.get("tactic"),
                f"[{c_style}]{conf}[/{c_style}]",
            )
        console.print(table)

    # --- Strings Summary ---
    strings = analysis.get("strings_extractor", {}).get("data", {})
    if strings:
        stats = strings.get("statistics", {})
        console.print(f"\n[bold]📝 Strings:[/] {stats.get('total_ascii', 0)} ASCII | {stats.get('total_unicode', 0)} Unicode | {stats.get('total_urls', 0)} URLs | {stats.get('total_ips', 0)} IPs | {stats.get('total_suspicious', 0)} suspicious")

    # --- VirusTotal ---
    vt = results.get("virustotal", {})
    if vt and vt.get("found"):
        ratio = vt.get("detection_ratio", "N/A")
        pct = vt.get("detection_percentage", 0)
        vt_style = "red" if pct > 50 else "yellow" if pct > 10 else "green"
        console.print(f"\n[bold]🦠 VirusTotal:[/] [{vt_style}]{ratio} ({pct}% detection)[/{vt_style}]")
        console.print(f"[dim]   Link: {vt.get('permalink', '')}[/dim]")
    elif vt and not vt.get("enabled"):
        console.print("\n[dim]🦠 VirusTotal: API key not configured[/dim]")

    # --- Warnings ---
    warnings = results.get("warnings", [])
    if warnings:
        console.print()
        console.print(Panel(
            "\n".join(warnings[:10]),
            title="⚠️ Warnings",
            border_style="yellow",
        ))

    # Duration
    duration = results.get("analysis_duration_seconds", 0)
    console.print(f"\n[dim]Analysis completed in {duration:.3f} seconds[/dim]")


# ============================================
# SERVER Command
# ============================================

@app.command()
def server(
    host: str = typer.Option("0.0.0.0", "--host", "-h", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload for development"),
):
    """
    🌐 Start the MalRes web server.
    
    Launches the FastAPI backend with the web frontend.
    """
    console.print(BANNER)
    console.print(f"[bold green]Starting server on http://{host}:{port}[/]")
    console.print(f"[dim]API docs: http://localhost:{port}/docs[/dim]\n")

    import uvicorn
    uvicorn.run(
        "backend.app.main:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


# ============================================
# INFO Command
# ============================================

@app.command()
def info():
    """ℹ️ Show MalRes system information."""
    console.print(BANNER)

    table = Table(title="System Information", box=box.ROUNDED)
    table.add_column("Component", style="cyan")
    table.add_column("Status", style="green")

    # Check dependencies
    deps = {
        "pefile": "PE Analysis",
        "yara": "YARA Scanning",
        "lief": "ELF Analysis",
        "reportlab": "PDF Reports",
        "httpx": "VirusTotal API",
    }

    for module, desc in deps.items():
        try:
            __import__(module)
            table.add_row(f"{desc} ({module})", "✅ Installed")
        except ImportError:
            table.add_row(f"{desc} ({module})", "❌ Not installed")

    console.print(table)


# ============================================
# VT Client singleton for CLI
# ============================================
vt_client = VirusTotalClient()


# ============================================
# Entry Point
# ============================================

if __name__ == "__main__":
    app()
