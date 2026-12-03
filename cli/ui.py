"""Rich terminal UI rendering for MalTrace."""

from datetime import datetime, timezone

from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()


def print_banner() -> None:
    content = Text(justify="center")
    title = Text("MALTRACE", style="bold bright_white")
    subtitle = Text("Static Malware Analysis Tool", style="bright_cyan")

    content.append(title)
    content.append("\n")
    content.append(subtitle)

    panel = Panel(
        content,
        title="[bold bright_blue]Security Analysis Tool[/bold bright_blue]",
        expand=False,
        border_style="bright_blue",
        padding=(1, 4),
    )
    console.print(Align.center(panel))


def print_file_info(file_info) -> None:
    table = Table(show_header=False, box=None)
    table.add_row(
        "[bold white]File Info[/bold white]",
        f"[bright_cyan]{escape(str(file_info))}[/bright_cyan]",
    )
    panel = Panel(
        table,
        title="[bold bright_blue]File Information[/bold bright_blue]",
        expand=False,
        border_style="bright_blue",
    )
    console.print(Align.center(panel))


def print_hashes(hashes: dict[str, str]) -> None:
    table = Table(show_header=True, header_style="bold bright_cyan", box=None)
    table.add_column("Hash Type", style="bold white")
    table.add_column("Hash Value", style="bright_cyan", overflow="fold")

    for name, value in hashes.items():
        table.add_row(escape(str(name).upper()), escape(str(value)))

    panel = Panel(
        table,
        title="[bold bright_blue]Cryptographic Hashes[/bold bright_blue]",
        expand=False,
        border_style="bright_blue",
    )
    console.print(Align.center(panel))


def print_virustotal_result(vt_data: dict) -> None:
    table = Table(show_header=False, box=None)
    status = vt_data.get("status", "N/A")
    if status == "error":
        table.add_row(
            "[bold red]✖ VirusTotal Error[/bold red]",
            f"[red]{escape(str(vt_data.get('error', 'Unknown error')))}[/red]",
        )
    elif status == "not_found":
        table.add_row(
            "[bold yellow]⚠ NOT FOUND[/bold yellow]",
            "[yellow]File not found in VirusTotal database.[/yellow]",
        )
        if vt_data.get("sha256"):
            table.add_row(
                "[bold white]SHA256[/bold white]",
                f"[dim]{escape(str(vt_data['sha256']))}[/dim]",
            )
    elif status == "found":
        malicious_count = vt_data.get("malicious", 0)
        total_count = vt_data.get("total_engines", 0)
        suspicious_count = vt_data.get("suspicious", 0)

        if malicious_count > 0:
            detection = (
                f"[bold red]● MALICIOUS[/bold red] "
                f"[red]({malicious_count}/{total_count})[/red]"
            )
        elif suspicious_count > 0:
            detection = (
                f"[bold yellow]● SUSPICIOUS[/bold yellow] "
                f"[yellow]({suspicious_count}/{total_count})[/yellow]"
            )
        else:
            undetected_count = vt_data.get("undetected", 0)
            detection = (
                f"[bold green]● UNDETECTED[/bold green] "
                f"[green]({undetected_count}/{total_count})[/green]"
            )
        table.add_row("[bold white]VirusTotal Detection[/bold white]", detection)
        table.add_row(
            "[bold white]Permanent Link[/bold white]",
            f"[dim]{escape(str(vt_data.get('permalink', 'N/A')))}[/dim]",
        )

    panel = Panel(
        table,
        title="[bold bright_blue]VirusTotal Analysis[/bold bright_blue]",
        expand=False,
        border_style="bright_blue",
    )
    console.print(Align.center(panel))


def print_pe_analysis(pe_data: dict) -> None:
    if "error" in pe_data:
        table = Table(show_header=False, box=None)
        table.add_row(
            "[bold red]✖ PE Error:[/bold red] ",
            f"[red]{escape(str(pe_data['error']))}[/red]",
        )
        panel = Panel(
            table,
            title="[bold red]PE Analysis[/bold red]",
            expand=False,
            border_style="red",
        )
        console.print(Align.center(panel))
        return

    header_table = Table(show_header=False, box=None)
    header_table.add_row(
        "[bold white]Entry Point[/bold white]",
        f"[bright_cyan]{escape(str(pe_data.get('entry_point', 'N/A')))}[/bright_cyan]",
    )
    header_table.add_row(
        "[bold white]Image Base[/bold white]",
        f"[bright_cyan]{escape(str(pe_data.get('image_base', 'N/A')))}[/bright_cyan]",
    )
    header_table.add_row(
        "[bold white]Machine[/bold white]",
        f"[bright_cyan]{escape(str(pe_data.get('machine', 'N/A')))}[/bright_cyan]",
    )
    header_table.add_row(
        "[bold white]Number of Sections[/bold white]",
        f"[bright_cyan]{escape(str(pe_data.get('number_of_sections', 'N/A')))}[/bright_cyan]",
    )
    timestamp = pe_data.get("timestamp", 0)
    if timestamp:
        ts_str = datetime.fromtimestamp(timestamp, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        header_table.add_row(
            "[bold white]Timestamp[/bold white]",
            f"[bright_cyan]{ts_str}[/bright_cyan]",
        )
    else:
        header_table.add_row(
            "[bold white]Timestamp[/bold white]",
            "[bright_cyan]N/A[/bright_cyan]",
        )
    header_table.add_row(
        "[bold white]Overlay Size[/bold white]",
        f"[bright_cyan]{escape(str(pe_data.get('overlay_size', 'N/A')))}[/bright_cyan]",
    )

    panel = Panel(
        header_table,
        title="[bold bright_blue]PE Header Information[/bold bright_blue]",
        expand=False,
        border_style="bright_blue",
    )
    console.print(Align.center(panel))

    sections = pe_data.get("sections", [])
    if sections:
        section_table = Table(
            show_header=True, box=None, header_style="bold bright_cyan"
        )
        section_table.add_column("Section Name", style="bold white")
        section_table.add_column("Virtual Address", style="bright_cyan")
        section_table.add_column("Virtual Size", style="bright_cyan")
        section_table.add_column("Raw Size", style="bright_cyan")
        section_table.add_column("Entropy", justify="center", style="bright_cyan")

        for section in sections:
            entropy = section.get("entropy", 0)
            if entropy > 7.0:
                entropy_str = f"[bold yellow]⚠ {entropy:.2f}[/bold yellow]"
            else:
                entropy_str = f"[green]{entropy:.2f}[/green]"

            section_table.add_row(
                escape(str(section.get("name", "N/A"))),
                escape(str(section.get("virtual_address", 0))),
                escape(str(section.get("virtual_size", 0))),
                escape(str(section.get("raw_size", 0))),
                entropy_str,
            )
        section_panel = Panel(
            section_table,
            title="[bold bright_blue]PE Sections[/bold bright_blue]",
            expand=False,
            border_style="bright_blue",
        )
        console.print(Align.center(section_panel))

    imports = pe_data.get("imports", [])
    if imports:
        import_table = Table(
            show_header=True, header_style="bold bright_cyan", box=None
        )
        import_table.add_column("DLL Name", style="bold white")
        import_table.add_column("Functions")
        import_table.add_column("Function Count", justify="center", style="bold cyan")

        for dll in imports:
            functions = dll.get("functions", [])
            sample = ", ".join(escape(str(function)) for function in functions[:10]) + (
                ",..." if len(functions) > 10 else ""
            )
            import_table.add_row(
                escape(str(dll.get("dll", "N/A"))), sample, str(len(functions))
            )
        import_panel = Panel(
            import_table,
            title="[bold bright_blue]PE Imports[/bold bright_blue]",
            expand=False,
            border_style="bright_blue",
        )
        console.print(Align.center(import_panel))

    exports = pe_data.get("exports", [])
    if exports:
        export_sample = ", ".join(escape(str(export)) for export in exports[:10]) + (
            ",..." if len(exports) > 10 else ""
        )
        export_panel = Panel(
            f"[bright_cyan]{export_sample}[/bright_cyan]",
            title="[bold bright_blue]PE Exports[/bold bright_blue]",
            expand=False,
            border_style="bright_blue",
        )
        console.print(Align.center(export_panel))

    resources = pe_data.get("resources", [])
    if resources:
        resources_table = Table(
            show_header=True, header_style="bold bright_cyan", box=None
        )
        resources_table.add_column("Type", style="bold white")
        resources_table.add_column("ID", style="bright_cyan")
        resources_table.add_column("Language", style="bright_cyan")
        resources_table.add_column("Size", style="bright_cyan", justify="center")

        for res in resources:
            resources_table.add_row(
                escape(str(res.get("type", "N/A"))),
                escape(str(res.get("id", "N/A"))),
                escape(str(res.get("language", "N/A"))),
                escape(str(res.get("size", 0))),
            )

        resources_panel = Panel(
            resources_table,
            title=f"[bold bright_blue]PE Resources - {len(resources)} Entries[/bold bright_blue]",
            expand=False,
            border_style="bright_blue",
        )
        console.print(Align.center(resources_panel))


def print_iocs(iocs: dict) -> None:
    labels = {
        "ips": "IPs",
        "urls": "URLs",
        "registry_keys": "Registry Keys",
        "file_paths": "File Paths",
        "powershell_commands": "PowerShell Commands",
        "emails": "Emails",
    }
    table = Table(show_header=True, header_style="bold bright_cyan", box=None)
    table.add_column("Type", style="bold white")
    table.add_column("Count", justify="right", style="bright_cyan")
    table.add_column("Indicators")
    for ioc_type, value in iocs.items():
        if not value:
            continue

        label = labels.get(ioc_type, str(ioc_type))
        count = len(value)
        sample = ", ".join(escape(str(item)) for item in value[:5]) + (
            ",..." if count > 5 else ""
        )
        table.add_row(escape(label), str(count), sample)
    if not any(iocs.values()):
        table.add_row(
            "[dim]None[/dim]",
            "[dim]0[/dim]",
            "[dim]No indicators discovered[/dim]",
        )
    panel = Panel(
        table,
        title="[bold bright_blue]IOC Extraction[/bold bright_blue]",
        border_style="bright_blue",
        expand=False,
    )
    console.print(Align.center(panel))


def print_yara_results(yara_data, is_valid_yara_dir, yara_dir, default_yara) -> None:
    table_dir = Table(show_header=False, box=None)
    if not is_valid_yara_dir:
        table_dir.add_row(
            "[bold yellow]⚠ Warning[/bold yellow]",
            f"[yellow]The specified YARA rules directory '{escape(str(yara_dir))}' is invalid.[/yellow]",
        )
        table_dir.add_row(
            "[green]Info[/green]",
            f"[green]Using default directory {escape(str(default_yara))}[/green]",
        )
    else:
        table_dir.add_row(
            "[bold]YARA Rules Directory[/bold]", escape(str(yara_dir))
        )
    panel = Panel(
        table_dir,
        title="[bold]YARA Analysis[/bold]",
        border_style="cyan",
        expand=False,
    )
    console.print(Align.center(panel))

    errors = yara_data.get("errors", [])
    if errors:
        error_table = Table(show_header=True, box=None, header_style="bold red")
        error_table.add_column("Status", style="bold red")
        error_table.add_column("Error", style="red")

        for error in errors:
            error_table.add_row("✖ Error", escape(str(error)))
        panel = Panel(
            error_table,
            title="[bold red]YARA Rule Errors[/bold red]",
            border_style="red",
            expand=False,
        )
        console.print(Align.center(panel))

    matched_rules = yara_data.get("matched_rules", [])
    count = yara_data.get("count", 0)
    if not matched_rules:
        no_match_table = Table(show_header=False, box=None)
        no_match_table.add_row(
            "[bold green]Status[/bold green]",
            "[green]No YARA rules matched.[/green]",
        )
        panel = Panel(
            no_match_table,
            title="[bold bright_blue]YARA Rule Matches[/bold bright_blue]",
            border_style="bright_blue",
            expand=False,
        )
        console.print(Align.center(panel))
        return

    table = Table(show_header=True, header_style="bold bright_cyan", box=None)
    table.add_column("Rule Name", style="bold white")
    table.add_column("Severity", justify="center", style="bold")
    table.add_column("Namespace", style="bright_cyan")
    table.add_column("Tags", style="bright_cyan")
    table.add_column("Matched Strings", style="bright_cyan")

    for match in matched_rules:
        rule_name = escape(str(match.get("rule", "N/A")))
        namespace = escape(str(match.get("namespace", "N/A")))
        tags = ", ".join(escape(str(tag)) for tag in match.get("tags", []))
        matched_strings_summary = match.get("matched_strings_summary", [])

        matched_strings = ", ".join(
            f"{escape(str(item['string']))} (x{item['count']})"
            if item["count"] > 1
            else escape(str(item["string"]))
            for item in matched_strings_summary
        )

        meta = match.get("meta", {})
        severity = str(meta.get("severity", "N/A"))
        severity_display = escape(severity)
        severity_lower = severity.lower()

        if severity_lower == "high":
            severity_str = f"[bold red]● {severity_display}[/bold red]"
        elif severity_lower == "medium":
            severity_str = f"[bold yellow]● {severity_display}[/bold yellow]"
        elif severity_lower == "low":
            severity_str = f"[bold green]● {severity_display}[/bold green]"
        else:
            severity_str = f"[bold bright_cyan]● {severity_display}[/bold bright_cyan]"

        table.add_row(rule_name, severity_str, namespace, tags, matched_strings)
    panel = Panel(
        table,
        title=f"[bold bright_blue]YARA Rule Matches - {count} Rules Matched[/bold bright_blue]",
        border_style="bright_blue",
        expand=False,
    )
    console.print(Align.center(panel))


def print_packing_results(packing_data: dict) -> None:
    if not packing_data.get("is_pe", False):
        error_table = Table(show_header=True, header_style="bold red", box=None)
        error_table.add_column("Status", style="bold red")
        error_table.add_column("Error", style="red")

        for error in packing_data.get("errors", []):
            error_table.add_row(
                "✖ Error",
                escape(str(error.get("error", "Unknown error"))),
            )

        panel = Panel(
            error_table,
            title="[bold red]Packing Detection Errors[/bold red]",
            border_style="red",
            expand=False,
        )
        console.print(Align.center(panel))
        return

    score = packing_data.get("score", 0)
    level = str(packing_data.get("level", "N/A"))
    level_display = escape(level)

    if level in ("Critical", "High"):
        level_str = f"[bold red]● {level_display}[/bold red]"
    elif level == "Medium":
        level_str = f"[bold yellow]● {level_display}[/bold yellow]"
    elif level == "Low":
        level_str = f"[bold green]● {level_display}[/bold green]"
    else:
        level_str = f"[bright_cyan]● {level_display}[/bright_cyan]"

    table = Table(show_header=False, box=None)
    table.add_column("Property", style="bold white")
    table.add_column("Value", style="bright_cyan")

    table.add_row("Packing Score", f"{score:.2f}/100")
    table.add_row("Packing Level", level_str)
    table.add_row("Total Sections", str(packing_data.get("total_sections", "N/A")))

    yara_matched = packing_data.get("yara_matched", [])
    table.add_row("YARA Packing Matches", str(len(yara_matched)))

    panel = Panel(
        table,
        title="[bold bright_blue]Packing Detection Results[/bold bright_blue]",
        border_style="bright_blue",
        expand=False,
    )
    console.print(Align.center(panel))

    high_entropy_sections = packing_data.get("high_entropy_sections", [])
    if high_entropy_sections:
        table_entropy = Table(
            show_header=True, header_style="bold bright_cyan", box=None
        )
        table_entropy.add_column("Section Name", style="bold white")
        table_entropy.add_column("Entropy", style="yellow", justify="center")

        for section in high_entropy_sections:
            table_entropy.add_row(
                escape(str(section.get("name", "N/A"))),
                f"[bold yellow]⚠ {section.get('entropy', 0):.2f}[/bold yellow]",
            )

        panel_entropy = Panel(
            table_entropy,
            title="[bold bright_blue]High Entropy Sections[/bold bright_blue]",
            border_style="bright_blue",
            expand=False,
        )
        console.print(Align.center(panel_entropy))

    if yara_matched:
        table_yara = Table(show_header=True, header_style="bold bright_cyan", box=None)
        table_yara.add_column("YARA Rule Name", style="bold white")
        table_yara.add_column("Namespace", style="bright_cyan")
        table_yara.add_column("Severity", style="bold", justify="center")
        table_yara.add_column("Tags", style="bright_cyan")

        for match in yara_matched:
            rule_name = escape(str(match.get("rule", "N/A")))
            namespace = escape(str(match.get("namespace", "N/A")))
            meta = match.get("meta", {})
            severity = str(meta.get("severity", "N/A"))
            severity_display = escape(severity)
            tags = ", ".join(escape(str(tag)) for tag in match.get("tags", []))

            severity_lower = severity.lower()
            if severity_lower == "high":
                severity_str = f"[bold red]● {severity_display}[/bold red]"
            elif severity_lower == "medium":
                severity_str = f"[bold yellow]● {severity_display}[/bold yellow]"
            elif severity_lower == "low":
                severity_str = f"[bold green]● {severity_display}[/bold green]"
            else:
                severity_str = f"[bold bright_cyan]● {severity_display}[/bold bright_cyan]"

            table_yara.add_row(rule_name, namespace, severity_str, tags)

        panel_yara = Panel(
            table_yara,
            title="[bold bright_blue]YARA Packing Matches[/bold bright_blue]",
            border_style="bright_blue",
            expand=False,
        )
        console.print(Align.center(panel_yara))

    errors = packing_data.get("errors", [])
    if errors:
        table_errors = Table(show_header=True, header_style="bold red", box=None)
        table_errors.add_column("Status", style="bold red")
        table_errors.add_column("Error", style="red")

        for error in errors:
            table_errors.add_row(
                "✖ Error",
                escape(str(error.get("error", "Unknown error"))),
            )
        panel_errors = Panel(
            table_errors,
            title="[bold red]Packing Detection Errors[/bold red]",
            border_style="red",
            expand=False,
        )
        console.print(Align.center(panel_errors))


def print_ai(ai_data: dict) -> None:
    """Display the AI analysis results in formatted Rich panels."""
    if not ai_data:
        print_error("No AI analysis results available.")
        return

    assessment = ai_data.get("assessment")
    if not isinstance(assessment, dict):
        print_error("No AI analysis results available.")
        return

    model = escape(str(ai_data.get("model", "N/A")))
    ai_result = assessment.get("ai_analysis")
    if not isinstance(ai_result, dict):
        print_error("No AI analysis results available.")
        return

    verdict = str(ai_result.get("verdict") or "N/A")
    confidence = str(ai_result.get("confidence") or "N/A")
    summary = str(ai_result.get("summary") or "N/A")

    verdict_lower = verdict.lower()
    confidence_lower = confidence.lower()

    if verdict_lower == "malicious":
        verdict_str = f"[bold red]● {escape(verdict)}[/bold red]"
    elif verdict_lower == "suspicious":
        verdict_str = f"[bold yellow]● {escape(verdict)}[/bold yellow]"
    elif verdict_lower == "no_significant_indicators":
        verdict_str = f"[bold green]● {escape(verdict)}[/bold green]"
    elif verdict_lower == "inconclusive":
        verdict_str = f"[bold bright_cyan]● {escape(verdict)}[/bold bright_cyan]"
    else:
        verdict_str = f"[bold white]● {escape(verdict)}[/bold white]"

    if confidence_lower == "high":
        confidence_str = f"[bold red]{escape(confidence)}[/bold red]"
    elif confidence_lower == "medium":
        confidence_str = f"[bold yellow]{escape(confidence)}[/bold yellow]"
    elif confidence_lower == "low":
        confidence_str = f"[bold green]{escape(confidence)}[/bold green]"
    else:
        confidence_str = f"[bold white]{escape(confidence)}[/bold white]"

    table = Table(show_header=False, box=None)
    table.add_column("Property", style="bold white")
    table.add_column("Value", style="bright_cyan")

    table.add_row("Verdict", verdict_str)
    table.add_row("Confidence", confidence_str)
    table.add_row("Summary", escape(summary))

    panel = Panel(
        table,
        title=f"[bold bright_blue]AI Analysis Results - {model}[/bold bright_blue]",
        border_style="bright_blue",
        expand=False,
    )
    console.print(Align.center(panel))

    file_info = assessment.get("file_info", {})
    file_name = ai_result.get("filename", "N/A")
    file_info_table = Table(
        show_header=True, header_style="bold bright_cyan", box=None
    )
    file_info_table.add_column("Property", style="bold white")
    file_info_table.add_column("Value", style="bright_cyan")

    if file_info:
        file_info_table.add_row("File Name", escape(str(file_name)))
        file_info_table.add_row(
            "File Size", escape(str(file_info.get("size", "unknown")))
        )
        hashes = file_info.get("hashes", {})
        file_info_table.add_row("MD5", escape(str(hashes.get("md5", "unknown"))))
        file_info_table.add_row("SHA-1", escape(str(hashes.get("sha1", "unknown"))))
        file_info_table.add_row(
            "SHA-256", escape(str(hashes.get("sha256", "unknown")))
        )

    file_info_panel = Panel(
        file_info_table,
        title="[bold bright_blue]File Information[/bold bright_blue]",
        border_style="bright_blue",
        expand=False,
    )
    console.print(Align.center(file_info_panel))

    findings = assessment.get("findings", [])
    if findings:
        findings_table = Table(
            show_header=True, header_style="bold bright_cyan", box=None
        )
        findings_table.add_column("Title", style="bold white")
        findings_table.add_column("Category", style="bright_cyan")
        findings_table.add_column("Severity", justify="center")
        findings_table.add_column("Confidence", justify="center")

        for finding in findings:
            title = escape(str(finding.get("title") or "N/A"))
            category = escape(str(finding.get("category") or "N/A"))
            severity = str(finding.get("severity") or "N/A")
            f_confidence = str(finding.get("confidence") or "N/A")

            severity_lower = severity.lower()
            f_confidence_lower = f_confidence.lower()

            if severity_lower == "critical":
                severity_str = f"[bold red]● {escape(severity)}[/bold red]"
            elif severity_lower == "high":
                severity_str = f"[red]● {escape(severity)}[/red]"
            elif severity_lower == "medium":
                severity_str = f"[bold yellow]● {escape(severity)}[/bold yellow]"
            elif severity_lower == "low":
                severity_str = f"[bold green]● {escape(severity)}[/bold green]"
            else:
                severity_str = f"[bold white]● {escape(severity)}[/bold white]"

            if f_confidence_lower == "high":
                f_confidence_str = f"[bold red]{escape(f_confidence)}[/bold red]"
            elif f_confidence_lower == "medium":
                f_confidence_str = f"[bold yellow]{escape(f_confidence)}[/bold yellow]"
            elif f_confidence_lower == "low":
                f_confidence_str = f"[bold green]{escape(f_confidence)}[/bold green]"
            else:
                f_confidence_str = f"[bold white]{escape(f_confidence)}[/bold white]"

            findings_table.add_row(
                title,
                category,
                severity_str,
                f_confidence_str,
            )

        findings_panel = Panel(
            findings_table,
            title="[bold bright_blue]AI Findings[/bold bright_blue]",
            border_style="bright_blue",
            expand=False,
        )
        console.print(Align.center(findings_panel))

        for index, finding in enumerate(findings, start=1):
            title = escape(str(finding.get("title") or "N/A"))
            category = escape(str(finding.get("category") or "N/A"))
            interpretation = escape(str(finding.get("interpretation") or "N/A"))
            limitations = escape(str(finding.get("limitations") or "N/A"))
            detail_table = Table(show_header=False, box=None)
            detail_table.add_column("Property", style="bold white", width=16)
            detail_table.add_column("Value", style="bright_cyan")

            detail_table.add_row("Title", title)
            detail_table.add_row("Category", category)
            detail_table.add_row("Interpretation", interpretation)
            detail_table.add_row("Limitations", limitations)

            evidence = finding.get("evidence", [])
            if evidence:
                evidence_text = ""
                for item in evidence:
                    source = escape(str(item.get("source", "N/A")).upper())
                    detail = escape(str(item.get("detail", "N/A")))
                    evidence_text += (
                        f"[bold bright_cyan]{source}:[/bold bright_cyan] {detail}\n"
                    )
                detail_table.add_row("Evidence", evidence_text.rstrip())

            panel = Panel(
                detail_table,
                title=f"[bold bright_blue]Finding {index}: {title}[/bold bright_blue]",
                border_style="bright_blue",
                expand=False,
            )
            console.print(Align.center(panel))

    section_assessments = assessment.get("section_assessments", {})
    if section_assessments:
        table = Table(
            show_header=True,
            header_style="bold bright_cyan",
            box=None,
        )
        table.add_column("Section", style="bold white")
        table.add_column("Assessment", style="bright_cyan")

        section_names = {
            "virustotal": "VirusTotal",
            "pe": "PE Analysis",
            "yara": "YARA",
            "packing": "Packing",
            "iocs": "IOCs",
        }

        for key, label in section_names.items():
            if key in section_assessments:
                assessment_text = section_assessments.get(key)
                table.add_row(label, escape(str(assessment_text or "N/A")))

        panel = Panel(
            table,
            title="[bold bright_blue]Section Assessments[/bold bright_blue]",
            border_style="bright_blue",
            expand=False,
        )
        console.print(Align.center(panel))

    limitations = assessment.get("limitations", [])
    if limitations:
        table = Table(show_header=False, box=None)
        table.add_column("Limitations", style="yellow")
        for limitation in limitations:
            table.add_row(f"⚠ {escape(str(limitation))}")
        panel = Panel(
            table,
            title="[bold yellow]Analysis Limitations[/bold yellow]",
            border_style="yellow",
            expand=False,
        )
        console.print(Align.center(panel))

    recommendations = assessment.get("recommendations", [])
    if recommendations:
        table = Table(show_header=False, box=None)
        table.add_column("Recommendations", style="bright_cyan")
        for recommendation in recommendations:
            table.add_row(f"• {escape(str(recommendation))}")
        panel = Panel(
            table,
            title="[bold bright_blue]Recommendations[/bold bright_blue]",
            border_style="bright_blue",
            expand=False,
        )
        console.print(Align.center(panel))


def print_error(message: str) -> None:
    panel = Panel(
        f"[bold red]{escape(str(message))}[/bold red]",
        title="[bold red]Error[/bold red]",
        border_style="red",
        expand=False,
    )
    console.print(Align.center(panel))


def print_info(message: str) -> None:
    panel = Panel(
        f"[bold green]✓ {escape(str(message))}[/bold green]",
        title="[bold bright_blue]Info[/bold bright_blue]",
        border_style="bright_blue",
        expand=False,
    )
    console.print(Align.center(panel))
