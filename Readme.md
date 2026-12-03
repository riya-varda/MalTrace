# MalTrace

A Python CLI for static malware analysis, primarily targeting Windows Portable Executable (PE) files. **MalTrace** automates file identification, cryptographic hashing, PE structure inspection, Indicator of Compromise (IOC) extraction, YARA rule scanning, packing estimation, optional VirusTotal hash reputation lookups, and optional Google Gemini AI assessments with HTML/JSON reporting.

> **Note:** MalTrace performs static analysis only. It never executes or loads the analyzed sample as a running program.

---

## Overview

MalTrace combines common static malware triage steps into a single automated workflow:

- File type identification (`python-magic`).
- MD5, SHA1, and SHA256 cryptographic hashes.
- PE headers, sections, section entropy, imports, exports, resources, and overlay size.
- Validated IOC extraction (IPv4 addresses, URLs, email addresses, file paths, registry keys, and PowerShell commands).
- YARA rule scanning with built-in or custom rule directories.
- Packing and obfuscation heuristics via section entropy and YARA rules.
- Optional hash-only VirusTotal reputation lookups.
- Optional Google Gemini AI assessment and standalone HTML report generation.
- Structured JSON export.

---

## Analysis Pipeline

![MalTrace Architecture](docs/images/app-flowchart.png)

---

## Installation

Python **3.11 or newer** is required.

### 1. Clone the repository

```bash
git clone https://github.com/riya-varda/MalTrace.git
cd MalTrace
```

### 2. Create and activate a virtual environment

```bash
python -m venv .venv
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux/macOS:

```bash
source .venv/bin/activate
```

### 3. Install MalTrace

```bash
python -m pip install -e .
```

For development and testing, install the `dev` extra:

```bash
python -m pip install -e ".[dev]"
```

### 4. Optional API configuration

Local static analysis requires no API keys. For VirusTotal or Gemini features, copy `.env.example` to `.env` in the repository root and set `VT_API_KEY` and/or `GEMINI_API_KEY`. Keep `.env` private and never commit it. You can also pass keys via CLI flags (`--vt-key`, `--gemini-api-key`).

---

## Usage

After installation (`pip install -e .`), you can run either `maltrace` or `python cli/main.py` from the repository root:

```bash
maltrace --help
```

Run selected local static analysis modules without contacting external services:

```bash
maltrace path/to/sample.exe --hashes --pe --ioc --yara --packing
```

Run all static analysis modules (excluding AI analysis):

```bash
maltrace path/to/sample.exe --all
```

> `--all` performs a VirusTotal hash lookup only when a VirusTotal API key is configured. If no module flags are passed, MalTrace defaults to `--all`.

Export structured JSON results to `reports/`:

```bash
maltrace path/to/sample.exe --all --json
```

Request a Gemini AI assessment and generate a standalone HTML report:

```bash
maltrace path/to/sample.exe --ai --ai-report
```

### Interactive Web Frontend

Launch the local web workbench (binds to `127.0.0.1:8765` by default):

```bash
maltrace --web
```

Or directly via:

```bash
maltrace-web
# or
python web/server.py
```

The web workbench lets you drag and drop a sample, toggle analysis modules, inspect PE sections/imports/entropy bars, filter IOCs/YARA matches/strings, optionally run VirusTotal and Gemini AI assessments, and export JSON or HTML reports.

See [`docs/usage.md`](docs/usage.md) for full CLI option reference and examples.

---

## Command-Line Options

| Option | Description |
| --- | --- |
| `file` | Path to the file to analyze. |
| `--type` | Detect and display the file type. |
| `--size` | Display the file size. |
| `--hashes` | Calculate MD5, SHA1, and SHA256 hashes. |
| `--pe` | Inspect PE headers, sections, imports, exports, resources, and overlay data. |
| `--ioc` | Extract IPv4 addresses, URLs, email addresses, file paths, registry keys, and PowerShell commands. |
| `--yara` | Scan with YARA rules. |
| `--yara-rules-dir DIR` | Use a custom YARA rules directory instead of `core/rules/`. |
| `--packing` | Estimate packing indicators using PE section entropy and `packed_pe.yar`. |
| `--all` | Run all static analysis modules (excludes AI analysis). |
| `--vt` | Query VirusTotal using the SHA256 hash. Requires `VT_API_KEY` or `--vt-key`. |
| `--vt-key KEY` | Provide a VirusTotal API key (implies `--vt`). |
| `--json` | Write JSON output to `reports/<input-filename>-analysis.json`. |
| `--ai` | Run full static analysis and request a Gemini assessment. |
| `--gemini-api-key KEY` | Provide a Gemini API key (implies `--ai`). |
| `--gemini-model NAME` | Select the Gemini model (default: `gemini-2.5-flash`). |
| `--gemini-fallback-models LIST` | Comma-separated fallback models (default: `gemini-2.5-flash-lite,gemini-2.0-flash`). |
| `--ai-report` | Generate an HTML report at `reports/<input-filename>-ai-report.html`. |

---

## Running Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Tests are fully offline and deterministic, using synthetic fixtures and mocks without executing samples or making real network calls.

---

## Project Structure

```text
.
|-- ai/                  # AI input normalization, Gemini client, and HTML report generator
|-- cli/                 # argparse CLI entry point and Rich terminal UI
|-- core/                # static analysis engine, string/IOC extractor, and VirusTotal client
|   `-- rules/           # bundled YARA rules
|-- docs/                # usage guide and architecture diagrams
|-- gui/                 # placeholder for future desktop GUI
|-- web/                 # interactive localhost web workbench (server + static UI)
|-- tests/               # pytest test suite and synthetic PE builder
|-- .github/             # CI workflow and issue/PR templates
|-- pyproject.toml       # package metadata, dependencies, and console script entry point
|-- pytest.ini           # pytest configuration
|-- Readme.md
`-- LICENSE
```

---

## Security Considerations

- MalTrace performs static analysis only; it reads bytes from disk and never executes the target binary.
- VirusTotal queries use only the file SHA256 hash; the binary is never uploaded.
- When `--ai` is enabled, structured static metadata (hashes, PE structure, YARA matches, IOCs, packing score) is sent to Google Gemini; raw executable bytes are not sent.
- Store API keys in `.env` or environment variables and never commit credentials or generated reports.
- Treat analyzed binaries, extracted strings/IOCs, YARA metadata, and AI output as untrusted data.

---

## Disclaimer

This project is intended for **educational, research, and authorized cybersecurity analysis purposes only**. Always handle suspicious binaries inside an isolated, controlled environment.

---

## License

Licensed under the **MIT License**. See [`LICENSE`](LICENSE).
