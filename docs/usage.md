# MalTrace Usage Guide

**MalTrace** is a Python CLI tool for comprehensive static malware analysis of Windows Portable Executable (PE) files. It performs file identification, cryptographic hashing, PE structure inspection, IOC extraction, YARA scanning, packing detection, hash-only VirusTotal reputation lookups, and optional Google Gemini AI assessments and HTML reporting.

## Installation

1. Clone the repository:

```bash
git clone https://github.com/riya-varda/MalTrace.git
cd MalTrace
```

2. Install the project (Python 3.11+):

```bash
python -m pip install -e .
```

3. Configure environment variables (Optional):

Copy `.env.example` to `.env` in the repository root and set your API keys:

```env
VT_API_KEY=your_virustotal_api_key_here
GEMINI_API_KEY=your_gemini_api_key_here
```

## Usage

Run MalTrace using either the installed `maltrace` command or `python cli/main.py`:

```bash
# Complete local static analysis (plus VirusTotal if VT_API_KEY is configured)
maltrace path/to/file.exe --all

# Analyze PE headers and generate hashes only
maltrace path/to/file.exe --pe --hashes

# Run full analysis and export results to JSON
maltrace path/to/file.exe --all --json

# Pass VirusTotal API key directly via CLI
maltrace path/to/file.exe --vt --vt-key YOUR_API_KEY

# Pass Gemini API key via CLI
maltrace path/to/file.exe --ai --gemini-api-key YOUR_GEMINI_API_KEY

# Specify a primary Gemini model and fallback models
maltrace path/to/file.exe --ai --gemini-model gemini-2.5-flash --gemini-fallback-models gemini-2.5-flash-lite,gemini-2.0-flash

# Run full analysis and export both JSON and HTML report
maltrace path/to/file.exe --all --json --ai-report

# Launch the interactive web workbench on http://127.0.0.1:8765
maltrace --web

# Launch the web workbench on a custom port without opening a browser
maltrace --web --port 9000 --no-browser
```

### Analysis Flow

![MalTrace Architecture](images/app-flowchart.png)

### Command Line Arguments

| Argument | Description |
| :--- | :--- |
| `file` | Path to the target binary file. |
| `--type` | Displays file format type. |
| `--size` | Displays file size. |
| `--hashes` | Computes MD5, SHA1, and SHA256 hashes. |
| `--vt` | Queries VirusTotal for hash reputation. |
| `--vt-key` | Overrides the `.env` VirusTotal API key (implies `--vt`). |
| `--pe` | Runs detailed PE file analysis. |
| `--ioc` | Extracts IPv4 addresses, URLs, email addresses, PowerShell commands, registry keys, and file paths. |
| `--yara` | Scans file with YARA rules in the configured rules directory. |
| `--yara-rules-dir` | Path to a custom YARA rules directory (default: `core/rules/`). |
| `--packing` | Analyzes PE files for packing indicators using YARA rules and section entropy. |
| `--all` | Enables all static analysis modules (excludes AI analysis). |
| `--json` | Writes analysis results to `reports/<filename>-analysis.json`. |
| `--ai` | Runs full static analysis and requests an AI assessment via Google Gemini. |
| `--gemini-api-key` | Overrides the `.env` Gemini API key (implies `--ai`). |
| `--gemini-model` | Primary Gemini model (default: `gemini-2.5-flash`). If set without `--gemini-fallback-models`, fallback models are disabled. |
| `--gemini-fallback-models` | Comma-separated fallback Gemini models (default: `gemini-2.5-flash-lite,gemini-2.0-flash`). |
| `--ai-report` | Generates an HTML report at `reports/<filename>-ai-report.html`. |
