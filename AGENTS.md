# AGENTS.md

Instructions for AI coding agents working in **MalTrace**.

## Project

MalTrace is a Python CLI for **static** analysis of Windows PE files: hashes, file type, PE headers/sections/imports/exports/resources, entropy and packing heuristics, IOC extraction, YARA scanning, VirusTotal hash reputation, and Gemini-assisted assessment and reporting.

The analyzer never executes an analyzed sample or loads it as an executable into the operating system.

## Architecture

Flat package layout at repository root:

- `core/` — analysis engine (`StaticAnalyzer`, `StringExtractor`, `VirusTotalClient`, `core/rules/*.yar`).
- `ai/` — `AIInputBuilder`, `GeminiClient`, `AIReport`, prompt and HTML templates.
- `cli/` — `main.py` (argparse entry point) and `ui.py` (Rich rendering).
- `web/` — interactive localhost web workbench (`server.py` and `static/`).
- `gui/` — placeholder; not implemented.
- `tests/` — pytest suite and synthetic PE32 builder (`tests/pe_builder.py`).
- `docs/` — usage guide and diagrams.

## Environment

- Python **3.11+** is required (`requires-python` in `pyproject.toml`).
- Install with dev tools: `python -m pip install -e ".[dev]"`
- Run tests: `python -m pytest`

## Security constraints

- Static analysis only: never execute analyzed samples.
- Never commit malware samples, `reports/`, `.env`, API keys, or credentials.
- Tests must remain offline and deterministic (no real network requests or real API keys).
- Escape all untrusted values before HTML (`html.escape`) or Rich (`rich.markup.escape`) output.
