# Contributing to MalTrace

Thank you for contributing to **MalTrace**. Keep changes focused and never commit malware samples, credentials, or generated reports.

## Development Setup

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
python -m pytest
```

## Guidelines

- Keep `core/` and `ai/` free of terminal printing; all Rich rendering belongs in `cli/ui.py`.
- Keep tests offline and deterministic using `tmp_path`, synthetic fixtures, and mocks.
- Escape untrusted strings before rendering HTML or Rich markup.
- Never commit `.env`, API keys, `reports/`, or real malware samples.
