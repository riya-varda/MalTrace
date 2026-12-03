# GitHub Copilot Instructions

General repository guidance lives in [`AGENTS.md`](../AGENTS.md).

- Match existing module boundaries: `core/` and `ai/` produce data; `cli/ui.py` renders output.
- Maintain Python 3.11+ compatibility.
- Keep tests offline and deterministic with `pytest`, synthetic fixtures, and mocks.
- Escape untrusted input before HTML or Rich rendering, and derive output paths from basenames only.
