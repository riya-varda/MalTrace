# Security Policy

**MalTrace** is intended for static malware analysis only. It must never be used to execute or deploy malware.

## Safe Handling of Samples and Analysis Data

- Never execute a suspicious file to analyze it or reproduce a bug.
- Never commit malware samples, `.env` files, API keys, credentials, or generated `reports/` artifacts.
- Treat analyzed binaries, extracted strings, YARA metadata, and AI output as untrusted input.
- Perform sample analysis inside an isolated, access-controlled environment.
