# Changelog

## 0.1.0 — 2026-12-15

First release.

- Receives events pushed by SOYAL E-series controllers (Message Server, port 8031 Text mode).
- Decodes card, fingerprint and PIN events: time, node, sub code, function/event code, user number, card, alias (UTF-8 or Big5).
- Also decodes SOYAL HEX-mode frames (`7E LEN … XOR SUM`).
- Writes daily CSV (Excel-friendly UTF-8) and/or JSON Lines, plus a lossless raw log; drops duplicate messages.
- Output folder set with `--init --output-dir`, `--output-dir`, or `$SOYAL_LOGGER_OUTPUT_DIR`.
- Runs as a Homebrew service (`brew services start soyal-logger`) or a launchd agent via `install.sh`.
