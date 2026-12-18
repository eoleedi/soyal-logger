# Changelog

## 0.3.1 — 2026-12-19

### Features

- `soyal-logger --start-at-boot` runs the Homebrew service from boot as the same user (`sudo brew services start --sudo-service-user`), so punches are received when no one is logged in; `--start-at-login` switches back.
- `--status` and the menu bar app say whether the service starts at boot or at login, and warn when both are set up.
- `--restart` and **Restart Service** restart the boot service through the administrator password dialog.

### Fixes

- The Homebrew service no longer passes a config path with the home folder written in; the program finds `~/.config/soyal-logger/config.json` of the user it runs as.

## 0.3.0 — 2026-12-18

### Features

- Menu bar app **Soyal Logger**, installed with `brew install --cask eoleedi/tap/soyal-logger` (macOS 13+, opens at login): a fingerprint icon that shows whether punches are being recorded, the last punch, today's count and the controller's last connection, with items to open today's punch file, the data folder and the log, and to restart the service.
- Alerts: the icon turns red and a macOS notification appears when the service is not running, failed to start (with the reason), stopped responding or cannot save a punch; orange when this Mac's IP address is no longer the one the controller sends to. A notification also appears when it recovers.
- `soyal-logger --status` (`--json`, `--lang zh`) and `soyal-logger --restart`.
- **Send Test Notification** and, when notifications are turned off, **Turn On Notifications…** in the menu; until then alerts are posted through Script Editor. The app logs to `~/Library/Logs/soyal-logger-menubar.log`.
- The service keeps `status.json` next to its config: heartbeat, last punch, today's count, last error, and the address the controller connected to. A failed start (bad config, invalid JSON, port in use) is recorded there with its reason.

## 0.2.2 — 2026-12-18

### Bug Fixes

- An unknown name in `formats` (e.g. `"txt"`) used to be ignored silently, so nothing but the raw log was written. The config is now checked at startup: unknown formats, a `formats` value that is not a list, unknown attendance columns and an invalid port stop the service with a message that lists the valid values (and points `"txt"` to `"attendance"`). Under `brew services` the message appears in the service log.

## 0.2.1 — 2026-12-18

### Bug Fixes

- Deleting the output folder (or `raw/`, `records/`, `attendance/`) while the service runs no longer crashes the connection and loses the next punch; folders and files are recreated on the next write.
- A write that still fails (e.g. permission denied) is logged as an ERROR with the full event instead of dropping the connection, and a resent copy of that event is saved once writing works again.

## 0.2.0 — 2026-12-18

- New `attendance` output format: one line per punch in a fixed layout, e.g.
  `刷卡日期 刷卡時間 員工編號` / `20260223 0744 10027`, for importing into attendance or payroll software.
- The employee number is built from a template in the config (`employee_id`, `employee_id_offset`), so a site's numbering scheme stays out of the code.
- Configurable file name (per day or per month), columns, header, separator, encoding (e.g. Big5) and line endings, plus an event-code filter.
- `--redecode` also rebuilds the attendance files.

## 0.1.0 — 2026-12-15

First release.

- Receives events pushed by SOYAL E-series controllers (Message Server, port 8031 Text mode).
- Decodes card, fingerprint and PIN events: time, node, sub code, function/event code, user number, card, alias (UTF-8 or Big5).
- Also decodes SOYAL HEX-mode frames (`7E LEN … XOR SUM`).
- Writes daily CSV (Excel-friendly UTF-8) and/or JSON Lines, plus a lossless raw log; drops duplicate messages.
- Output folder set with `--init --output-dir`, `--output-dir`, or `$SOYAL_LOGGER_OUTPUT_DIR`.
- Runs as a Homebrew service (`brew services start soyal-logger`) or a launchd agent via `install.sh`.
