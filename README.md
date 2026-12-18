# soyal-logger

A macOS background service that receives the punch (打卡) and access events a **SOYAL E-series** access controller pushes over the network. It saves them to a folder you choose as daily CSV files.

```
SOYAL controller ──TCP 8031 (Text mode)──▶ Mac: soyal-logger ──▶ <folder>/records/2025-01-06.csv
                                                               <folder>/raw/2025-01-06.log
```

- Uses only the Python standard library, with no other dependencies.
- Decodes card, fingerprint and PIN events: time, user number, card, alias (UTF-8 or Big5), and event type.
- Keeps every received byte in a raw log, so records can be rebuilt later.
- If the Mac is offline, the controller holds its events and delivers them when it can connect again.

## Install (Homebrew)

```bash
brew install eoleedi/tap/soyal-logger
soyal-logger --init --output-dir ~/SoyalData     # choose where the files go
brew services start soyal-logger
```

To change the folder later:

```bash
soyal-logger --init --output-dir /path/to/folder
brew services restart soyal-logger
```

### Run at boot

`brew services start` runs the service while you are logged in: it stops when you log out and starts again at your next login. On a Mac that should record punches all the time, run it from boot instead, as the same user, so it also runs when no one is logged in and after a restart or power cut:

```bash
soyal-logger --start-at-boot     # asks for your password (sudo)
soyal-logger --start-at-login    # back to running only while you are logged in
```

The config, data folder and menu bar app stay the same. `soyal-logger --status` says which one is set up. Restarting the boot service (`soyal-logger --restart` or the menu bar app) asks for an administrator password. If the Mac can sleep, turn that off, since a sleeping Mac receives nothing.

| | |
|---|---|
| config | `~/.config/soyal-logger/config.json` |
| log | `$(brew --prefix)/var/log/soyal-logger.log` |

Without Homebrew, `./install.sh --output ~/SoyalData` installs the same service as a launchd agent using macOS's own `/usr/bin/python3`. To run it from boot without anyone logged in, use `sudo ./install.sh --system …`. To remove it, run `./install.sh --uninstall`.

## Controller setup

On the controller's web page, open **Network Setting**:

| Field | Value |
|---|---|
| Message Server IP **1st** | the Mac's IP address, e.g. `192.0.2.10` |
| Message Port **1st** | `8031` (Text mode: one-way, no acknowledgement needed) |
| Message Server IP 2nd / Port 2nd | optional backup server, or `0.0.0.0` / `0` |

Press **Update**; the controller restarts. The controller only sends to the **1st** server. Give the Mac a fixed IP address, either a DHCP reservation or a wired connection. If the Mac's address changes, for example because it joins another Wi-Fi network, events stop arriving.

When macOS asks whether Python may accept incoming connections, click **Allow**.

Writing to Desktop, Documents, Downloads or iCloud Drive from a background service needs Full Disk Access for Python. A folder such as `~/SoyalData` avoids that.

## Output

`records/YYYY-MM-DD.csv` is UTF-8 with a byte-order mark, so Excel shows Chinese names correctly. There is one row per event:

| column | example | meaning |
|---|---|---|
| received_at | 2025-01-06T08:59:31 | when the Mac received it |
| event_time | 2025-01-06T08:59:30 | the controller's timestamp |
| node / sub_code | 1 / 17 | Node ID; sub code 17 = E-series controller, 1–16 = a door on a multi-door controller, 18 = WG |
| function_code / event_code / event_name | 0x27 / M39 / Access by FingerPrint | event type (M11 card, M28 PIN, M39 fingerprint, M17 alarm, M24 power on, …) |
| user_address | 12 | user number on the controller |
| card_uid / card | 00000000D4B81403 / 54456:05123 | card UID, and the same card as `site:card` (empty when no card was used) |
| alias | Sammi | user alias stored on the controller |
| door | 0 | the `(n)` field of the message (meaning not confirmed) |
| raw | `25'01/06 08:59:30 [001.17:27](0)…` | the message exactly as received |

`raw/YYYY-MM-DD.log` keeps every byte received, with a timestamp and the sender. After you update the decoder, rebuild `records/` with `soyal-logger --redecode`.

### Attendance file (刷卡資料)

Add `"attendance"` to `formats` to also write a plain-text punch file for attendance or payroll software. It has one line per punch, and the file is named by the punch date:

```
刷卡日期 刷卡時間 員工編號
20250106 0859 E10012
20250106 0903 E10007
```

Configure it under `"attendance"` in `~/.config/soyal-logger/config.json`. Only the keys you set override the defaults:

```jsonc
{
  "formats": ["csv", "attendance"],
  "attendance": {
    "employee_id": "E{n}",            // template; {user} = controller user number, {n} = user + offset, {alias}, {card}
    "employee_id_offset": 10000,      // so user 12 -> E10012
    "columns": ["date", "time", "employee"],   // any of: date, time, employee, card, user
    "file": "attendance/{date}.txt",  // {date} = YYYYMMDD, {month} = YYYYMM
    "header": true,                   // header names can be changed with "header_names"
    "separator": " ",
    "event_codes": [],                // e.g. ["M11", "M28", "M39"]; [] = every event with a user number
    "encoding": "utf-8",              // "cp950" for Big5
    "line_ending": "lf"               // or "crlf"
  }
}
```

The `card` column uses the `card_id` template, which defaults to `{user}`, the controller's user number. Events without a user number, such as power-on and alarms, are never written. Keep `csv` in `formats` as well: duplicates are detected against the day's CSV after a restart. `soyal-logger --redecode` rebuilds the attendance files too, keeping the old ones as `.bak`.

## Configuration

`soyal-logger --init` writes `~/.config/soyal-logger/config.json`. You can edit it directly; the example below shows the defaults:

```jsonc
{
  "listen_host": "0.0.0.0",
  "port": 8031,
  "output_dir": "~/SoyalData",
  "formats": ["csv"],                     // "csv", "jsonl", or both
  "text_encodings": ["utf-8", "cp950"],   // cp950 = Big5
  "event_names": {"0x27": "指紋"},         // optional labels by function code
  "ack_hex": "",                          // HEX mode only (ports other than 8031)
  "http_response": true,
  "idle_timeout_sec": 0
}
```

The config is checked when soyal-logger starts. An unknown format, such as `"txt"` instead of `"attendance"`, or an unknown column stops it with a message in the log (`$(brew --prefix)/var/log/soyal-logger.log`). Run `soyal-logger --show-config` after editing to check the file.

`--output-dir` and `--port`, or the environment variables `SOYAL_LOGGER_OUTPUT_DIR` and `SOYAL_LOGGER_CONFIG`, override the config file for a single run.

## Status and alerts

### Menu bar app

```bash
brew install --cask eoleedi/tap/soyal-logger    # installs Soyal Logger in /Applications (and the service, if missing)
open -a "Soyal Logger"
```

Open it once; it then opens at every login (**Open at Login** in its menu turns that off). It needs macOS 13 or later. The app is ad-hoc signed, not notarized; the cask removes its quarantine attribute. To build it yourself: `scripts/build-app.sh` (writes `menubar/build/SoyalLogger.app`).

A fingerprint icon in the menu bar means punches are being recorded. Its menu shows the last punch, today's count and when the controller last connected, and has items to open today's punch file, the data folder and the service log, and to restart the service.

The icon turns red, and a macOS notification appears, when:

- the service is not running, crashed or stopped responding
- it failed to start (bad config, port already in use); the menu shows the reason
- a punch could not be saved (e.g. the folder is not writable)

It turns orange when this Mac's IP address is no longer the one the controller sends to, for example after joining another network. The menu says which address the controller uses and which one the Mac has now.

A problem is reported after two checks in a row (checks run every 15 s), then again every hour while it lasts, and once more when it is fixed. The texts are in Traditional Chinese when the Mac's language is Chinese, otherwise English.

Use **Send Test Notification** in the menu to check that alerts reach you. Allow notifications when macOS asks; if they were turned off, the menu has **Turn On Notifications…**, which opens Soyal Logger in System Settings → Notifications. Choose the **Persistent** (Alerts) style so an alert stays on screen until dismissed. While notifications are off, alerts are still posted through Script Editor. The menu bar app's own messages go to `~/Library/Logs/soyal-logger-menubar.log`.

### From the command line

```bash
soyal-logger --status               # exit status 0 = recording, 1 = a problem
soyal-logger --status --lang zh
soyal-logger --restart              # restart the service
```

The service writes `status.json` next to its config file (heartbeat every 30 s, last punch, last error); `--status` and the menu bar app read it.

## Other commands

```bash
soyal-logger --show-config                      # effective settings
soyal-logger --self-test                        # decoder tests
soyal-logger --text --decode "21'05/12 13:38:54 [001.17:0B](0)00000000D4B81403 rSammi (M11)Normal Access"
soyal-logger --decode "7E 21 00 18 01 …"        # HEX-mode frame
```

## Message formats

- **Text mode (port 8031):** one line per event, ending in `\n`:
  - card: `21'05/12 13:38:54 [001.17:0B](0)00000000D4B81403 rSammi   (M11)Normal Access` (from SOYAL's *Active Message Sending Example*)
  - fingerprint: ``25'01/06 08:59:30 [001.17:27](0)65535:65535     `00012` (M39)Access by FingerPrint``
- **HEX mode (other ports):** `7E LEN DATA… XOR SUM`, where `XOR = FF ^ DATA…` and `SUM = (DATA… + XOR) & FF`. The event layout is `DEST FUNC NODE SEC MIN HOUR DOW DAY MON YEAR SUB UADDR(2) TAG…`. This mode expects an acknowledgement that isn't documented publicly, so use Text mode.

## License

MIT
