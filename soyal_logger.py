#!/usr/bin/env python3
"""
soyal-logger: receive SOYAL access-control / attendance (打卡) events pushed by a
Soyal Enterprise (E-series) controller and store them in a folder.

On the controller's web page (Network Setting) set:
    Message Server IP 1st = <this Mac's IP>     Message Port 1st = 8031
("2nd" is a backup server only.)

Port 8031 = Text mode: one-way, no acknowledgement, one event per line, e.g.
    21'05/12 13:38:54 [001.17:0B](0)00000000D4B81403 rSammi            (M11)Normal Access\n
    date YY'MM/DD, time, [node.sub_code:function_code](n) card UID (16 hex), alias, (Mxx)description
    (format from SOYAL "Active Message Sending Example", v1.01, 2021)

Other ports = HEX mode, Soyal binary frames:
    7E LEN DATA... XOR SUM      XOR = FF ^ DATA...,  SUM = (DATA... + XOR) & FF
    event record DATA: DEST FUNC NODE SEC MIN HOUR DOW DAY MON YEAR SUB_CODE UADDR_H UADDR_L TAG...
    (verified against a real reply to command 0x25; HEX mode needs an acknowledgement,
     set "ack_hex" in the config once it is known)

Output layout inside output_dir:
    raw/YYYY-MM-DD.log        every byte received, hex + timestamp + peer (lossless)
    records/YYYY-MM-DD.csv    one row per event        (if "csv" in formats)
    records/YYYY-MM-DD.jsonl  same, as JSON lines      (if "jsonl" in formats)

Configure the output folder with:  soyal-logger --init --output-dir ~/SoyalData

The running service keeps status.json next to its config (heartbeat, last punch,
last error). `soyal-logger --status` and the menu bar app read it.

Python 3.9+ standard library only.
"""

import argparse
import asyncio
import csv
import datetime as dt
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

VERSION = "0.3.1"

DEFAULT_CONFIG_PATH = "~/.config/soyal-logger/config.json"

DEFAULT_CONFIG = {
    "listen_host": "0.0.0.0",
    "port": 8031,
    "output_dir": "~/SoyalData",
    "formats": ["csv"],            # any of: "csv", "jsonl", "attendance"
    "ack_hex": "",                 # HEX mode only: bytes sent back after each valid frame
    "http_response": True,         # answer HTTP requests with 200 OK
    "event_names": {},             # optional labels by function code, e.g. {"0x0B": "刷卡進出"}
    "text_encodings": ["utf-8", "cp950"],   # tried in order for text-mode lines (cp950 = Big5)
    "idle_timeout_sec": 0,         # close a connection after N idle seconds (0 = never)
    # Attendance file (formats contains "attendance"): one line per punch, e.g.
    #   刷卡日期 刷卡時間 員工編號
    #   20260223 0744 10027
    "attendance": {
        "file": "attendance/{date}.txt",      # under output_dir; {date}=YYYYMMDD, {month}=YYYYMM of the punch
        "columns": ["date", "time", "employee"],   # any of: date, time, employee, card, user
        "header": True,
        "header_names": {"date": "刷卡日期", "time": "刷卡時間", "employee": "員工編號",
                         "card": "刷卡卡號", "user": "使用者編號"},
        "separator": " ",
        # Templates (Python str.format). Fields: {user} controller user number,
        # {n} = user + employee_id_offset, {alias}, {card} (site:card or "").
        "employee_id": "{user}",
        "employee_id_offset": 0,
        "card_id": "{user}",
        "event_codes": [],                    # e.g. ["M11", "M28", "M39"]; [] = every event with a user number
        "encoding": "utf-8",                  # e.g. "cp950" (Big5) for older Windows software
        "line_ending": "lf",                  # "lf" or "crlf"
    },
}

ATTENDANCE_COLUMNS = ("date", "time", "employee", "card", "user")
FORMATS = ("csv", "jsonl", "attendance")
FORMAT_HINTS = {"txt": "attendance", "text": "attendance", "csv_file": "csv", "json": "jsonl"}


def validate_config(cfg, path):
    """Stop with a clear message instead of silently writing nothing."""
    formats = cfg.get("formats")
    if isinstance(formats, str) or not isinstance(formats, list) or not formats:
        raise SystemExit('%s: "formats" must be a list, e.g. ["csv", "attendance"] (got %r)' % (path, formats))
    for f in formats:
        if f not in FORMATS:
            hint = FORMAT_HINTS.get(str(f).lower())
            raise SystemExit('%s: unknown format %r in "formats". Use any of: %s.%s' % (
                path, f, ", ".join(FORMATS),
                ' For the TXT punch file (刷卡日期 刷卡時間 員工編號) use "%s".' % hint if hint == "attendance"
                else (' Did you mean "%s"?' % hint if hint else "")))
    att = cfg.get("attendance") or {}
    bad = [c for c in att.get("columns", []) if c not in ATTENDANCE_COLUMNS]
    if bad:
        raise SystemExit("%s: unknown attendance column(s) %s. Use any of: %s." % (
            path, ", ".join(map(repr, bad)), ", ".join(ATTENDANCE_COLUMNS)))
    if not isinstance(cfg.get("port"), int) or not 0 < cfg["port"] < 65536:
        raise SystemExit("%s: \"port\" must be a number 1-65535 (got %r)" % (path, cfg.get("port")))

CSV_FIELDS = [
    "received_at", "peer", "mode", "event_time", "node", "sub_code", "function_code",
    "event_code", "event_name", "door", "user_address", "card_uid", "card", "alias",
    "checksum_ok", "raw",
]

HTTP_VERBS = (b"GET ", b"POST", b"PUT ", b"HEAD")

log = logging.getLogger("soyal-logger")


# --------------------------------------------------------------------------- binary (HEX mode)

def checksum(body):
    x = 0xFF
    for b in body:
        x ^= b
    return x, (sum(body) + x) & 0xFF


def build_frame(node, cmd, data=b""):
    body = bytes([node, cmd]) + bytes(data)
    x, s = checksum(body)
    return bytes([0x7E, len(body) + 2]) + body + bytes([x, s])


EXT_HEADER = b"\xFF\x00\x5A\xA5"


def take_binary_frame(buf):
    """
    buf starts with 0x7E or 0xFF. Returns ("frame", (type, frame, body, ok)), ("junk", bytes)
    or ("wait", None) when more bytes are needed. Consumes from buf.
    """
    if buf[0] == 0x7E:
        if len(buf) < 2:
            return "wait", None
        n = buf[1]
        if n < 3:
            j = bytes(buf[:1]); del buf[:1]; return "junk", j
        if len(buf) < 2 + n:
            return "wait", None
        frame = bytes(buf[:2 + n]); body = frame[2:-2]
        if checksum(body) != (frame[-2], frame[-1]):
            j = bytes(buf[:1]); del buf[:1]; return "junk", j
        del buf[:2 + n]
        return "frame", ("hex", frame, body, True)
    # 0xFF: extended header FF 00 5A A5 LEN_H LEN_L DATA XOR SUM
    if len(buf) < 6:
        if bytes(buf) == EXT_HEADER[:len(buf)]:
            return "wait", None
    if bytes(buf[:4]) != EXT_HEADER:
        j = bytes(buf[:1]); del buf[:1]; return "junk", j
    n = (buf[4] << 8) | buf[5]
    if n < 3 or n > 4096:
        j = bytes(buf[:1]); del buf[:1]; return "junk", j
    if len(buf) < 6 + n:
        return "wait", None
    frame = bytes(buf[:6 + n]); body = frame[6:-2]
    del buf[:6 + n]
    return "frame", ("hex-ext", frame, body, checksum(body) == (frame[-2], frame[-1]))


def decode_binary(body):
    """DEST FUNC NODE SEC MIN HOUR DOW DAY MON YEAR SUB_CODE UADDR_H UADDR_L TAG... (DOW 1 = Sunday)."""
    rec = {}
    if len(body) < 10:                      # not an event: NODE CMD DATA
        if len(body) >= 2:
            rec["node"], rec["function_code"] = body[0], "0x%02X" % body[1]
        return rec
    rec["function_code"] = "0x%02X" % body[1]
    rec["node"] = body[2]
    sec, mi, hr, _dow, day, mon, yr = body[3:10]
    try:
        rec["event_time"] = dt.datetime(2000 + yr, mon, day, hr, mi, sec).isoformat()
    except ValueError:
        pass
    if len(body) >= 11:
        rec["sub_code"] = body[10]
    if len(body) >= 13:
        rec["user_address"] = (body[11] << 8) | body[12]
    if len(body) > 13:
        rec["card_uid"] = body[13:].hex().upper()
    return rec


# --------------------------------------------------------------------------- text (8031 mode)

TEXT_RE = re.compile(
    r"^(?P<yy>\d{2})'(?P<mo>\d{2})/(?P<dd>\d{2}) (?P<hh>\d{2}):(?P<mi>\d{2}):(?P<ss>\d{2})\s*"
    r"\[(?P<node>\d+)\.(?P<sub>\d+):(?P<fc>[0-9A-Fa-f]{1,2})\]"
    r"(?:\((?P<door>[^)]*)\))?"
    r"(?:(?P<uid>[0-9A-Fa-f]{16})|(?P<card>\d{1,5}:\d{1,5}))?"
    r"\s*(?:`(?P<uaddr>\d+)`)?"
    r"(?P<who>.*?)"
    r"(?:\s*\((?P<ecode>M\d+)\)(?P<ename>.*))?$"
)


def decode_text_bytes(raw, encodings):
    for enc in encodings:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1")


def decode_text(line):
    rec = {}
    m = TEXT_RE.match(line)
    if not m:
        return rec
    g = m.groupdict()
    try:
        rec["event_time"] = dt.datetime(2000 + int(g["yy"]), int(g["mo"]), int(g["dd"]),
                                        int(g["hh"]), int(g["mi"]), int(g["ss"])).isoformat()
    except ValueError:
        pass
    rec["node"] = int(g["node"])
    rec["sub_code"] = int(g["sub"])
    rec["function_code"] = "0x%02X" % int(g["fc"], 16)
    if g["door"] is not None:
        rec["door"] = g["door"]
    if g["uid"]:
        uid = g["uid"].upper()
        rec["card_uid"] = uid
        # last 4 bytes -> "site:card" decimal, e.g. D4B81403 -> 54456:05123
        rec["card"] = "%05d:%05d" % (int(uid[-8:-4], 16), int(uid[-4:], 16))
    elif g["card"]:
        # e.g. fingerprint events: "65535:65535" = no card used
        site, code = (int(x) for x in g["card"].split(":"))
        rec["card"] = "" if (site, code) == (65535, 65535) else "%05d:%05d" % (site, code)
    if g["uaddr"]:
        rec["user_address"] = int(g["uaddr"])        # `00012` -> user 12
    who = (g["who"] or "").strip()
    # The example shows "rSammi" for alias "Sammi": a one-letter lowercase flag precedes the alias.
    if len(who) > 1 and who[0].islower() and not who[1].islower():
        who = who[1:]
    rec["alias"] = who
    if g["ecode"]:
        rec["event_code"] = g["ecode"]
        rec["event_name"] = (g["ename"] or "").strip()
    return rec


# --------------------------------------------------------------------------- stream parsing

def parse_stream(buf, encodings, final=False):
    """
    Pull complete events out of buf (bytearray, consumed in place).
    Returns (events, junk) where events are dicts with "mode", "raw", "checksum_ok" + decoded fields.
    Partial data stays in buf unless final=True.
    """
    events, junk = [], []
    while buf:
        b0 = buf[0]
        if b0 in (0x0A, 0x0D, 0x00):
            del buf[:1]
            continue
        if b0 in (0x7E, 0xFF):
            kind, val = take_binary_frame(buf)
            if kind == "wait":
                if final:
                    junk.append(bytes(buf)); buf.clear()
                break
            if kind == "junk":
                junk.append(val)
                continue
            ftype, frame, body, ok = val
            ev = {"mode": ftype, "raw": frame.hex().upper(), "checksum_ok": ok}
            ev.update(decode_binary(body))
            events.append(ev)
            continue
        # text line
        nl = buf.find(b"\n")
        if nl < 0:
            if final or len(buf) > 8192:
                nl = len(buf)
            else:
                break
        raw = bytes(buf[:nl]).rstrip(b"\r")
        del buf[:nl + 1]
        line = decode_text_bytes(raw, encodings)
        ev = {"mode": "text", "raw": line, "checksum_ok": ""}
        dec = decode_text(line)
        if dec:
            ev.update(dec)
            events.append(ev)
        else:
            junk.append(raw)
    return events, junk


# --------------------------------------------------------------------------- storage

class Attendance:
    """Writes one line per punch, e.g. `20260223 0744 10027`, in a configurable layout."""

    def __init__(self, root, opts):
        self.root = root
        self.o = opts
        bad = [c for c in opts["columns"] if c not in ATTENDANCE_COLUMNS]
        if bad:
            raise SystemExit("attendance.columns: unknown %s (use %s)" % (bad, ", ".join(ATTENDANCE_COLUMNS)))
        self.eol = "\r\n" if str(opts.get("line_ending", "lf")).lower() == "crlf" else "\n"
        self.codes = set(opts.get("event_codes") or [])
        self.reset_mode = False          # --redecode: replace each file the first time it is written
        self._reset_done = set()

    def _id(self, template, rec):
        user = rec.get("user_address")
        try:
            return template.format(user=user, n=user + int(self.o.get("employee_id_offset", 0)),
                                   alias=rec.get("alias", ""), card=rec.get("card", ""))
        except (KeyError, IndexError, ValueError, TypeError) as e:
            log.warning("attendance template %r failed (%s); writing user number", template, e)
            return str(user)

    def line(self, rec):
        """(path, text) for a punch, or None if this event is not a punch."""
        if rec.get("user_address") in ("", None) or not rec.get("event_time"):
            return None
        if self.codes and rec.get("event_code") not in self.codes:
            return None
        t = dt.datetime.fromisoformat(rec["event_time"])
        values = {"date": t.strftime("%Y%m%d"), "time": t.strftime("%H%M"),
                  "employee": self._id(self.o["employee_id"], rec),
                  "card": self._id(self.o.get("card_id", "{user}"), rec),
                  "user": str(rec["user_address"])}
        text = self.o.get("separator", " ").join(values[c] for c in self.o["columns"])
        rel = self.o["file"].format(date=values["date"], month=t.strftime("%Y%m"))
        return os.path.join(self.root, rel), text

    def write(self, rec):
        got = self.line(rec)
        if not got:
            return
        path, text = got
        if self.reset_mode and path not in self._reset_done:
            self._reset_done.add(path)
            if os.path.exists(path):
                os.replace(path, path + ".bak")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        new = not os.path.exists(path)
        out = ""
        if new and self.o.get("header", True):
            names = self.o.get("header_names", {})
            out += self.o.get("separator", " ").join(names.get(c, c) for c in self.o["columns"]) + self.eol
        out += text + self.eol
        with open(path, "a", encoding=self.o.get("encoding", "utf-8"), errors="replace", newline="") as f:
            f.write(out)
            f.flush()
            os.fsync(f.fileno())


class Store:
    def __init__(self, output_dir, formats, attendance=None):
        self.root = os.path.abspath(os.path.expanduser(output_dir))
        self.formats = set(formats)
        self.raw_dir = os.path.join(self.root, "raw")
        self.rec_dir = os.path.join(self.root, "records")
        os.makedirs(self.raw_dir, exist_ok=True)
        os.makedirs(self.rec_dir, exist_ok=True)
        self.attendance = Attendance(self.root, attendance) if "attendance" in self.formats else None
        self._seen_day = None
        self._seen = set()

    @staticmethod
    def _append(path, text):
        # recreate the folder if it was deleted while running
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())

    def raw(self, now, peer, kind, data):
        if isinstance(data, (bytes, bytearray)):
            data = data.hex(" ").upper()
        line = "%s\t%s\t%s\t%s\n" % (now.isoformat(timespec="milliseconds"), peer, kind, data)
        try:
            self._append(os.path.join(self.raw_dir, now.strftime("%Y-%m-%d") + ".log"), line)
        except OSError as e:
            # never drop the connection over a write error; keep the bytes in the service log
            log.error("could not write raw log (%s): %s", e, line.rstrip("\n"))

    def _load_seen(self, day):
        """Events already written today (a controller may resend unacknowledged events)."""
        self._seen_day, self._seen = day, set()
        try:
            self._read_seen(day)
        except (OSError, csv.Error) as e:
            log.warning("could not read today's records for duplicate check: %s", e)

    def _read_seen(self, day):
        p = os.path.join(self.rec_dir, day + ".csv")
        if os.path.exists(p):
            with open(p, encoding="utf-8-sig", newline="") as f:
                for row in csv.DictReader(f):
                    self._seen.add(row.get("raw", ""))
        p = os.path.join(self.rec_dir, day + ".jsonl")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                for line in f:
                    try:
                        self._seen.add(json.loads(line).get("raw", ""))
                    except ValueError:
                        pass

    def record(self, now, rec):
        """True = saved, False = duplicate, None = could not be written (logged as ERROR)."""
        day = now.strftime("%Y-%m-%d")
        if day != self._seen_day:
            self._load_seen(day)
        if rec["raw"] in self._seen:
            return False
        self._seen.add(rec["raw"])
        try:
            self._write(day, rec)
        except OSError as e:
            self._seen.discard(rec["raw"])        # let a resend be saved later
            log.error("could not save event (%s): %s", e, json.dumps(rec, ensure_ascii=False))
            return None
        return True

    def _write(self, day, rec):
        row = {k: rec.get(k, "") for k in CSV_FIELDS}
        if "csv" in self.formats:
            p = os.path.join(self.rec_dir, day + ".csv")
            os.makedirs(self.rec_dir, exist_ok=True)
            new = not os.path.exists(p)
            # utf-8 with BOM so Excel shows Chinese names correctly
            with open(p, "a", encoding="utf-8-sig" if new else "utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
                if new:
                    w.writeheader()
                w.writerow(row)
                f.flush()
                os.fsync(f.fileno())
        if "jsonl" in self.formats:
            self._append(os.path.join(self.rec_dir, day + ".jsonl"),
                         json.dumps(row, ensure_ascii=False) + "\n")
        if self.attendance:
            self.attendance.write(rec)

# --------------------------------------------------------------------------- status

HEARTBEAT_SEC = 30
STALE_SEC = 120


def _now():
    return dt.datetime.now().isoformat(timespec="seconds")


def status_path_for(config_path):
    return os.path.join(os.path.dirname(os.path.abspath(os.path.expanduser(config_path))), "status.json")


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def write_failure(path, message):
    """Record a failed start (bad config, port in use...) so the menu bar can say why."""
    d = _read_json(path) or {}
    d.update(version=VERSION, pid=os.getpid(), state="failed", failed_at=_now(), heartbeat=_now(),
             last_error={"time": _now(), "message": str(message)[:400]})
    try:
        _write_json(path, d)
    except OSError:
        pass


class Status:
    """status.json next to the config, read by `soyal-logger --status` and the menu bar app."""

    def __init__(self, path, cfg):
        self.path = path
        prev = _read_json(path) or {}
        self.d = {"version": VERSION, "pid": os.getpid(), "state": "starting", "started_at": _now(),
                  "heartbeat": _now(), "port": cfg.get("port"),
                  "output_dir": os.path.abspath(os.path.expanduser(cfg.get("output_dir", ""))),
                  # keep what the controller last did across restarts
                  "last_connection": prev.get("last_connection"), "last_event": prev.get("last_event"),
                  "last_saved_at": None, "last_error": None,
                  "today": {"date": dt.date.today().isoformat(), "punches": 0}}
        self._store = None
        self._warned = False

    def save(self):
        self.d["heartbeat"] = _now()
        try:
            _write_json(self.path, self.d)
        except OSError as e:
            if not self._warned:
                self._warned = True
                log.warning("could not write %s: %s", self.path, e)

    def _roll_day(self):
        today = dt.date.today().isoformat()
        if self.d["today"]["date"] != today:
            self.d["today"] = {"date": today, "punches": self._count(today)}

    def recount(self, store):
        self._store = store
        today = dt.date.today().isoformat()
        self.d["today"] = {"date": today, "punches": self._count(today)}

    def _count(self, day):
        """Punches (events with a user number) already saved today, from records/."""
        st = self._store
        if not st:
            return 0
        n = 0
        try:
            p = os.path.join(st.rec_dir, day + ".csv")
            if "csv" in st.formats and os.path.exists(p):
                with open(p, encoding="utf-8-sig", newline="") as f:
                    n = sum(1 for row in csv.DictReader(f) if row.get("user_address"))
            elif "jsonl" in st.formats and os.path.exists(os.path.join(st.rec_dir, day + ".jsonl")):
                with open(os.path.join(st.rec_dir, day + ".jsonl"), encoding="utf-8") as f:
                    for line in f:
                        try:
                            n += 1 if json.loads(line).get("user_address") not in ("", None) else 0
                        except ValueError:
                            pass
        except (OSError, csv.Error):
            pass
        return n

    def running(self):
        self.d["state"] = "running"
        self.save()

    def stopped(self):
        self.d.update(state="stopped", stopped_at=_now())
        self.save()

    def beat(self):
        self._roll_day()
        self.save()

    def connection(self, peer, local_ip):
        self.d["last_connection"] = {"time": _now(), "peer": peer, "local_ip": local_ip}
        self.save()

    def event(self, ev, employee):
        self._roll_day()
        self.d["last_saved_at"] = _now()
        if ev.get("user_address") not in ("", None):
            self.d["today"]["punches"] += 1
            self.d["last_event"] = {"time": ev.get("event_time"), "received_at": _now(), "user": ev.get("user_address"),
                                    "employee": employee, "code": ev.get("event_code", ""),
                                    "name": ev.get("event_name", "")}
        self.save()

    def error(self, message):
        self.d["last_error"] = {"time": _now(), "message": str(message)[:400]}
        self.save()


class _NoStatus:
    def __getattr__(self, name):
        return lambda *a, **k: None


class _StatusLogHandler(logging.Handler):
    """Every ERROR in the service log also goes to status.json."""

    def __init__(self, status):
        super().__init__(logging.ERROR)
        self.status = status

    def emit(self, record):
        try:
            self.status.error(record.getMessage())
        except Exception:
            pass


MESSAGES = {
    "en": {
        "ok": "Recording punches", "never": "Service has not started yet",
        "failed": "Service failed to start", "stopped": "Service is not running",
        "hung": "Service is not responding", "save": "Can't save punches",
        "ip": "This Mac's IP address changed", "unreach": "Can't reach the controller",
        "last_punch": "Last punch: {t}  {who}", "no_punch": "No punches recorded yet",
        "today": "Punches today: {n}", "ctrl": "Controller last connected: {t} ({ip})",
        "since": "Listening on port {port} since {t}", "stopped_at": "Stopped at {t}",
        "ip_detail": "The controller sends to {old}, but this Mac is now {new}. "
                     "Give this Mac {old} again, or set the controller's Message Server IP to {new}.",
        "unreach_detail": "This Mac has no route to the controller at {ip}. Check its network connection.",
        "recovered": "Error at {t}, since recovered: {msg}",
        "at_boot": "Starts at boot, even when no one is logged in",
        "at_login": "Starts when this user logs in; stops at logout",
        "twice": "The service is set up twice",
        "twice_detail": "It runs both at login and at boot. Keep one: soyal-logger --start-at-boot (or --start-at-login).",
    },
    "zh": {
        "ok": "正在記錄打卡", "never": "服務尚未啟動過",
        "failed": "服務無法啟動", "stopped": "服務未執行",
        "hung": "服務沒有回應", "save": "無法儲存打卡資料",
        "ip": "這台 Mac 的 IP 位址已變更", "unreach": "連不到打卡機",
        "last_punch": "最後打卡：{t}  {who}", "no_punch": "尚無打卡記錄",
        "today": "今日打卡：{n} 筆", "ctrl": "打卡機最後連線：{t}（{ip}）",
        "since": "自 {t} 起在 {port} 埠接收", "stopped_at": "停止於 {t}",
        "ip_detail": "打卡機傳送到 {old}，但這台 Mac 現在是 {new}。"
                     "請讓這台 Mac 恢復使用 {old}，或把打卡機的 Message Server IP 改成 {new}。",
        "unreach_detail": "這台 Mac 連不到打卡機 {ip}，請檢查網路連線。",
        "recovered": "{t} 曾發生錯誤，已恢復：{msg}",
        "at_boot": "開機即啟動，無人登入時也會記錄",
        "at_login": "此使用者登入時啟動，登出後停止",
        "twice": "服務設定了兩次",
        "twice_detail": "登入時與開機時各啟動一份。請只保留一種：soyal-logger --start-at-boot（或 --start-at-login）。",
    },
}


def _pid_alive(pid):
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (TypeError, ValueError, OSError):
        return False
    return True


def _parse_time(s):
    try:
        return dt.datetime.fromisoformat(s)
    except (TypeError, ValueError):
        return None


def _short_time(s):
    t = _parse_time(s)
    if not t:
        return "?"
    return t.strftime("%H:%M") if t.date() == dt.date.today() else t.strftime("%m/%d %H:%M")


def local_ip_towards(host, port=8031):
    """The address this Mac would use to reach host (UDP connect sends no packets); None if no route."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, port))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def find_log_file():
    cands = []
    if os.environ.get("HOMEBREW_PREFIX"):
        cands.append(os.path.join(os.environ["HOMEBREW_PREFIX"], "var/log/soyal-logger.log"))
    cands += ["/opt/homebrew/var/log/soyal-logger.log", "/usr/local/var/log/soyal-logger.log",
              os.path.expanduser("~/Library/Logs/soyal-logger.log"), "/Library/Logs/soyal-logger.log"]
    for c in cands:
        if os.path.exists(c):
            return c
    return None


def _tail(path, n=3):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 8192))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    return [l for l in lines if l.strip()][-n:]


def _short_error(msg, limit=160):
    msg = str(msg or "")
    cut = msg.find(': {"')                 # drop the event JSON from "could not save event (...): {...}"
    if cut > 0:
        msg = msg[:cut]
    return msg if len(msg) <= limit else msg[:limit - 1] + "…"


def status_report(config_path, cfg, lang="en"):
    """Plain verdict for humans and the menu bar app: level ok / warning / error, a title, detail lines."""
    T = MESSAGES.get(lang, MESSAGES["en"])
    st = _read_json(status_path_for(config_path))
    root = os.path.abspath(os.path.expanduser(cfg.get("output_dir", "")))
    today = dt.date.today()
    if "attendance" in cfg.get("formats", []):
        att = cfg.get("attendance") or DEFAULT_CONFIG["attendance"]
        today_file = os.path.join(root, att.get("file", "attendance/{date}.txt").format(
            date=today.strftime("%Y%m%d"), month=today.strftime("%Y%m")))
    else:
        today_file = os.path.join(root, "records", today.isoformat() + ".csv")
    rep = {"version": VERSION, "level": "ok", "title": T["ok"], "lines": [], "log": [],
           "output_dir": root, "today_file": today_file if os.path.exists(today_file) else None,
           "log_file": find_log_file(), "status_file": status_path_for(config_path)}

    def bad(level, title, *lines):
        if rep["level"] != "error":             # the first error wins
            rep["level"], rep["title"] = level, title
        rep["lines"].extend(l for l in lines if l)

    if not st:
        bad("error", T["never"])
        rep["log"] = _tail(rep["log_file"]) if rep["log_file"] else []
        return rep

    err = st.get("last_error") or {}
    hb = _parse_time(st.get("heartbeat"))
    alive = _pid_alive(st.get("pid"))
    if st.get("state") == "failed":
        bad("error", T["failed"], _short_error(err.get("message"), 400))
    elif st.get("state") == "stopped" or not alive:
        bad("error", T["stopped"], T["stopped_at"].format(t=_short_time(st.get("stopped_at") or st.get("heartbeat"))))
    elif not hb or (dt.datetime.now() - hb).total_seconds() > STALE_SEC:
        bad("error", T["hung"])
    elif err and (not st.get("last_saved_at") or err.get("time", "") > st["last_saved_at"]):
        bad("error", T["save"], _short_error(err.get("message")))

    jobs = service_jobs()
    domains = {d.split("/")[0] for d, _ in jobs}
    if len(domains) > 1:
        bad("warning", T["twice"], T["twice_detail"])

    lc = st.get("last_connection") or {}
    if rep["level"] == "ok" and lc.get("peer") and lc.get("local_ip"):
        host = lc["peer"].rsplit(":", 1)[0]
        now_ip = local_ip_towards(host, st.get("port") or 8031)
        if now_ip is None:
            bad("warning", T["unreach"], T["unreach_detail"].format(ip=host))
        elif now_ip != lc["local_ip"]:
            bad("warning", T["ip"], T["ip_detail"].format(old=lc["local_ip"], new=now_ip))

    ev = st.get("last_event")
    rep["lines"].append(T["last_punch"].format(t=_short_time(ev.get("time")), who=ev.get("employee") or ev.get("user"))
                        if ev else T["no_punch"])
    td = st.get("today") or {}
    rep["lines"].append(T["today"].format(n=td.get("punches", 0) if td.get("date") == today.isoformat() else 0))
    if lc:
        rep["lines"].append(T["ctrl"].format(t=_short_time(lc.get("time")), ip=lc.get("peer", "").rsplit(":", 1)[0]))
    if rep["level"] != "error" or st.get("state") == "running":
        rep["lines"].append(T["since"].format(port=st.get("port"), t=_short_time(st.get("started_at"))))
    if "system" in domains:
        rep["lines"].append(T["at_boot"])
    elif domains:
        rep["lines"].append(T["at_login"])
    if rep["level"] == "ok" and err:
        rep["lines"].append(T["recovered"].format(t=_short_time(err.get("time")), msg=_short_error(err.get("message"), 120)))
    if rep["level"] == "error" and rep["log_file"]:
        rep["log"] = _tail(rep["log_file"])
    return rep


def _brew():
    for b in (shutil.which("brew"), "/opt/homebrew/bin/brew", "/usr/local/bin/brew"):
        if b and os.path.exists(b):
            return b
    return None


SERVICE_LABELS = ("sh.brew.soyal-logger", "homebrew.mxcl.soyal-logger", "local.soyal-logger")


def service_jobs():
    """Loaded launchd jobs of the service: [(domain, label)], login (gui/<uid>) and boot (system)."""
    jobs = []
    for domain in ("gui/%d" % os.getuid(), "system"):
        for label in SERVICE_LABELS:
            if subprocess.call(["launchctl", "print", "%s/%s" % (domain, label)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
                jobs.append((domain, label))
    return jobs


def _as_admin(command):
    """Run a shell command as root: directly under sudo, else with macOS's administrator password dialog."""
    if os.geteuid() == 0:
        return subprocess.call(["/bin/sh", "-c", command])
    esc = command.replace("\\", "\\\\").replace('"', '\\"')
    return subprocess.call(["/usr/bin/osascript", "-e",
                            'do shell script "%s" with administrator privileges' % esc])


def _brew_name():
    """(brew, tap-qualified formula name) for a Homebrew install; exits otherwise."""
    here = os.path.realpath(sys.argv[0])
    brew = _brew()
    if "/Cellar/soyal-logger/" not in here or not brew:
        raise SystemExit("soyal-logger is not installed with Homebrew")
    receipt = _read_json(os.path.join(here.split("/bin/")[0], "INSTALL_RECEIPT.json")) or {}
    tap = (receipt.get("source") or {}).get("tap")
    return brew, ("%s/soyal-logger" % tap if tap else "soyal-logger")


def restart_service():
    jobs = service_jobs()
    if jobs:
        domain, label = jobs[-1]                 # the boot service, if there is one
        if domain == "system":
            print("restarting the boot service (administrator password needed)")
            return _as_admin("launchctl kickstart -k system/%s" % label)
        cmd = ["launchctl", "kickstart", "-k", "%s/%s" % (domain, label)]
    else:
        # not loaded: a stopped boot service, else start the login service with Homebrew
        for label in SERVICE_LABELS:
            plist = "/Library/LaunchDaemons/%s.plist" % label
            if os.path.exists(plist):
                print("starting the boot service (administrator password needed)")
                return _as_admin("launchctl bootstrap system %s" % plist)
        brew, name = _brew_name()
        cmd = [brew, "services", "start", name]
    print(" ".join(cmd))
    return subprocess.call(cmd)


def set_start_mode(mode):
    """Switch the Homebrew service between starting at login (LaunchAgent) and at boot (LaunchDaemon)."""
    if os.geteuid() == 0:
        raise SystemExit("run this as the user the service should run as, without sudo; it asks for sudo itself")
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    brew, name = _brew_name()
    if mode == "boot":
        print("stopping the login service, then starting the boot service as %s (sudo asks for your password)" % user)
        subprocess.call([brew, "services", "stop", name], stderr=subprocess.DEVNULL)
        rc = subprocess.call(["sudo", brew, "services", "start", "--sudo-service-user", user, name])
    else:
        print("stopping the boot service (sudo asks for your password), then starting the login service")
        subprocess.call(["sudo", brew, "services", "stop", name])
        rc = subprocess.call([brew, "services", "start", name])
    return rc


# --------------------------------------------------------------------------- server

class Collector:
    def __init__(self, cfg, status=None):
        self.cfg = cfg
        self.status = status or _NoStatus()
        self.store = Store(cfg["output_dir"], cfg["formats"], cfg.get("attendance"))
        self.ack = bytes.fromhex(cfg["ack_hex"].replace(" ", "")) if cfg.get("ack_hex") else b""
        self.encodings = cfg.get("text_encodings") or DEFAULT_CONFIG["text_encodings"]
        self.event_names = {}
        for k, v in cfg.get("event_names", {}).items():
            try:
                self.event_names["0x%02X" % int(str(k), 0)] = v
            except ValueError:
                pass

    def save(self, now, peer, events, junk):
        for j in junk:
            self.store.raw(now, peer, "UNPARSED", j)
        for ev in events:
            ev["received_at"] = now.isoformat(timespec="seconds")
            ev["peer"] = peer
            if not ev.get("event_name") and ev.get("function_code") in self.event_names:
                ev["event_name"] = self.event_names[ev["function_code"]]
            saved = self.store.record(now, ev)
            if saved:
                self.status.event(ev, self._employee(ev))
                log.info("event %s node=%s fc=%s %s user=%s card=%s alias=%s %s",
                         ev.get("event_time", "?"), ev.get("node", ""), ev.get("function_code", ""),
                         ev.get("event_code", ""), ev.get("user_address", ""), ev.get("card", ev.get("card_uid", "")),
                         ev.get("alias", ""), ev.get("event_name", ""))
            elif saved is False:
                log.info("duplicate event ignored from %s", peer)

    def _employee(self, ev):
        att = self.store.attendance
        if att and ev.get("user_address") not in ("", None):
            return att._id(att.o["employee_id"], ev)
        return str(ev.get("user_address", ""))

    async def handle_http(self, reader, writer, peer, buf):
        while b"\r\n\r\n" not in buf:
            chunk = await reader.read(4096)
            if not chunk:
                break
            self.store.raw(dt.datetime.now(), peer, "RX", chunk)
            buf += chunk
        head, _, body = bytes(buf).partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length":
                length = int(v.strip() or 0)
        while len(body) < length:
            chunk = await reader.read(length - len(body))
            if not chunk:
                break
            self.store.raw(dt.datetime.now(), peer, "RX", chunk)
            body += chunk
        request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        now = dt.datetime.now()
        self.store.record(now, {"received_at": now.isoformat(timespec="seconds"), "peer": peer,
                                "mode": "http", "event_name": request_line,
                                "raw": decode_text_bytes(body, self.encodings) if body else request_line})
        log.info("HTTP %s from %s (%d byte body)", request_line, peer, len(body))
        if self.cfg.get("http_response", True):
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()

    async def handle(self, reader, writer):
        addr = writer.get_extra_info("peername")
        peer = "%s:%s" % (addr[0], addr[1]) if addr else "?"
        log.info("connection from %s", peer)
        local = writer.get_extra_info("sockname")
        self.status.connection(peer, local[0] if local else "")
        self.store.raw(dt.datetime.now(), peer, "CONNECT", "")
        buf = bytearray()
        timeout = self.cfg.get("idle_timeout_sec") or None
        try:
            while True:
                try:
                    chunk = await asyncio.wait_for(reader.read(4096), timeout)
                except asyncio.TimeoutError:
                    log.info("idle timeout %s", peer)
                    break
                if not chunk:
                    break
                now = dt.datetime.now()
                self.store.raw(now, peer, "RX", chunk)
                buf += chunk
                if bytes(buf[:4]) in HTTP_VERBS:
                    await self.handle_http(reader, writer, peer, buf)
                    buf.clear()
                    break
                events, junk = parse_stream(buf, self.encodings)
                self.save(now, peer, events, junk)
                if self.ack and any(e["mode"].startswith("hex") and e["checksum_ok"] for e in events):
                    for e in events:
                        if e["mode"].startswith("hex"):
                            writer.write(self.ack)
                    await writer.drain()
                    self.store.raw(dt.datetime.now(), peer, "TX", self.ack)
        except (ConnectionError, OSError) as e:
            log.warning("connection %s error: %s", peer, e)
        finally:
            if buf:
                events, junk = parse_stream(buf, self.encodings, final=True)
                self.save(dt.datetime.now(), peer, events, junk)
            self.store.raw(dt.datetime.now(), peer, "CLOSE", "")
            log.info("closed %s", peer)
            try:
                writer.close()
            except Exception:
                pass

    async def run(self):
        server = await asyncio.start_server(self.handle, self.cfg["listen_host"], self.cfg["port"])
        log.info("soyal-logger %s listening on %s:%s, writing to %s",
                 VERSION, self.cfg["listen_host"], self.cfg["port"], self.store.root)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        self.status.running()

        async def heartbeat():
            while True:
                await asyncio.sleep(HEARTBEAT_SEC)
                self.status.beat()
        beat = asyncio.ensure_future(heartbeat())
        async with server:
            await stop.wait()
        beat.cancel()
        self.status.stopped()
        log.info("stopped")


# --------------------------------------------------------------------------- cli

def load_config(path, quiet=False):
    cfg = dict(DEFAULT_CONFIG)
    if path:
        path = os.path.expanduser(path)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                cfg.update(json.load(f))
        elif not quiet:
            log.warning("config %s not found, using defaults (output_dir %s)", path, cfg["output_dir"])
    att = dict(DEFAULT_CONFIG["attendance"])
    att["header_names"] = dict(att["header_names"])
    user_att = cfg.get("attendance") or {}
    att["header_names"].update(user_att.get("header_names") or {})
    att.update({k: v for k, v in user_att.items() if k != "header_names"})
    cfg["attendance"] = att
    return cfg


def redecode(cfg):
    """Rebuild records/ (and attendance files) from raw/ logs. Old files are kept as .bak."""
    col = Collector(cfg)
    store = col.store
    if store.attendance:
        store.attendance.reset_mode = True
    for name in sorted(os.listdir(store.raw_dir)):
        if not name.endswith(".log"):
            continue
        for ext in (".csv", ".jsonl"):
            p = os.path.join(store.rec_dir, name[:-4] + ext)
            if os.path.exists(p):
                os.replace(p, p + ".bak")
        store._seen_day = None
        bufs = {}
        with open(os.path.join(store.raw_dir, name), encoding="utf-8") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) != 4:
                    continue
                ts, peer, kind, data = parts
                now = dt.datetime.fromisoformat(ts)
                if kind == "CONNECT":
                    bufs[peer] = bytearray()
                elif kind == "RX":
                    buf = bufs.setdefault(peer, bytearray())
                    buf += bytes.fromhex(data)
                    if bytes(buf[:4]) in HTTP_VERBS:
                        buf.clear(); continue
                    events, _ = parse_stream(buf, col.encodings)
                    col.save(now, peer, events, [])
                elif kind == "CLOSE" and bufs.get(peer):
                    events, _ = parse_stream(bufs.pop(peer), col.encodings, final=True)
                    col.save(now, peer, events, [])
        print("re-decoded", name)


def self_test():
    """Decode known messages; used by `brew test`."""
    enc = DEFAULT_CONFIG["text_encodings"]
    cases = [
        # SOYAL "Active Message Sending Example" (card)
        (b"21'05/12 13:38:54 [001.17:0B](0)00000000D4B81403 rSammi            (M11)Normal Access\n",
         {"event_time": "2021-05-12T13:38:54", "node": 1, "sub_code": 17, "function_code": "0x0B",
          "event_code": "M11", "card": "54456:05123", "alias": "Sammi"}),
        # fingerprint: no card (65535:65535), `00012` = user 12
        (b"25'01/06 08:59:30 [001.17:27](0)65535:65535     `00012` (M39)Access by FingerPrint\n",
         {"event_time": "2025-01-06T08:59:30", "function_code": "0x27", "event_code": "M39",
          "user_address": 12, "card": "", "event_name": "Access by FingerPrint"}),
        # Big5 alias
        ("25'01/06 08:00:00 [001.17:0B](0)0000000012345678 r王小明 (M11)Normal Access\n".encode("cp950"),
         {"alias": "王小明", "card": "04660:22136"}),
        # HEX-mode event frame
        (bytes.fromhex("7E23000B010F1E080206011911000C0000000000000000000000000000000000000000ED6D"),
         {"mode": "hex", "checksum_ok": True, "node": 1, "function_code": "0x0B",
          "event_time": "2025-01-06T08:30:15", "sub_code": 17, "user_address": 12}),
    ]
    for data, want in cases:
        events, junk = parse_stream(bytearray(data), enc, final=True)
        if len(events) != 1 or junk:
            raise SystemExit("self-test failed: %r -> %r %r" % (data, events, junk))
        for k, v in want.items():
            if events[0].get(k) != v:
                raise SystemExit("self-test failed: %s = %r, expected %r" % (k, events[0].get(k), v))

    # attendance line layout and employee-number template
    opts = dict(DEFAULT_CONFIG["attendance"], employee_id="E{n}", employee_id_offset=10000)
    events, _ = parse_stream(bytearray(cases[1][0]), enc, final=True)
    path, text = Attendance("/x", opts).line(events[0])
    if (path, text) != ("/x/attendance/20250106.txt", "20250106 0859 E10012"):
        raise SystemExit("self-test failed: attendance %r %r" % (path, text))
    opts = dict(opts, columns=["date", "time", "card", "employee"], employee_id="{user:05d}")
    if Attendance("/x", opts).line(events[0])[1] != "20250106 0859 12 00012":
        raise SystemExit("self-test failed: attendance columns")
    if Attendance("/x", opts).line({"event_time": "2025-01-06T08:00:00", "user_address": ""}) is not None:
        raise SystemExit("self-test failed: attendance must skip events without a user")
    print("Self-tests passed")


def write_config(path, cfg, updates):
    path = os.path.expanduser(path)
    current = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            current = json.load(f)
    else:
        current = {k: DEFAULT_CONFIG[k] for k in ("listen_host", "port", "output_dir", "formats")}
    current.update(updates)
    if current.get("output_dir"):
        current["output_dir"] = os.path.abspath(os.path.expanduser(current["output_dir"]))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print("wrote %s" % path)
    print(json.dumps(current, indent=2, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser(
        prog="soyal-logger",
        description="Receive events pushed by a SOYAL E-series controller and save them to a folder.")
    ap.add_argument("-c", "--config", default=os.environ.get("SOYAL_LOGGER_CONFIG", DEFAULT_CONFIG_PATH),
                    help="config file (default: %(default)s, or $SOYAL_LOGGER_CONFIG)")
    ap.add_argument("-o", "--output-dir", default=os.environ.get("SOYAL_LOGGER_OUTPUT_DIR"),
                    help="folder for raw/ and records/ (overrides the config; or $SOYAL_LOGGER_OUTPUT_DIR)")
    ap.add_argument("-p", "--port", type=int, help="TCP port to listen on (overrides the config)")
    ap.add_argument("--init", action="store_true",
                    help="create or update the config file with --output-dir/--port, then exit")
    ap.add_argument("--show-config", action="store_true", help="print the effective configuration and exit")
    ap.add_argument("--decode", metavar="DATA",
                    help="decode one message (hex bytes, or a text-mode line with --text) and exit")
    ap.add_argument("--text", action="store_true", help="treat --decode DATA as a text-mode line")
    ap.add_argument("--redecode", action="store_true", help="rebuild records/ from raw/ logs and exit")
    ap.add_argument("--self-test", action="store_true", help="run built-in decoder tests and exit")
    ap.add_argument("--status", action="store_true",
                    help="say whether the service is running and recording, then exit (1 if not)")
    ap.add_argument("--json", action="store_true", help="with --status: print JSON (used by the menu bar app)")
    ap.add_argument("--lang", default="en", choices=sorted(MESSAGES), help="with --status: language")
    ap.add_argument("--restart", action="store_true", help="restart the background service")
    ap.add_argument("--start-at-boot", action="store_true",
                    help="run the Homebrew service from boot, also when no one is logged in (asks for sudo)")
    ap.add_argument("--start-at-login", action="store_true",
                    help="run the Homebrew service only while this user is logged in (the default)")
    ap.add_argument("--version", action="version", version="soyal-logger " + VERSION)
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")

    if args.self_test:
        self_test()
        return
    if args.init:
        updates = {}
        if args.output_dir:
            updates["output_dir"] = args.output_dir
        if args.port:
            updates["port"] = args.port
        write_config(args.config, DEFAULT_CONFIG, updates)
        return

    if args.status:
        try:
            cfg = load_config(args.config, quiet=True)
        except ValueError:
            cfg = dict(DEFAULT_CONFIG)
        rep = status_report(args.config, cfg, args.lang)
        if args.json:
            print(json.dumps(rep, ensure_ascii=False))
            return
        print(rep["title"])
        for line in rep["lines"]:
            print("  " + line)
        for line in rep["log"]:
            print("  log: " + line)
        sys.exit(0 if rep["level"] == "ok" else 1)
    if args.restart:
        sys.exit(restart_service())
    if args.start_at_boot or args.start_at_login:
        sys.exit(set_start_mode("boot" if args.start_at_boot else "login"))

    service = not (args.show_config or args.decode or args.redecode)
    spath = status_path_for(args.config)
    try:
        try:
            cfg = load_config(args.config, quiet=bool(args.decode))
        except ValueError as e:
            raise SystemExit("%s: not valid JSON (%s)" % (os.path.expanduser(args.config), e))
        if args.output_dir:
            cfg["output_dir"] = args.output_dir
        if args.port:
            cfg["port"] = args.port
        validate_config(cfg, os.path.expanduser(args.config))
    except SystemExit as e:
        if service and e.code not in (None, 0):
            write_failure(spath, e.code)
        raise
    if args.show_config:
        print(json.dumps(cfg, indent=2, ensure_ascii=False))
        return
    if args.decode:
        buf = bytearray(args.decode.encode("utf-8") + b"\n") if args.text \
            else bytearray.fromhex(args.decode.replace(":", " "))
        events, junk = parse_stream(buf, cfg["text_encodings"], final=True)
        for ev in events:
            print(json.dumps(ev, ensure_ascii=False))
        if junk:
            print("unparsed:", [j.hex(" ") for j in junk])
        return
    if args.redecode:
        redecode(cfg)
        return

    status = Status(spath, cfg)
    logging.getLogger().addHandler(_StatusLogHandler(status))
    try:
        col = Collector(cfg, status)
        status.recount(col.store)
        asyncio.run(col.run())
    except (OSError, SystemExit) as e:
        if isinstance(e, SystemExit) and e.code in (None, 0):
            raise
        msg = e.code if isinstance(e, SystemExit) else str(e)
        log.error("cannot start: %s", msg)
        write_failure(spath, msg)
        sys.exit(1)


if __name__ == "__main__":
    main()
