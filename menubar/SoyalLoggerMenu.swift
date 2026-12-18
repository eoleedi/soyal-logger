// Soyal Logger menu bar app.
//
// Shows whether the soyal-logger service is recording punches, using
// `soyal-logger --status --json`, and posts a notification when it stops,
// fails to start, can't save, or this Mac's IP address changes.
//
// Build:  scripts/build-app.sh  (SoyalLogger.app and a zip for the Homebrew cask)
// Run:    SoyalLoggerMenu [--soyal-logger PATH] [--config PATH] [--once] [--test-notification]

import AppKit
import ServiceManagement
import UserNotifications

struct Report: Decodable {
    var level: String            // ok, warning, error
    var title: String
    var lines: [String]
    var log: [String]?
    var output_dir: String?
    var today_file: String?
    var log_file: String?
    var version: String?
}

let zh = Locale.preferredLanguages.first?.hasPrefix("zh") ?? false

func L(_ en: String, _ zhHant: String) -> String { zh ? zhHant : en }

// --------------------------------------------------------------------------- arguments

var toolPath: String? = nil
var configPath: String? = nil
var once = false
var openMenuAfter: Double? = nil      // testing: open the menu by itself after N seconds
var testNotification = false          // --test-notification: post one notification, report, quit
do {
    var args = CommandLine.arguments.dropFirst().makeIterator()
    while let a = args.next() {
        switch a {
        case "--soyal-logger": toolPath = args.next()
        case "--config": configPath = args.next()
        case "--once": once = true
        case "--open-menu-after": openMenuAfter = args.next().flatMap(Double.init)
        case "--test-notification": testNotification = true
        default: break
        }
    }
    if toolPath == nil {
        toolPath = ["/opt/homebrew/bin/soyal-logger", "/usr/local/bin/soyal-logger"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
    }
}

// --------------------------------------------------------------------------- running soyal-logger

func run(_ extra: [String], timeout: TimeInterval = 20) -> (Int32, String) {
    guard let tool = toolPath else { return (127, "soyal-logger not found") }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: tool)
    var args = extra
    if let c = configPath { args += ["--config", c] }
    p.arguments = args
    let out = Pipe()
    p.standardOutput = out
    p.standardError = out
    do { try p.run() } catch { return (127, "\(tool): \(error.localizedDescription)") }
    let deadline = Date().addingTimeInterval(timeout)
    while p.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
    if p.isRunning { p.terminate(); return (124, "soyal-logger did not answer") }
    let data = out.fileHandleForReading.readDataToEndOfFile()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

func fetchReport() -> Report {
    let (_, text) = run(["--status", "--json", "--lang", zh ? "zh" : "en"])
    let json = text.split(separator: "\n").last { $0.hasPrefix("{") }.map(String.init) ?? ""
    if let r = try? JSONDecoder().decode(Report.self, from: Data(json.utf8)) { return r }
    return Report(level: "error", title: L("Can't check soyal-logger", "無法檢查 soyal-logger"),
                  lines: [String(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300))])
}

if once {                                   // for testing: print what the menu would show
    let r = fetchReport()
    print("[\(r.level)] \(r.title)")
    r.lines.forEach { print("  " + $0) }
    exit(r.level == "ok" ? 0 : 1)
}

// --------------------------------------------------------------------------- helpers

/// Wrap text for a menu item; CJK characters count double.
func wrap(_ s: String, width: Int = 56) -> String {
    var lines: [String] = [], cur = "", w = 0
    for word in s.split(separator: " ", omittingEmptySubsequences: false) {
        for chunk in splitWide(String(word), width: width) {
            let cw = chunk.unicodeScalars.reduce(0) { $0 + ($1.value > 0x2E80 ? 2 : 1) }
            if w > 0 && w + 1 + cw > width { lines.append(cur); cur = ""; w = 0 }
            if w > 0 { cur += " "; w += 1 }
            cur += chunk; w += cw
        }
    }
    if !cur.isEmpty { lines.append(cur) }
    return lines.joined(separator: "\n")
}

/// Split one long word (e.g. a CJK sentence without spaces) into pieces that fit.
func splitWide(_ word: String, width: Int) -> [String] {
    var out: [String] = [], cur = "", w = 0
    for ch in word {
        let cw = ch.unicodeScalars.first.map { $0.value > 0x2E80 ? 2 : 1 } ?? 1
        if w + cw > width { out.append(cur); cur = ""; w = 0 }
        cur.append(ch); w += cw
    }
    if !cur.isEmpty || out.isEmpty { out.append(cur) }
    return out
}

func symbol(_ name: String, _ color: NSColor?, _ label: String) -> NSImage? {
    guard var img = NSImage(systemSymbolName: name, accessibilityDescription: label) else { return nil }
    var cfg = NSImage.SymbolConfiguration(pointSize: 15, weight: .regular)
    if let color = color { cfg = cfg.applying(NSImage.SymbolConfiguration(paletteColors: [color])) }
    img = img.withSymbolConfiguration(cfg) ?? img
    img.isTemplate = (color == nil)
    return img
}

// --------------------------------------------------------------------------- app

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, UNUserNotificationCenterDelegate {
    var item: NSStatusItem!
    var report: Report?
    var checking = false
    var badPolls = 0
    var notifiedKey = ""                 // level+title of the problem we last notified about
    var lastNotified = Date.distantPast
    var useBanners = false

    func applicationDidFinishLaunching(_ n: Notification) {
        // one icon only: a second launch (Finder, Spotlight, login) just quits
        let me = ProcessInfo.processInfo.processIdentifier
        if !testNotification, let id = Bundle.main.bundleIdentifier,
           NSRunningApplication.runningApplications(withBundleIdentifier: id).contains(where: { $0.processIdentifier != me }) {
            logErr("already running; quitting this copy")
            NSApp.terminate(nil)
            return
        }
        // first launch: open at login by default (the user can turn it off in the menu)
        if !testNotification && !UserDefaults.standard.bool(forKey: "LoginItemConfigured") {
            UserDefaults.standard.set(true, forKey: "LoginItemConfigured")
            setOpenAtLogin(true)
        }
        // start next to the clock: new icons otherwise go to the far left, under the notch on MacBooks
        UserDefaults.standard.register(defaults: ["NSStatusItem Preferred Position SoyalLogger": 230])
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.autosaveName = "SoyalLogger"
        item.button?.image = symbol("touchid", nil, "Soyal Logger")
        let menu = NSMenu()
        menu.delegate = self
        menu.autoenablesItems = false
        item.menu = menu

        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { granted, error in
            logErr("notifications " + (granted ? "allowed" : "not allowed")
                   + (error.map { ": \($0.localizedDescription)" } ?? "") + (granted ? "" : "; using osascript"))
            DispatchQueue.main.async {
                self.useBanners = granted
                if testNotification {
                    self.sendTest()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 3) { NSApp.terminate(nil) }
                }
            }
        }
        if testNotification { return }
        refresh()
        Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in self?.refresh() }
        if let d = openMenuAfter {
            DispatchQueue.main.asyncAfter(deadline: .now() + d) { self.item.button?.performClick(nil) }
        }
    }

    func refresh() {
        if checking { return }
        checking = true
        DispatchQueue.global(qos: .utility).async {
            let r = fetchReport()
            DispatchQueue.main.async {
                self.checking = false
                self.apply(r)
            }
        }
    }

    func apply(_ r: Report) {
        report = r
        switch r.level {
        case "ok":
            item.button?.image = symbol("touchid", nil, r.title)
        case "warning":
            item.button?.image = symbol("exclamationmark.triangle.fill", .systemOrange, r.title)
        default:
            item.button?.image = symbol("xmark.octagon.fill", .systemRed, r.title)
        }
        item.button?.toolTip = "Soyal Logger: " + r.title

        if r.level == "ok" {
            if !notifiedKey.isEmpty {
                notify(L("Soyal Logger is recording again", "打卡記錄已恢復"), r.lines.first ?? r.title)
            }
            badPolls = 0
            notifiedKey = ""
            return
        }
        // a restart briefly looks like "stopped": wait for a second check before alerting
        badPolls += 1
        let key = r.level + "|" + r.title
        let due = key != notifiedKey || Date().timeIntervalSince(lastNotified) > 3600
        if badPolls >= 2 && due {
            notify("Soyal Logger: " + r.title, r.lines.first ?? "")
            notifiedKey = key
            lastNotified = Date()
        }
    }

    func notify(_ title: String, _ body: String) {
        if useBanners {
            let c = UNMutableNotificationContent()
            c.title = title
            c.body = body
            c.sound = .default
            UNUserNotificationCenter.current().add(
                UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
        } else {
            // notifications not allowed for the app: fall back to AppleScript's notification
            let esc = { (s: String) in s.replacingOccurrences(of: "\\", with: "\\\\")
                                        .replacingOccurrences(of: "\"", with: "\\\"") }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", "display notification \"\(esc(body))\" with title \"\(esc(title))\" sound name \"Funk\""]
            try? p.run()
        }
    }

    func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification,
                                withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .list, .sound])
    }

    // ----------------------------------------------------------------------- menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        guard let r = report else {
            menu.addItem(info(L("Checking…", "檢查中…")))
            addCommonItems(menu)
            return
        }
        let head = NSMenuItem()
        let color: NSColor = r.level == "ok" ? .systemGreen : (r.level == "warning" ? .systemOrange : .systemRed)
        let t = NSMutableAttributedString(string: "● ", attributes: [.foregroundColor: color,
                                                                     .font: NSFont.menuFont(ofSize: 14)])
        t.append(NSAttributedString(string: r.title, attributes: [.font: NSFont.boldSystemFont(ofSize: 14),
                                                                   .foregroundColor: NSColor.labelColor]))
        head.attributedTitle = t
        head.isEnabled = false
        menu.addItem(head)
        for line in r.lines { menu.addItem(info(line)) }
        if let log = r.log, !log.isEmpty {
            menu.addItem(.separator())
            menu.addItem(info(L("Service log:", "服務記錄："), small: true))
            for line in log { menu.addItem(info(line, small: true)) }
        }
        menu.addItem(.separator())
        if let f = r.today_file {
            menu.addItem(action(L("Open Today's Punch File", "開啟今日打卡檔"), #selector(openToday), key: "o"))
            menu.items.last?.representedObject = f
        }
        if r.output_dir != nil {
            menu.addItem(action(L("Open Data Folder", "開啟資料夾"), #selector(openFolder), key: "f"))
        }
        if r.log_file != nil {
            menu.addItem(action(L("Open Service Log", "開啟服務記錄"), #selector(openLog), key: "l"))
        }
        menu.addItem(.separator())
        menu.addItem(action(L("Restart Service", "重新啟動服務"), #selector(restart), key: "r"))
        addCommonItems(menu)
    }

    func addCommonItems(_ menu: NSMenu) {
        menu.addItem(action(L("Check Now", "立即檢查"), #selector(checkNow), key: ""))
        menu.addItem(action(L("Send Test Notification", "傳送測試通知"), #selector(sendTest), key: ""))
        let login = action(L("Open at Login", "登入時開啟"), #selector(toggleOpenAtLogin), key: "")
        login.state = openAtLogin ? .on : .off
        menu.addItem(login)
        if !useBanners {
            menu.addItem(action(L("Turn On Notifications…", "開啟通知…"), #selector(openNotificationSettings), key: ""))
        }
        menu.addItem(.separator())
        if let v = report?.version { menu.addItem(info("soyal-logger \(v)", small: true)) }
        menu.addItem(action(L("Quit Menu Bar App", "結束選單列程式"), #selector(quit), key: "q"))
    }

    func info(_ s: String, small: Bool = false) -> NSMenuItem {
        let m = NSMenuItem()
        m.attributedTitle = NSAttributedString(string: wrap(s, width: small ? 70 : 56), attributes: [
            .font: small ? NSFont.monospacedSystemFont(ofSize: 10, weight: .regular) : NSFont.menuFont(ofSize: 13),
            .foregroundColor: small ? NSColor.secondaryLabelColor : NSColor.labelColor])
        m.isEnabled = false
        return m
    }

    func action(_ title: String, _ sel: Selector, key: String) -> NSMenuItem {
        let m = NSMenuItem(title: title, action: sel, keyEquivalent: key)
        m.target = self
        return m
    }

    @objc func openToday(_ sender: NSMenuItem) {
        if let f = sender.representedObject as? String { NSWorkspace.shared.open(URL(fileURLWithPath: f)) }
    }

    @objc func openFolder() {
        if let d = report?.output_dir { NSWorkspace.shared.open(URL(fileURLWithPath: d)) }
    }

    @objc func openLog() {
        if let f = report?.log_file { NSWorkspace.shared.open(URL(fileURLWithPath: f)) }
    }

    @objc func restart() {
        item.button?.image = symbol("arrow.clockwise.circle", nil, "restarting")
        DispatchQueue.global(qos: .userInitiated).async {
            let (code, out) = run(["--restart"], timeout: 60)
            DispatchQueue.main.async {
                if code != 0 {
                    self.notify(L("Could not restart soyal-logger", "無法重新啟動 soyal-logger"),
                                String(out.trimmingCharacters(in: .whitespacesAndNewlines).suffix(200)))
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.refresh() }
            }
        }
    }

    @objc func checkNow() { refresh() }

    var openAtLogin: Bool { SMAppService.mainApp.status == .enabled }

    func setOpenAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            logErr("open at login " + (on ? "on" : "off"))
        } catch {
            logErr("open at login could not be changed: \(error.localizedDescription)")
        }
    }

    @objc func toggleOpenAtLogin() { setOpenAtLogin(!openAtLogin) }

    @objc func openNotificationSettings() {
        let id = Bundle.main.bundleIdentifier ?? ""
        let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)")!
        NSWorkspace.shared.open(url)
    }

    @objc func sendTest() {
        notify(L("Soyal Logger: test notification", "Soyal Logger：測試通知"),
               L("Alerts will look like this when the service stops or can't save punches.",
                 "服務停止或無法儲存打卡時，會像這樣通知您。"))
        logErr("test notification sent via " + (useBanners ? "UserNotifications" : "osascript"))
    }

    @objc func quit() { NSApp.terminate(nil) }
}

let logURL = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Logs/soyal-logger-menubar.log")

func logErr(_ s: String) {
    let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    let line = (f.string(from: Date()) + " " + s + "\n").data(using: .utf8)!
    FileHandle.standardError.write(line)
    if !FileManager.default.fileExists(atPath: logURL.path) {
        FileManager.default.createFile(atPath: logURL.path, contents: nil)
    }
    if let h = try? FileHandle(forWritingTo: logURL) {
        h.seekToEndOfFile(); h.write(line); try? h.close()
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
