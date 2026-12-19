import AppKit
import Foundation
import UserNotifications

// ─── JSON shape of `audit.ts --json` ────────────────────────────────────────

enum Severity: String, CaseIterable, Decodable {
    case critical = "CRITICAL", high = "HIGH", medium = "MEDIUM", low = "LOW", info = "INFO"

    var rank: Int { Severity.allCases.firstIndex(of: self)! }

    var label: String {
        switch self {
        case .critical: return "Critical"
        case .high: return "High"
        case .medium: return "Medium"
        case .low: return "Low"
        case .info: return "Info"
        }
    }
}

struct Finding: Decodable, Hashable, Identifiable {
    var severity: Severity
    var category: String
    var message: String
    var file: String?
    var line: Int?
    var evidence: String?
    /// What to do about it. Optional: older audit versions don't send it.
    var fix: String?
    /// The audit's stable key for this finding ("CATEGORY: message").
    var key: String?

    enum CodingKeys: String, CodingKey {
        case severity, category, message, file, line, evidence, fix
        case key = "id"
    }

    var id: String { "\(severity.rawValue)|\(category)|\(message)|\(file ?? "")|\(line ?? 0)" }
    var ignoreKey: String { key ?? "\(category): \(message)" }
    /// Critical and high need a person; everything else is a note.
    var needsYou: Bool { severity == .critical || severity == .high }
    var isConfigChange: Bool { category == "INTEGRITY" && message.contains("changed since baseline") }
}

struct TopProc: Decodable, Hashable {
    var pid: String
    var name: String
    var cpu: Double
    var memMB: Double
}

struct SystemStats: Decodable {
    var totalMemGB: Double
    var usedMemGB: Double
    var freeMemGB: Double
    var compressedGB: Double
    var memPressure: String
    var cpuModel: String
    var cores: Int
    var load1: Double
    var loadPerCore: Double
    var uptime: String
    var topProcs: [TopProc]
}

struct AuditReport: Decodable {
    var findings: [Finding]
    var system: SystemStats?
    var elapsedMs: Int?

    enum CodingKeys: String, CodingKey {
        case findings, system
        case elapsedMs = "elapsed_ms"
    }

    func count(_ s: Severity) -> Int { findings.filter { $0.severity == s }.count }

    /// The "N listening: proc(:port) ..." line the port audit emits.
    var portsLine: String? {
        findings.first { $0.category == "PORTS" && $0.severity == .info && $0.message.contains("listening") }?.message
    }
}

// ─── Running the auditor ────────────────────────────────────────────────────

/// Runs `audit.ts --json` through the project's own tsx, with the token from
/// ~/.sakshin_token. GUI apps don't get the shell PATH, so node is looked up.
enum SakshinRunner {
    static let home = FileManager.default.homeDirectoryForCurrentUser.path

    static var sakshinDir: String {
        UserDefaults.standard.string(forKey: "sakshinDir") ?? "\(home)/coding/sakshin"
    }

    static let nodePath: String? = {
        let fm = FileManager.default
        var candidates = [
            "/opt/homebrew/bin/node",
            "/usr/local/bin/node",
            "\(SakshinRunner.home)/.volta/bin/node",
        ]
        let nvm = "\(SakshinRunner.home)/.nvm/versions/node"
        if let versions = try? fm.contentsOfDirectory(atPath: nvm) {
            for v in versions.sorted(by: >) { candidates.append("\(nvm)/\(v)/bin/node") }
        }
        if let hit = candidates.first(where: { fm.isExecutableFile(atPath: $0) }) { return hit }
        if let r = try? SakshinRunner.run("/bin/zsh", ["-lc", "command -v node"], env: nil, cwd: nil),
           let p = String(data: r.out, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           fm.isExecutableFile(atPath: p) {
            return p
        }
        return nil
    }()

    enum Failure: LocalizedError {
        case noNode, noSakshin(String), noToken, denied(String), badOutput(String)

        var errorDescription: String? {
            switch self {
            case .noNode: return "Couldn't find node. Install Node, or check your PATH."
            case .noSakshin(let dir): return "No Sakshin install at \(dir). Run npm install there."
            case .noToken: return "No ~/.sakshin_token yet. Run npm run setup in the Sakshin folder."
            case .denied(let msg): return msg
            case .badOutput(let msg): return "The audit didn't return a report. \(msg)"
            }
        }
    }

    struct Output { var out: Data; var err: Data; var status: Int32 }

    static func run(_ exe: String, _ args: [String], env: [String: String]?, cwd: String?) throws -> Output {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        if let env { p.environment = env }
        if let cwd { p.currentDirectoryURL = URL(fileURLWithPath: cwd) }
        let outPipe = Pipe(), errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        try p.run()
        // Drain stderr on another thread so a chatty run can't fill the pipe.
        var errData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        group.wait()
        return Output(out: outData, err: errData, status: p.terminationStatus)
    }

    static func audit(since: String) async throws -> AuditReport {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                do { cont.resume(returning: try auditSync(since: since)) }
                catch { cont.resume(throwing: error) }
            }
        }
    }

    private static func auditSync(since: String) throws -> AuditReport {
        let r = try runTsx(["--json", "--since=\(since)"])
        do {
            return try JSONDecoder().decode(AuditReport.self, from: r.out)
        } catch {
            throw Failure.badOutput(String(r.errText.prefix(160)))
        }
    }

    /// Re-baseline: tells Sakshin the current config is yours.
    static func accept() async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do { _ = try runTsx(["--accept"]); cont.resume() }
                catch { cont.resume(throwing: error) }
            }
        }
    }

    private static func runTsx(_ extra: [String]) throws -> (out: Data, errText: String) {
        guard let node = nodePath else { throw Failure.noNode }
        let dir = sakshinDir
        let tsx = "\(dir)/node_modules/tsx/dist/cli.mjs"
        guard FileManager.default.fileExists(atPath: "\(dir)/audit.ts"),
              FileManager.default.fileExists(atPath: tsx) else { throw Failure.noSakshin(dir) }
        guard let token = try? String(contentsOfFile: "\(home)/.sakshin_token", encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty else { throw Failure.noToken }

        var env = ProcessInfo.processInfo.environment
        env["SAKSHIN_TOKEN"] = token
        // lsof, sysctl and vm_stat live in the system dirs; keep node's dir too.
        let nodeDir = (node as NSString).deletingLastPathComponent
        env["PATH"] = "\(nodeDir):/usr/bin:/bin:/usr/sbin:/sbin:" + (env["PATH"] ?? "")

        let r = try run(node, [tsx, "audit.ts"] + extra, env: env, cwd: dir)
        let errText = String(data: r.err, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if errText.hasPrefix("DENIED") { throw Failure.denied(errText) }
        return (r.out, errText)
    }
}

// ─── "Looks fine" list (~/.sakshin.json → ignore) ───────────────────────────

enum SakshinConfigFile {
    static var path: String { "\(SakshinRunner.home)/.sakshin.json" }

    static func addIgnore(_ key: String) throws {
        var obj: [String: Any] = [:]
        if let data = FileManager.default.contents(atPath: path), !data.isEmpty {
            guard let parsed = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw NSError(domain: "Sakshin", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "~/.sakshin.json isn't a JSON object; fix it first."])
            }
            obj = parsed
        }
        var list = obj["ignore"] as? [String] ?? []
        if !list.contains(key) { list.append(key) }
        obj["ignore"] = list
        let out = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys])
        try out.write(to: URL(fileURLWithPath: path), options: .atomic)
    }
}

// ─── Flags for attic (~/.attic/flags/sakshin.json) ───────────────────────────

/// After each scan, the findings about one agent chat go where `attic work` reads them, so a chat
/// Sakshin flags high or critical shows as stopped there (and in Point's Projects tab). Written only
/// when attic's folder exists; holds the chat id, severity and message, no evidence.
enum AtticFlags {
    static func write(_ r: AuditReport) {
        let dir = "\(SakshinRunner.home)/.attic"
        guard FileManager.default.fileExists(atPath: dir) else { return }
        let flags: [[String: String]] = r.findings.compactMap { f in
            guard let file = f.file, file.hasSuffix(".jsonl") else { return nil }
            let chat = ((file as NSString).lastPathComponent as NSString).deletingPathExtension
            return ["chat": chat, "severity": f.severity.rawValue.lowercased(), "category": f.category, "note": f.message]
        }
        let obj: [String: Any] = ["tool": "sakshin", "written_at": ISO8601DateFormatter().string(from: Date()), "flags": flags]
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) else { return }
        try? FileManager.default.createDirectory(atPath: "\(dir)/flags", withIntermediateDirectories: true)
        try? data.write(to: URL(fileURLWithPath: "\(dir)/flags/sakshin.json"), options: .atomic)
    }
}

// ─── Store ──────────────────────────────────────────────────────────────────

@MainActor
final class SakshinStore: ObservableObject {
    @Published var report: AuditReport?
    @Published var lastScan: Date?
    @Published var scanning = false
    @Published var error: String?

    private var timer: Timer?
    private let notifiedKey = "notifiedFindingIDs"

    var since: String { UserDefaults.standard.string(forKey: "since") ?? "24h" }
    var intervalMinutes: Int {
        let v = UserDefaults.standard.integer(forKey: "intervalMinutes")
        return v == 0 && UserDefaults.standard.object(forKey: "intervalMinutes") == nil ? 15 : v
    }

    /// Worst severity that needs attention (ignores low/info).
    var worst: Severity? {
        guard let r = report else { return nil }
        if r.count(.critical) > 0 { return .critical }
        if r.count(.high) > 0 { return .high }
        return nil
    }

    var attentionCount: Int {
        guard let r = report else { return 0 }
        return r.count(.critical) + r.count(.high)
    }

    init() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        reschedule()
        Task { await scan() }
    }

    func reschedule() {
        timer?.invalidate()
        timer = nil
        let mins = intervalMinutes
        guard mins > 0 else { return }
        timer = Timer.scheduledTimer(withTimeInterval: TimeInterval(mins * 60), repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.scan() }
        }
    }

    func scan() async {
        guard !scanning else { return }
        scanning = true
        defer { scanning = false }
        do {
            let r = try await SakshinRunner.audit(since: since)
            report = r
            lastScan = Date()
            error = nil
            notifyNew(r)
            AtticFlags.write(r)
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// One notification per critical/high finding, the first time it shows up.
    private func notifyNew(_ r: AuditReport) {
        var seen = Set(UserDefaults.standard.stringArray(forKey: notifiedKey) ?? [])
        let fresh = r.findings.filter { ($0.severity == .critical || $0.severity == .high) && !seen.contains($0.id) }
        guard !fresh.isEmpty else { return }
        let content = UNMutableNotificationContent()
        if fresh.count == 1, let f = fresh.first {
            content.title = "Sakshin: \(f.severity.label.lowercased()) · \(f.category.capitalized)"
            content.body = f.message
        } else {
            content.title = "Sakshin found \(fresh.count) new issues"
            content.body = fresh.prefix(3).map { $0.message }.joined(separator: "\n")
        }
        content.sound = fresh.contains { $0.severity == .critical } ? .default : nil
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
        fresh.forEach { seen.insert($0.id) }
        UserDefaults.standard.set(Array(seen.suffix(500)), forKey: notifiedKey)
    }

    // ── Per-finding actions ──

    /// "Looks fine": never show this finding again (stored in ~/.sakshin.json).
    func looksFine(_ f: Finding) {
        do {
            try SakshinConfigFile.addIgnore(f.ignoreKey)
            report?.findings.removeAll { $0.ignoreKey == f.ignoreKey }
        } catch {
            self.error = "Couldn't save: \(error.localizedDescription)"
        }
    }

    /// "Accept change": the config change is yours; make it the new normal.
    func acceptChanges() async {
        scanning = true
        do {
            try await SakshinRunner.accept()
            scanning = false
            await scan()
        } catch {
            scanning = false
            self.error = error.localizedDescription
        }
    }

    /// "Fix with Claude": opens Claude Code in Terminal with the finding, asking it to
    /// explain, propose the smallest fix and wait for an OK before changing anything.
    func fixWithClaude(_ f: Finding) {
        var brief = """
        My local security auditor Sakshin flagged this in my Claude Code setup. In 2-3 sentences, tell me \
        whether it's a real risk or noise. Then propose the smallest fix and wait for my OK before changing anything. \
        If it's noise, say so and stop.

        [\(f.severity.rawValue)] \(f.category): \(f.message)
        """
        if let file = f.file { brief += "\nFile: \(file)" + (f.line.map { ":\($0)" } ?? "") }
        if let ev = f.evidence { brief += "\nEvidence: \(ev)" }
        if let fix = f.fix { brief += "\nSakshin's suggestion: \(fix)" }
        let script = """
        #!/bin/zsh -l
        cd ~
        claude \(shellQuote(brief))
        """
        openCommandFile(script, name: "sakshin-fix.command")
    }

    /// "Free up space…": Claude finds what's big and safe to clear, and asks before deleting.
    func freeUpSpace(free: Int64) {
        let brief = """
        My Mac's disk has only \(ActivityMonitor.gb(free)) free. Measure the usual space hogs (caches, build \
        folders, node_modules and target dirs in ~/coding, Docker, model weights, simulators, Downloads, Trash) \
        with du, and show me the biggest ones in a short table with what each is and whether it's safe to clear. \
        Don't delete anything until I say which ones.
        """
        let script = """
        #!/bin/zsh -l
        cd ~
        claude \(shellQuote(brief))
        """
        openCommandFile(script, name: "sakshin-space.command")
    }

    private func openCommandFile(_ script: String, name: String) {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        do {
            try script.write(to: url, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
            NSWorkspace.shared.open(url)
        } catch {
            self.error = "Couldn't open Terminal: \(error.localizedDescription)"
        }
    }

    /// Opens the full colour TUI report in Terminal.
    func openFullReport() {
        let script = """
        #!/bin/zsh -l
        cd \(shellQuote(SakshinRunner.sakshinDir))
        SAKSHIN_TOKEN=$(cat ~/.sakshin_token) npx tsx audit.ts --full --since=\(since)
        """
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("sakshin-report.command")
        do {
            try script.write(to: url, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
            NSWorkspace.shared.open(url)
        } catch {
            self.error = "Couldn't open Terminal: \(error.localizedDescription)"
        }
    }

    private func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
}

enum Fmt {
    static func ago(_ d: Date) -> String {
        if Date().timeIntervalSince(d) < 60 { return "just now" }
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .full
        return f.localizedString(for: d, relativeTo: Date())
    }

    static func window(_ s: String) -> String {
        switch s {
        case "1h": return "last hour"
        case "24h": return "last 24 hours"
        case "7d": return "last 7 days"
        default: return "last \(s)"
        }
    }
}
