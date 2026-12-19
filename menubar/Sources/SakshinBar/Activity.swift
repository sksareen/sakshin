import AppKit
import Darwin
import Foundation

// ─── Live activity: what's using the CPU (and spinning the fan), and disk ──
// Samples `ps` every few seconds while the panel is open and every 30 s
// otherwise. macOS's %CPU is a decaying average over roughly the last minute,
// which is the right timescale for "why is my fan on". Helper processes are
// folded into the app that owns them (Chrome's renderers count as Chrome).

struct AppLoad: Identifiable, Hashable {
    var name: String
    /// Path of the .app bundle when the process lives inside one.
    var bundlePath: String?
    var cpu: Double          // percent of one core, summed over its processes
    var memMB: Double
    var pids: [Int32]
    var mine: Bool           // all processes owned by the current user
    var id: String { bundlePath ?? name }

    /// One plain line on what this is, for system processes people don't recognise.
    var hint: String? { AppLoad.hints[name] }

    static let hints: [String: String] = [
        "kernel_task": "macOS throttling the CPU to cool down; it's a symptom, not the cause",
        "WindowServer": "draws the screen; busy with many windows, displays or animations",
        "mds_stores": "Spotlight indexing; settles once it's caught up",
        "mds": "Spotlight indexing; settles once it's caught up",
        "mdworker_shared": "Spotlight reading new files",
        "backupd": "Time Machine backing up",
        "photoanalysisd": "Photos scanning your library",
        "mediaanalysisd": "Photos scanning your library",
        "bird": "iCloud Drive syncing",
        "cloudd": "iCloud syncing",
        "fileproviderd": "iCloud or a cloud drive syncing files",
        "softwareupdated": "macOS downloading an update",
        "XprotectService": "Apple's malware scan",
        "syspolicyd": "Gatekeeper checking an app",
        "trustd": "checking certificates",
        "com.docker.backend": "Docker's VM",
        "com.docker.virtualization": "Docker's VM",
        "Virtualization.VirtualMachine": "a virtual machine (Docker, Claude, or another VM)",
        "node": "a Node.js process (dev server, build or tool)",
        "bun": "a Bun process (dev server, build or tool)",
        "python3": "a Python process",
        "Python": "a Python process",
        "ollama": "Ollama running a local model",
        "swift-frontend": "Swift compiling",
        "rustc": "Rust compiling",
        "cargo": "Rust building",
        "clang": "C/C++ compiling",
    ]
}

enum Heat: Int, Comparable {
    case calm, warm, hot, throttled
    static func < (a: Heat, b: Heat) -> Bool { a.rawValue < b.rawValue }

    var label: String {
        switch self {
        case .calm: return "Calm"
        case .warm: return "Working"
        case .hot: return "Running hot"
        case .throttled: return "Throttling"
        }
    }
}

@MainActor
final class ActivityMonitor: ObservableObject {
    @Published var apps: [AppLoad] = []
    /// Biggest memory users, same grouping.
    @Published var memApps: [AppLoad] = []
    /// All processes, as a share of every core (0...1).
    @Published var totalShare: Double = 0
    @Published var thermal: ProcessInfo.ThermalState = ProcessInfo.processInfo.thermalState
    @Published var memUsed: UInt64 = 0
    let memTotal: UInt64 = ProcessInfo.processInfo.physicalMemory
    @Published var diskFree: Int64?
    @Published var diskTotal: Int64?
    @Published var sampledAt: Date?

    private var timer: Timer?
    private var panelOpen = false
    private var sampling = false
    let cores = max(ProcessInfo.processInfo.activeProcessorCount, 1)
    private let uid = getuid()

    init() {
        NotificationCenter.default.addObserver(forName: ProcessInfo.thermalStateDidChangeNotification,
                                               object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.thermal = ProcessInfo.processInfo.thermalState }
        }
        schedule()
        Task { await sample() }
    }

    func panel(open: Bool) {
        panelOpen = open
        schedule()
        if open { Task { await sample() } }
    }

    private func schedule() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: panelOpen ? 3 : 30, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.sample() }
        }
    }

    var heat: Heat {
        switch thermal {
        case .critical, .serious: return .throttled
        default: break
        }
        if thermal == .fair || totalShare >= 0.5 { return .hot }
        if totalShare >= 0.2 || (apps.first?.cpu ?? 0) >= 60 { return .warm }
        return .calm
    }

    /// Low disk, in the same steps the old separate tracker used.
    var diskLevel: Int {
        guard let free = diskFree else { return 0 }
        let gb = Double(free) / 1e9
        return gb < 5 ? 2 : gb < 15 ? 1 : 0
    }

    func sample() async {
        guard !sampling else { return }
        sampling = true
        defer { sampling = false }
        let uid = self.uid
        let result = await Task.detached(priority: .utility) { () -> ([AppLoad], [AppLoad], Double) in
            ActivityMonitor.readProcesses(myUID: uid)
        }.value
        apps = result.0
        memApps = result.1
        totalShare = min(result.2 / Double(cores * 100), 1)
        thermal = ProcessInfo.processInfo.thermalState
        let url = URL(fileURLWithPath: NSHomeDirectory())
        // Truly free, like df and Finder's "available" minus purgeable; macOS's
        // "important usage" figure also counts purgeable space and reads high.
        if let v = try? url.resourceValues(forKeys: [.volumeAvailableCapacityKey, .volumeTotalCapacityKey]) {
            diskFree = v.volumeAvailableCapacity.map { Int64($0) }
            diskTotal = v.volumeTotalCapacity.map { Int64($0) }
        }
        if let used = Self.memoryUsed() { memUsed = used }
        sampledAt = Date()
    }

    /// Same figure as Activity Monitor's "Memory Used": app + wired + compressed.
    nonisolated static func memoryUsed() -> UInt64? {
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.stride / MemoryLayout<integer_t>.stride)
        let kr = withUnsafeMutablePointer(to: &stats) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return nil }
        let page = UInt64(vm_kernel_page_size)
        let app = UInt64(stats.internal_page_count) - UInt64(stats.purgeable_count)
        return (app + UInt64(stats.wire_count) + UInt64(stats.compressor_page_count)) * page
    }

    /// `ps` with full executable paths, grouped by owning app. Returns the top
    /// groups and the summed %CPU of everything.
    nonisolated static func readProcesses(myUID: uid_t) -> ([AppLoad], [AppLoad], Double) {
        guard let r = try? SakshinRunner.run("/bin/ps", ["-Ao", "pid=,uid=,pcpu=,rss=,comm="], env: nil, cwd: nil),
              let text = String(data: r.out, encoding: .utf8) else { return ([], [], 0) }
        var groups: [String: AppLoad] = [:]
        var total = 0.0
        let me = getpid()
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 4, omittingEmptySubsequences: true)
            guard parts.count == 5, let pid = Int32(parts[0]), let uid = UInt32(parts[1]),
                  let cpu = Double(parts[2]), let rss = Double(parts[3]) else { continue }
            if pid == me { continue }
            total += cpu
            let path = String(parts[4])
            let (name, bundle) = owner(of: path)
            let key = bundle ?? name
            var g = groups[key] ?? AppLoad(name: name, bundlePath: bundle, cpu: 0, memMB: 0, pids: [], mine: true)
            g.cpu += cpu
            g.memMB += rss / 1024
            g.pids.append(pid)
            if uid != myUID { g.mine = false }
            groups[key] = g
        }
        let top = groups.values
            .filter { $0.cpu >= 1 }
            .sorted { $0.cpu > $1.cpu }
        let mem = groups.values.sorted { $0.memMB > $1.memMB }
        return (Array(top.prefix(6)), Array(mem.prefix(3)), total)
    }

    /// "/Applications/Google Chrome.app/Contents/Frameworks/.../Google Chrome Helper (Renderer)"
    /// → ("Google Chrome", "/Applications/Google Chrome.app"). The outermost .app wins.
    nonisolated static func owner(of path: String) -> (String, String?) {
        if let range = path.range(of: ".app/") ?? (path.hasSuffix(".app") ? path.range(of: ".app") : nil) {
            let bundle = String(path[..<range.upperBound]).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let full = bundle.hasPrefix("/") ? bundle : "/" + bundle
            let name = (full as NSString).lastPathComponent.replacingOccurrences(of: ".app", with: "")
            // Background agents inside system bundles read better by their own name.
            if full.hasPrefix("/System/Library/") && !full.hasPrefix("/System/Applications") {
                return ((path as NSString).lastPathComponent, nil)
            }
            return (name, full)
        }
        return ((path as NSString).lastPathComponent, nil)
    }

    // ─── Actions (only ever from a click) ───────────────────────────────────

    func quit(_ app: AppLoad) {
        if let bundle = app.bundlePath {
            let running = NSWorkspace.shared.runningApplications.filter { $0.bundleURL?.path == bundle }
            if !running.isEmpty {
                running.forEach { $0.terminate() }
                Task { try? await Task.sleep(nanoseconds: 1_500_000_000); await sample() }
                return
            }
        }
        guard app.mine else { return }
        for pid in app.pids { kill(pid, SIGTERM) }
        Task { try? await Task.sleep(nanoseconds: 1_500_000_000); await sample() }
    }

    func openActivityMonitor() {
        NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/Utilities/Activity Monitor.app"))
    }

    static func gb(_ bytes: Int64) -> String {
        let g = Double(bytes) / 1e9
        return g >= 10 ? String(format: "%.0f GB", g) : String(format: "%.1f GB", g)
    }
}
