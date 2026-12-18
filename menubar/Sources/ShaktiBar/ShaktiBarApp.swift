import Combine
import ServiceManagement
import SwiftUI

// The menu bar item is an NSStatusItem (not MenuBarExtra) so it can tell a
// left click (open the panel) from a right click (quick menu: what the menu
// bar shows, scan now, quit).

@main
struct ShaktiBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Settings { EmptyView() }
    }
}

/// What the menu bar shows next to the shield.
enum BarMetric: String, CaseIterable, Identifiable {
    case none, cpu, memory, storage
    static let key = "barMetric"
    var id: String { rawValue }

    var label: String {
        switch self {
        case .none: return "Shield only"
        case .cpu: return "CPU"
        case .memory: return "Memory"
        case .storage: return "Storage"
        }
    }

    static var current: BarMetric {
        BarMetric(rawValue: UserDefaults.standard.string(forKey: key) ?? "") ?? .none
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let store = ShaktiStore()
    let activity = ActivityMonitor()
    private var item: NSStatusItem!
    private let popover = NSPopover()
    private var bag = Set<AnyCancellable>()

    func applicationDidFinishLaunching(_ note: Notification) {
        NSApp.setActivationPolicy(.accessory)
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.target = self
            button.action = #selector(clicked(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.imagePosition = .imageLeading
        }

        let host = NSHostingController(rootView: PanelView()
            .environmentObject(store)
            .environmentObject(activity))
        host.sizingOptions = .preferredContentSize
        popover.contentViewController = host
        popover.behavior = .transient
        popover.animates = false

        // Refresh the label whenever anything it shows changes (after the change lands).
        let changes: [AnyPublisher<Void, Never>] = [
            store.objectWillChange.map { _ in () }.eraseToAnyPublisher(),
            activity.objectWillChange.map { _ in () }.eraseToAnyPublisher(),
            NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification).map { _ in () }.eraseToAnyPublisher(),
        ]
        Publishers.MergeMany(changes)
            .debounce(for: .milliseconds(50), scheduler: RunLoop.main)
            .sink { [weak self] in self?.refreshLabel() }
            .store(in: &bag)
        refreshLabel()
    }

    @objc private func clicked(_ sender: NSStatusBarButton) {
        let e = NSApp.currentEvent
        if e?.type == .rightMouseUp || e?.modifierFlags.contains(.control) == true {
            showMenu()
        } else if popover.isShown {
            popover.performClose(nil)
        } else {
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    private func showMenu() {
        let menu = NSMenu()
        let header = NSMenuItem(title: "Show in menu bar", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        for m in BarMetric.allCases {
            let mi = NSMenuItem(title: m.label, action: #selector(pickMetric(_:)), keyEquivalent: "")
            mi.target = self
            mi.representedObject = m.rawValue
            mi.state = m == BarMetric.current ? .on : .off
            mi.indentationLevel = 1
            menu.addItem(mi)
        }
        menu.addItem(.separator())
        let scan = NSMenuItem(title: store.scanning ? "Scanning…" : "Scan now", action: #selector(scanNow), keyEquivalent: "")
        scan.target = self
        scan.isEnabled = !store.scanning
        menu.addItem(scan)
        let am = NSMenuItem(title: "Open Activity Monitor", action: #selector(openAM), keyEquivalent: "")
        am.target = self
        menu.addItem(am)
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit Shakti", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quit)
        // Show the menu for this click only, then hand left clicks back to the panel.
        item.menu = menu
        item.button?.performClick(nil)
        item.menu = nil
    }

    @objc private func pickMetric(_ sender: NSMenuItem) {
        UserDefaults.standard.set(sender.representedObject as? String, forKey: BarMetric.key)
        refreshLabel()
    }

    @objc private func scanNow() { Task { await store.scan() } }
    @objc private func openAM() { activity.openActivityMonitor() }

    private func refreshLabel() {
        guard let button = item?.button else { return }
        let symbol: String
        if store.report == nil {
            symbol = store.error == nil ? "shield" : "shield.slash"
        } else if store.attentionCount > 0 {
            symbol = store.worst == .critical ? "xmark.shield" : "exclamationmark.shield"
        } else {
            symbol = "checkmark.shield"
        }
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: "Shakti")
        img?.isTemplate = true
        button.image = img

        var parts: [String] = []
        if store.attentionCount > 0 { parts.append("\(store.attentionCount)") }
        let metric = BarMetric.current
        switch metric {
        case .none: break
        case .cpu: parts.append("\(Int((activity.totalShare * 100).rounded()))%")
        case .memory:
            if activity.memUsed > 0 {
                parts.append(String(format: "%.0f/%.0f GB", Double(activity.memUsed) / 1_073_741_824,
                                    Double(activity.memTotal) / 1_073_741_824))
            }
        case .storage:
            if let free = activity.diskFree { parts.append(ActivityMonitor.gb(free)) }
        }
        // Warnings still show even when another metric is picked.
        if activity.heat >= .hot && metric != .cpu { parts.append("🔥") }
        if activity.diskLevel > 0 && metric != .storage, let free = activity.diskFree {
            parts.append(ActivityMonitor.gb(free))
        }
        let text = parts.isEmpty ? "" : " " + parts.joined(separator: " · ")
        button.font = NSFont.monospacedDigitSystemFont(ofSize: NSFont.menuBarFont(ofSize: 0).pointSize, weight: .regular)
        button.title = text
        button.contentTintColor = store.worst == .critical ? .systemRed : activity.diskLevel == 2 ? .systemOrange : nil
        button.toolTip = "Shakti · left-click for the panel, right-click for options"
    }
}

enum Theme {
    static let accent = Color(red: 0.62, green: 0.32, blue: 0.86)   // Shakti violet
    static let clear = Color(red: 0.20, green: 0.66, blue: 0.45)
    static let card = Color.primary.opacity(0.045)

    static func color(_ s: Severity) -> Color {
        switch s {
        case .critical: return Color(red: 0.89, green: 0.24, blue: 0.24)
        case .high: return Color(red: 0.95, green: 0.50, blue: 0.16)
        case .medium: return Color(red: 0.88, green: 0.70, blue: 0.10)
        case .low: return Color(red: 0.25, green: 0.56, blue: 0.86)
        case .info: return Color.secondary
        }
    }
}

enum LoginItem {
    static var isEnabled: Bool { SMAppService.mainApp.status == .enabled }
    static func set(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            NSLog("Shakti: login item change failed: \(error)")
        }
    }
}
