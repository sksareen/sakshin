import Combine
import ServiceManagement
import SwiftUI

// The menu bar item is an NSStatusItem (not MenuBarExtra) so it can tell a
// left click (open the panel) from a right click (quick menu: what the menu
// bar shows, scan now, quit).

@main
struct SakshinBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Settings { EmptyView() }
    }
}

/// What the menu bar shows next to the shield: any combination, or none.
enum BarMetric: String, CaseIterable, Identifiable {
    case cpu, memory, storage
    static let key = "barMetrics"
    var id: String { rawValue }

    var label: String {
        switch self {
        case .cpu: return "CPU"
        case .memory: return "Memory"
        case .storage: return "Storage"
        }
    }

    /// Stored as "cpu,storage"; empty means shield only.
    static var selected: Set<BarMetric> {
        let raw = UserDefaults.standard.string(forKey: key) ?? ""
        return Set(raw.split(separator: ",").compactMap { BarMetric(rawValue: String($0)) })
    }

    static func toggle(_ m: BarMetric) {
        var s = selected
        if s.contains(m) { s.remove(m) } else { s.insert(m) }
        save(s)
    }

    static func save(_ s: Set<BarMetric>) {
        let ordered = allCases.filter { s.contains($0) }.map(\.rawValue)
        UserDefaults.standard.set(ordered.joined(separator: ","), forKey: key)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let store = SakshinStore()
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
        let selected = BarMetric.selected
        let none = NSMenuItem(title: "Shield only", action: #selector(shieldOnly), keyEquivalent: "")
        none.target = self
        none.state = selected.isEmpty ? .on : .off
        none.indentationLevel = 1
        menu.addItem(none)
        for m in BarMetric.allCases {
            let mi = NSMenuItem(title: m.label, action: #selector(pickMetric(_:)), keyEquivalent: "")
            mi.target = self
            mi.representedObject = m.rawValue
            mi.state = selected.contains(m) ? .on : .off
            mi.indentationLevel = 1
            menu.addItem(mi)
        }
        let white = NSMenuItem(title: "Always white", action: #selector(toggleWhite), keyEquivalent: "")
        white.target = self
        white.state = Self.alwaysWhite ? .on : .off
        white.indentationLevel = 1
        white.toolTip = "Draw the shield and numbers in white even when macOS picks dark for a light menu bar"
        menu.addItem(white)
        menu.addItem(.separator())
        let scan = NSMenuItem(title: store.scanning ? "Scanning…" : "Scan now", action: #selector(scanNow), keyEquivalent: "")
        scan.target = self
        scan.isEnabled = !store.scanning
        menu.addItem(scan)
        let am = NSMenuItem(title: "Open Activity Monitor", action: #selector(openAM), keyEquivalent: "")
        am.target = self
        menu.addItem(am)
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit Sakshin", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quit)
        // Show the menu for this click only, then hand left clicks back to the panel.
        item.menu = menu
        item.button?.performClick(nil)
        item.menu = nil
    }

    @objc private func pickMetric(_ sender: NSMenuItem) {
        if let raw = sender.representedObject as? String, let m = BarMetric(rawValue: raw) { BarMetric.toggle(m) }
        refreshLabel()
    }

    /// White label regardless of what macOS picks for the menu bar (off: follow the menu bar).
    static var alwaysWhite: Bool { UserDefaults.standard.bool(forKey: "barAlwaysWhite") }

    @objc private func toggleWhite() {
        UserDefaults.standard.set(!Self.alwaysWhite, forKey: "barAlwaysWhite")
        refreshLabel()
    }

    @objc private func shieldOnly() {
        BarMetric.save([])
        refreshLabel()
    }

    @objc private func scanNow() { Task { await store.scan() } }
    @objc private func openAM() { activity.openActivityMonitor() }

    /// The shield plus the label as one image. With no color it is a template
    /// image that macOS tints for the menu bar; with a color it is drawn as is.
    private static func barImage(symbol: String, text: String, color: NSColor?) -> NSImage? {
        let font = NSFont.monospacedDigitSystemFont(ofSize: NSFont.menuBarFont(ofSize: 0).pointSize, weight: .regular)
        let config = NSImage.SymbolConfiguration(pointSize: font.pointSize, weight: .regular)
        let ink = color ?? .black
        guard let icon = NSImage(systemSymbolName: symbol, accessibilityDescription: "Sakshin")?
            .withSymbolConfiguration(config.applying(.init(paletteColors: [ink]))) else { return nil }
        let attrs: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: ink]
        let label = NSAttributedString(string: text, attributes: attrs)
        let textSize = text.isEmpty ? .zero : label.size()
        let height = max(icon.size.height, ceil(textSize.height))
        let size = NSSize(width: ceil(icon.size.width + textSize.width), height: height)
        let image = NSImage(size: size, flipped: false) { _ in
            icon.draw(in: NSRect(x: 0, y: (height - icon.size.height) / 2,
                                 width: icon.size.width, height: icon.size.height))
            if !text.isEmpty {
                label.draw(at: NSPoint(x: icon.size.width, y: (height - textSize.height) / 2))
            }
            return true
        }
        image.isTemplate = color == nil
        image.accessibilityDescription = "Sakshin" + text
        return image
    }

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
        var parts: [String] = []
        if store.attentionCount > 0 { parts.append("\(store.attentionCount)") }
        let selected = BarMetric.selected
        if selected.contains(.cpu) { parts.append("\(Int((activity.totalShare * 100).rounded()))%") }
        if selected.contains(.memory), activity.memUsed > 0 {
            parts.append(String(format: "%.0f/%.0f GB", Double(activity.memUsed) / 1_073_741_824,
                                Double(activity.memTotal) / 1_073_741_824))
        }
        if selected.contains(.storage), let free = activity.diskFree { parts.append(ActivityMonitor.gb(free)) }
        let text = parts.isEmpty ? "" : " " + parts.joined(separator: " · ")
        // By default the shield and text are one template image that macOS tints
        // for the menu bar (dark on a light bar). "Always white" draws them white.
        let alert: NSColor? = store.worst == .critical ? .systemRed : activity.diskLevel == 2 ? .systemOrange : nil
        if Self.alwaysWhite {
            button.image = Self.barImage(symbol: symbol, text: text, color: alert ?? .white)
            button.contentTintColor = nil
        } else {
            button.image = Self.barImage(symbol: symbol, text: text, color: nil)
            button.contentTintColor = alert
        }
        button.title = ""
        button.setAccessibilityLabel("Sakshin" + text)
        button.toolTip = "Sakshin · left-click for the panel, right-click for options"
    }
}

enum Theme {
    static let accent = Color(red: 0.62, green: 0.32, blue: 0.86)   // Sakshin violet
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
            NSLog("Sakshin: login item change failed: \(error)")
        }
    }
}
