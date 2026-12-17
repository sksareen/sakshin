import ServiceManagement
import SwiftUI

@main
struct ShaktiBarApp: App {
    @StateObject private var store = ShaktiStore()

    var body: some Scene {
        MenuBarExtra {
            PanelView()
                .environmentObject(store)
        } label: {
            MenuBarLabel(store: store)
        }
        .menuBarExtraStyle(.window)
    }
}

/// A shield in the menu bar: checked when clear, a count when something needs a look.
struct MenuBarLabel: View {
    @ObservedObject var store: ShaktiStore

    var body: some View {
        if store.report == nil {
            Image(systemName: store.error == nil ? "shield" : "shield.slash")
        } else if store.attentionCount > 0 {
            Image(systemName: store.worst == .critical ? "xmark.shield" : "exclamationmark.shield")
            Text("\(store.attentionCount)")
        } else {
            Image(systemName: "checkmark.shield")
        }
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
