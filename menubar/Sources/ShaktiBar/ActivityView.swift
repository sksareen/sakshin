import SwiftUI

// ─── CPU / fan and disk card ────────────────────────────────────────────────

/// "What's making the fan spin" at a glance: heat, the busiest apps with a
/// Quit button each, and free disk space with a cleanup helper.
struct ActivityCard: View {
    @EnvironmentObject var activity: ActivityMonitor
    @EnvironmentObject var store: ShaktiStore

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            header
            if shown.isEmpty {
                Text("Nothing busy right now.")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 2) {
                    ForEach(shown) { app in
                        AppLoadRow(app: app, cores: activity.cores)
                    }
                }
            }
            footer
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Theme.card))
    }

    /// Up to four apps; when calm, only ones doing real work.
    private var shown: [AppLoad] {
        let floor: Double = activity.heat == .calm ? 10 : 3
        return Array(activity.apps.filter { $0.cpu >= floor }.prefix(4))
    }

    private var header: some View {
        HStack(spacing: 8) {
            Image(systemName: heatIcon)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(heatColor)
                .frame(width: 16)
            Text("CPU \(activity.heat.label.lowercased())")
                .font(.system(size: 12, weight: .semibold))
            Text("\(Int((activity.totalShare * 100).rounded()))% of \(activity.cores) cores")
                .font(.system(size: 11))
                .monospacedDigit()
                .foregroundStyle(.secondary)
            Spacer(minLength: 0)
            if let free = activity.diskFree {
                HStack(spacing: 4) {
                    Image(systemName: "internaldrive")
                        .font(.system(size: 10))
                    Text("\(ActivityMonitor.gb(free)) free")
                        .font(.system(size: 11))
                        .monospacedDigit()
                }
                .foregroundStyle(diskColor)
                .help(diskHelp)
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 12) {
            if activity.heat == .throttled {
                Text("macOS is slowing the CPU to cool down.")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            if activity.diskLevel > 0, let free = activity.diskFree {
                Button("Free up space…") { store.freeUpSpace(free: free) }
                    .help("Opens Claude in Terminal to find what's big and safe to clear. It asks before deleting anything.")
            }
            Button("Activity Monitor") { activity.openActivityMonitor() }
        }
        .buttonStyle(.link)
        .font(.system(size: 11))
    }

    private var heatIcon: String {
        switch activity.heat {
        case .calm: return "fan"
        case .warm: return "fan.fill"
        case .hot, .throttled: return "flame.fill"
        }
    }

    private var heatColor: Color {
        switch activity.heat {
        case .calm: return .secondary
        case .warm: return Theme.color(.low)
        case .hot: return Theme.color(.high)
        case .throttled: return Theme.color(.critical)
        }
    }

    private var diskColor: Color {
        switch activity.diskLevel {
        case 2: return Theme.color(.critical)
        case 1: return Theme.color(.high)
        default: return .secondary
        }
    }

    private var diskHelp: String {
        guard let free = activity.diskFree else { return "" }
        if let total = activity.diskTotal {
            return "\(ActivityMonitor.gb(free)) free of \(ActivityMonitor.gb(total))"
        }
        return "\(ActivityMonitor.gb(free)) free"
    }
}

struct AppLoadRow: View {
    @EnvironmentObject var activity: ActivityMonitor
    let app: AppLoad
    let cores: Int
    @State private var hovering = false

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            icon
            VStack(alignment: .leading, spacing: 1) {
                Text(app.name)
                    .font(.system(size: 12))
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let hint = app.hint {
                    Text(hint)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            Spacer(minLength: 4)
            if hovering && canQuit {
                Button("Quit") { activity.quit(app) }
                    .controlSize(.small)
                    .help(app.bundlePath != nil ? "Asks \(app.name) to quit, like ⌘Q." : "Sends a polite stop signal (SIGTERM).")
            }
            Text(cpuText)
                .font(.system(size: 11, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(app.cpu >= 100 ? Theme.color(.high) : .secondary)
                .frame(minWidth: 40, alignment: .trailing)
        }
        .padding(.vertical, 3)
        .padding(.horizontal, 4)
        .background(RoundedRectangle(cornerRadius: 5).fill(hovering ? Color.primary.opacity(0.05) : .clear))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .help("\(app.pids.count) process\(app.pids.count == 1 ? "" : "es") · \(Int(app.memMB)) MB")
    }

    /// Never offer to stop system processes.
    private var canQuit: Bool { app.mine && app.name != "kernel_task" && app.name != "WindowServer" }

    /// %CPU is per core; 250% means two and a half cores flat out.
    private var cpuText: String { "\(Int(app.cpu.rounded()))%" }

    @ViewBuilder private var icon: some View {
        if let path = app.bundlePath {
            Image(nsImage: NSWorkspace.shared.icon(forFile: path))
                .resizable()
                .frame(width: 16, height: 16)
        } else {
            Image(systemName: "gearshape")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .frame(width: 16, height: 16)
        }
    }
}
