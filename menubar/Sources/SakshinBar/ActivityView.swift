import SwiftUI

// ─── This Mac: CPU, Memory, Storage, Network, each in its own block ────────

/// Small uppercase heading that separates the panel's sections.
struct SectionLabel: View {
    let title: String
    let icon: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: icon).font(.system(size: 10, weight: .semibold))
            Text(title.uppercased()).font(.system(size: 10, weight: .semibold)).tracking(0.6)
        }
        .foregroundStyle(.secondary)
    }
}

struct ThisMacSection: View {
    let stats: SystemStats?
    let ports: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel(title: "This Mac", icon: "desktopcomputer")
            CPUBlock()
            if let stats { MemoryBlock(stats: stats) }
            StorageBlock()
            if let ports { NetworkBlock(line: ports) }
        }
    }
}

/// One titled block: icon + title on the left, a headline figure on the right, content below.
struct MacBlock<Content: View>: View {
    let title: String
    let icon: String
    let iconColor: Color
    let figure: String
    let figureColor: Color
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(iconColor)
                    .frame(width: 16)
                Text(title).font(.system(size: 12, weight: .semibold))
                Spacer(minLength: 0)
                Text(figure)
                    .font(.system(size: 11))
                    .monospacedDigit()
                    .foregroundStyle(figureColor)
            }
            content
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Theme.card))
    }
}

struct Meter: View {
    let value: Double
    let color: Color

    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.primary.opacity(0.08))
                Capsule().fill(color.opacity(0.75))
                    .frame(width: max(4, g.size.width * CGFloat(min(max(value, 0), 1))))
            }
        }
        .frame(height: 4)
    }
}

// CPU: what's busy, and whether that's why the fan is on.
struct CPUBlock: View {
    @EnvironmentObject var activity: ActivityMonitor

    var body: some View {
        MacBlock(title: "CPU", icon: heatIcon, iconColor: heatColor,
                 figure: "\(activity.heat.label) · \(Int((activity.totalShare * 100).rounded()))% of \(activity.cores) cores",
                 figureColor: activity.heat >= .hot ? heatColor : .secondary) {
            Meter(value: activity.totalShare, color: activity.heat >= .hot ? heatColor : Theme.color(.low))
            if shown.isEmpty {
                Text("Nothing busy right now.").font(.system(size: 11)).foregroundStyle(.secondary)
            } else {
                VStack(spacing: 2) {
                    ForEach(shown) { app in AppLoadRow(app: app, figure: "\(Int(app.cpu.rounded()))%", loud: app.cpu >= 100) }
                }
            }
            if activity.heat == .throttled {
                Text("macOS is slowing the CPU to cool down.").font(.system(size: 10)).foregroundStyle(.secondary)
            }
            HStack {
                Text("100% = one core flat out").font(.system(size: 10)).foregroundStyle(.tertiary)
                Spacer()
                Button("Activity Monitor") { activity.openActivityMonitor() }
                    .buttonStyle(.link).font(.system(size: 11))
            }
        }
    }

    private var shown: [AppLoad] {
        let floor: Double = activity.heat == .calm ? 10 : 3
        return Array(activity.apps.filter { $0.cpu >= floor }.prefix(4))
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
}

// Memory: how full, how much pressure, and the biggest users.
struct MemoryBlock: View {
    @EnvironmentObject var activity: ActivityMonitor
    let stats: SystemStats

    var body: some View {
        MacBlock(title: "Memory", icon: "memorychip", iconColor: pressureColor == .secondary ? .secondary : pressureColor,
                 figure: String(format: "%.0f of %.0f GB used", stats.usedMemGB, stats.totalMemGB),
                 figureColor: .secondary) {
            Meter(value: stats.usedMemGB / max(stats.totalMemGB, 1),
                  color: pressureColor == .secondary ? Theme.accent : pressureColor)
            Text(pressureText).font(.system(size: 10)).foregroundStyle(.secondary)
            if !activity.memApps.isEmpty {
                VStack(spacing: 2) {
                    ForEach(activity.memApps) { app in AppLoadRow(app: app, figure: mb(app.memMB), loud: false) }
                }
            }
        }
    }

    private func mb(_ v: Double) -> String { v >= 1024 ? String(format: "%.1f GB", v / 1024) : "\(Int(v)) MB" }

    private var pressureText: String {
        switch stats.memPressure {
        case "critical": return "Memory pressure is critical; apps will slow down."
        case "warn": return "Memory is tight; closing a big app will help."
        default: return "Pressure normal. Full is fine on a Mac while pressure stays normal."
        }
    }

    private var pressureColor: Color {
        switch stats.memPressure {
        case "critical": return Theme.color(.critical)
        case "warn": return Theme.color(.high)
        default: return .secondary
        }
    }
}

// Storage: free space, with a helper when it runs low.
struct StorageBlock: View {
    @EnvironmentObject var activity: ActivityMonitor
    @EnvironmentObject var store: SakshinStore

    var body: some View {
        MacBlock(title: "Storage", icon: "internaldrive", iconColor: diskColor == .secondary ? .secondary : diskColor,
                 figure: figure, figureColor: diskColor) {
            if let free = activity.diskFree, let total = activity.diskTotal, total > 0 {
                Meter(value: 1 - Double(free) / Double(total),
                      color: diskColor == .secondary ? Theme.accent : diskColor)
            }
            HStack {
                Text(activity.diskLevel > 0 ? "Running low. Under 5 GB, macOS and builds start failing." : "Plenty of room.")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
                Spacer()
                if let free = activity.diskFree {
                    Button("Free up space…") { store.freeUpSpace(free: free) }
                        .buttonStyle(.link).font(.system(size: 11))
                        .help("Opens Claude in Terminal to find what's big and safe to clear. It asks before deleting anything.")
                }
            }
        }
    }

    private var figure: String {
        guard let free = activity.diskFree else { return "…" }
        if let total = activity.diskTotal { return "\(ActivityMonitor.gb(free)) free of \(ActivityMonitor.gb(total))" }
        return "\(ActivityMonitor.gb(free)) free"
    }

    private var diskColor: Color {
        switch activity.diskLevel {
        case 2: return Theme.color(.critical)
        case 1: return Theme.color(.high)
        default: return .secondary
        }
    }
}

// Network: what's listening for connections.
struct NetworkBlock: View {
    let line: String

    var body: some View {
        MacBlock(title: "Network", icon: "network", iconColor: .secondary,
                 figure: count.map { "\($0) listening" } ?? "", figureColor: .secondary) {
            Text(names)
                .font(.system(size: 11)).foregroundStyle(.secondary)
                .lineLimit(2).fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
    }

    /// "10 listening: a(:1) b(:2) ..." → 10
    private var count: Int? { line.split(separator: " ").first.flatMap { Int($0) } }

    /// → "a :1, b :2, c :3 +7 more"
    private var names: String {
        guard let colon = line.firstIndex(of: ":") else { return line }
        let toks = line[line.index(after: colon)...].split(separator: " ").map { tok -> String in
            tok.replacingOccurrences(of: "(", with: " ").replacingOccurrences(of: ")", with: "")
        }
        let extra = toks.count > 5 ? " +\(toks.count - 5) more" : ""
        return toks.prefix(5).joined(separator: ", ") + extra
    }
}

struct AppLoadRow: View {
    @EnvironmentObject var activity: ActivityMonitor
    let app: AppLoad
    let figure: String
    let loud: Bool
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
            Text(figure)
                .font(.system(size: 11, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(loud ? Theme.color(.high) : .secondary)
                .frame(minWidth: 40, alignment: .trailing)
        }
        .padding(.vertical, 3)
        .padding(.horizontal, 4)
        .background(RoundedRectangle(cornerRadius: 5).fill(hovering ? Color.primary.opacity(0.05) : .clear))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .help("\(app.pids.count) process\(app.pids.count == 1 ? "" : "es") · \(Int(app.cpu.rounded()))% CPU · \(Int(app.memMB)) MB")
    }

    /// Never offer to stop system processes.
    private var canQuit: Bool { app.mine && app.name != "kernel_task" && app.name != "WindowServer" }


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
