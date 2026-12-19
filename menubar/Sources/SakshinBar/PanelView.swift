import AppKit
import SwiftUI

// Layout: pinned header, a scrolling middle capped so the panel always fits
// on screen, pinned footer. Spacing sits on an 8pt grid.

struct PanelView: View {
    @EnvironmentObject var store: SakshinStore
    @EnvironmentObject var activity: ActivityMonitor
    @AppStorage("showInfo") private var showInfo = false
    @State private var contentHeight: CGFloat = 120

    var body: some View {
        VStack(spacing: 0) {
            HeaderView()
                .padding(.horizontal, 16)
                .padding(.top, 16)
                .padding(.bottom, 12)
            Divider()
            ScrollView(.vertical, showsIndicators: true) {
                content
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        GeometryReader { g in
                            Color.clear.preference(key: ContentHeightKey.self, value: g.size.height)
                        }
                    )
            }
            .frame(height: min(max(contentHeight, 40), maxScrollHeight))
            .onPreferenceChange(ContentHeightKey.self) { h in
                contentHeight = h
            }
            Divider()
            FooterView()
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
        }
        .frame(width: 360)
        .background(Color(nsColor: .windowBackgroundColor))
        .tint(Theme.accent)
        .onAppear { activity.panel(open: true) }
        .onDisappear { activity.panel(open: false) }
    }

    /// Up top when the Mac is hot or the disk is low; otherwise under the findings.
    private var activityFirst: Bool { activity.heat >= .hot || activity.diskLevel > 0 }

    /// Header + footer take about 120pt; keep the whole panel near 560pt and
    /// never taller than the screen it opens on.
    private var maxScrollHeight: CGFloat {
        let screen = NSScreen.main?.visibleFrame.height ?? 800
        return max(160, min(400, screen - 240))
    }

    @ViewBuilder private var content: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let err = store.error {
                ErrorBanner(message: err)
            }
            if activityFirst { ThisMacSection(stats: store.report?.system, ports: store.report?.portsLine) }
            if let r = store.report {
                let items = visible(r)
                SectionLabel(title: "Security", icon: "checkmark.shield")
                TriagedFindings(needsYou: items.filter { $0.needsYou },
                                notes: items.filter { !$0.needsYou })
                if !activityFirst { ThisMacSection(stats: r.system, ports: r.portsLine) }
            } else if store.error == nil {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Running the first scan…")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, minHeight: 96)
            }
        }
    }

    private func visible(_ r: AuditReport) -> [Finding] {
        r.findings
            .filter { showInfo || $0.severity != .info }
            .filter { !($0.category == "PORTS" && $0.severity == .info) } // shown in the status row
            .sorted { $0.severity.rank < $1.severity.rank }
    }
}

private struct ContentHeightKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = max(value, nextValue())
    }
}

// ─── Header ─────────────────────────────────────────────────────────────────

struct HeaderView: View {
    @EnvironmentObject var store: SakshinStore

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack {
                Circle().fill(tone.opacity(0.14)).frame(width: 32, height: 32)
                Image(systemName: symbol)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(tone)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(headline)
                    .font(.system(size: 14, weight: .semibold))
                Text(subline)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            Button {
                Task { await store.scan() }
            } label: {
                if store.scanning {
                    ProgressView().controlSize(.small).frame(width: 16, height: 16)
                } else {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 13, weight: .medium))
                        .frame(width: 16, height: 16)
                }
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
            .help("Scan now")
            .disabled(store.scanning)
        }
    }

    private var tone: Color {
        if let w = store.worst { return Theme.color(w) }
        return store.report == nil ? Color.secondary : Theme.clear
    }

    private var symbol: String {
        switch store.worst {
        case .some(.critical): return "xmark.shield.fill"
        case .some(.high): return "exclamationmark.shield.fill"
        default: return store.report == nil ? "shield" : "checkmark.shield.fill"
        }
    }

    private var headline: String {
        guard let r = store.report else { return "Sakshin" }
        let crit = r.count(.critical), high = r.count(.high)
        if crit > 0 { return crit == 1 ? "1 critical issue" : "\(crit) critical issues" }
        if high > 0 { return high == 1 ? "1 thing needs you" : "\(high) things need you" }
        return "All clear"
    }

    private var subline: String {
        if store.scanning { return "Scanning · \(Fmt.window(store.since))" }
        guard let d = store.lastScan else { return "Claude Code security watch" }
        return "Scanned \(Fmt.ago(d)) · \(Fmt.window(store.since))"
    }
}

// ─── Findings ───────────────────────────────────────────────────────────────

/// "Needs you" up top, everything lower-risk folded away under "Probably fine".
struct TriagedFindings: View {
    let needsYou: [Finding]
    let notes: [Finding]
    @State private var showNotes = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if needsYou.isEmpty {
                AllClearView()
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(needsYou) { f in
                        FindingRow(finding: f, prominent: true)
                    }
                }
            }
            if !notes.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Button {
                        withAnimation(.easeOut(duration: 0.15)) { showNotes.toggle() }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(.secondary)
                                .rotationEffect(.degrees(showNotes ? 90 : 0))
                            Text("Probably fine")
                                .font(.system(size: 12, weight: .semibold))
                            Text("\(notes.count)")
                                .font(.system(size: 11, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(Color.primary.opacity(0.07)))
                            Spacer(minLength: 0)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    if showNotes {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(notes) { f in
                                FindingRow(finding: f, prominent: false)
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Reassuring empty state for when nothing needs a person.
struct AllClearView: View {
    @EnvironmentObject var store: SakshinStore

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 28))
                .foregroundStyle(Theme.clear)
            Text("Nothing needs you")
                .font(.system(size: 13, weight: .semibold))
            Text(detail)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 16)
    }

    private var detail: String {
        let mins = store.intervalMinutes
        let base = "No risky activity in the \(Fmt.window(store.since))."
        if mins <= 0 { return base }
        return base + (mins == 60 ? " Sakshin checks again every hour." : " Sakshin checks again every \(mins) minutes.")
    }
}

/// One finding. Collapsed: dot, title and the actions. "Details" shows the
/// what-to-do sentence, the evidence and the file.
struct FindingRow: View {
    let finding: Finding
    /// Needs-you rows show actions inline; quieter notes keep them in Details.
    let prominent: Bool
    @EnvironmentObject var store: SakshinStore
    @State private var open = false
    @State private var hover = false

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Circle()
                .fill(Theme.color(finding.severity))
                .frame(width: 8, height: 8)
                .padding(.top, 5)
                .help(finding.severity.label)
            VStack(alignment: .leading, spacing: 8) {
                Text(finding.message)
                    .font(.system(size: prominent ? 13 : 12))
                    .foregroundStyle(.primary)
                    .lineLimit(open ? nil : 2)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if open { details }
                if prominent || open {
                    actionBar
                } else {
                    HStack {
                        Spacer(minLength: 0)
                        detailsToggle
                    }
                }
            }
        }
        .padding(prominent ? 12 : 8)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(prominent || open || hover ? Theme.card : Color.clear)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(Color.primary.opacity(prominent ? 0.06 : 0), lineWidth: 1)
        )
        .onHover { hover = $0 }
    }

    // ── Actions ──

    private var actionBar: some View {
        HStack(spacing: 8) {
            if finding.isConfigChange {
                Button("Accept change") {
                    Task { await store.acceptChanges() }
                }
                .buttonStyle(.borderedProminent)
                .help("This change was yours. Make it the new normal.")
            } else {
                Button("Fix with Claude") {
                    store.fixWithClaude(finding)
                }
                .buttonStyle(.borderedProminent)
                .help("Opens Claude Code with this finding. It explains, proposes a fix and waits for your OK.")
            }
            Button("Looks fine") {
                withAnimation(.easeOut(duration: 0.15)) { store.looksFine(finding) }
            }
            .buttonStyle(.bordered)
            .help("Hide this finding from now on.")
            Spacer(minLength: 0)
            detailsToggle
        }
        .controlSize(.small)
    }

    private var detailsToggle: some View {
        Button {
            withAnimation(.easeOut(duration: 0.15)) { open.toggle() }
        } label: {
            HStack(spacing: 4) {
                Text(open ? "Less" : "Details")
                Image(systemName: "chevron.down")
                    .font(.system(size: 8, weight: .bold))
                    .rotationEffect(.degrees(open ? 180 : 0))
            }
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // ── Details ──

    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let fix = finding.fix, !fix.isEmpty {
                (Text("What to do: ").fontWeight(.semibold) + Text(fix))
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let ev = finding.evidence, !ev.isEmpty {
                Text(ev)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(4)
                    .truncationMode(.tail)
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(Color.primary.opacity(0.05))
                    )
            }
            HStack(spacing: 8) {
                if let file = finding.file {
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: file)])
                    } label: {
                        Text(shortPath(file) + (finding.line.map { ":\($0)" } ?? ""))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .buttonStyle(.link)
                    .help("Show in Finder")
                }
                Spacer(minLength: 0)
                Button {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(copyText, forType: .string)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
                .help("Copy finding")
            }
            .font(.system(size: 11))
        }
    }

    private var copyText: String {
        var s = "[\(finding.severity.rawValue)] \(finding.category): \(finding.message)"
        if let f = finding.file { s += "\n\(f)" + (finding.line.map { ":\($0)" } ?? "") }
        if let e = finding.evidence { s += "\n\(e)" }
        if let fix = finding.fix { s += "\nFix: \(fix)" }
        return s
    }

    private func shortPath(_ p: String) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return p.hasPrefix(home) ? "~" + String(p.dropFirst(home.count)) : p
    }
}

// ─── This Mac (compact) ─────────────────────────────────────────────────────

/// One quiet line (memory · CPU · ports); click for meters and details.
struct SystemStatusRow: View {
    let stats: SystemStats
    let ports: String?
    @State private var open = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                withAnimation(.easeOut(duration: 0.15)) { open.toggle() }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "desktopcomputer")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    Text(summary)
                        .font(.system(size: 11))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(open ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("This Mac")

            if open {
                VStack(alignment: .leading, spacing: 8) {
                    meter(label: "Memory",
                          value: stats.usedMemGB / max(stats.totalMemGB, 1),
                          text: String(format: "%.0f of %.0f GB", stats.usedMemGB, stats.totalMemGB),
                          color: pressureColor)
                    if let ports {
                        detailLine(shortPorts(ports))
                    }
                }
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Theme.card))
            }
        }
    }

    private var summary: String {
        var parts = [
            String(format: "Memory %.0f/%.0f GB", stats.usedMemGB, stats.totalMemGB),
        ]
        if let n = portCount { parts.append(n == 1 ? "1 port" : "\(n) ports") }
        return parts.joined(separator: " · ")
    }

    /// "10 listening: ..." → 10
    private var portCount: Int? {
        guard let ports, let first = ports.split(separator: " ").first else { return nil }
        return Int(first)
    }

    /// "10 listening: a(:1) b(:2) c(:3) ..." → "10 listening: a, b, c +7 more"
    private func shortPorts(_ line: String) -> String {
        guard let colon = line.firstIndex(of: ":") else { return line }
        let head = String(line[..<colon])
        let names = line[line.index(after: colon)...].split(separator: " ").map { tok -> String in
            String(tok.split(separator: "(").first ?? tok)
        }
        let shown = names.prefix(4).joined(separator: ", ")
        let extra = names.count > 4 ? " +\(names.count - 4) more" : ""
        return "\(head): \(shown)\(extra)"
    }

    private var pressureColor: Color {
        switch stats.memPressure {
        case "critical": return Theme.color(.critical)
        case "warn": return Theme.color(.high)
        default: return Color.secondary
        }
    }

    private func meter(label: String, value: Double, text: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(label).font(.system(size: 11))
                Spacer()
                Text(text).font(.system(size: 11)).foregroundStyle(.secondary).monospacedDigit()
            }
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.primary.opacity(0.08))
                    Capsule().fill(color.opacity(0.7))
                        .frame(width: max(4, g.size.width * CGFloat(min(max(value, 0), 1))))
                }
            }
            .frame(height: 4)
        }
    }

    private func detailLine(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .lineLimit(3)
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
    }
}

// ─── Error ──────────────────────────────────────────────────────────────────

struct ErrorBanner: View {
    let message: String

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 12))
                .foregroundStyle(Theme.color(.high))
                .padding(.top, 1)
            Text(message)
                .font(.system(size: 12))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Theme.card))
    }
}

// ─── Footer & settings ──────────────────────────────────────────────────────

struct FooterView: View {
    @EnvironmentObject var store: SakshinStore
    @AppStorage("since") private var since = "24h"
    @AppStorage("intervalMinutes") private var interval = 15
    @AppStorage("showInfo") private var showInfo = false
    @AppStorage(BarMetric.key) private var barMetrics = ""
    @State private var atLogin = LoginItem.isEnabled

    var body: some View {
        HStack(spacing: 16) {
            Button {
                store.openFullReport()
            } label: {
                Label("Full report", systemImage: "terminal")
            }

            Spacer()

            Menu {
                Picker("Look back", selection: $since) {
                    Text("Last hour").tag("1h")
                    Text("Last 24 hours").tag("24h")
                    Text("Last 7 days").tag("7d")
                }
                Picker("Scan every", selection: $interval) {
                    Text("5 minutes").tag(5)
                    Text("15 minutes").tag(15)
                    Text("Hour").tag(60)
                    Text("Only when I ask").tag(0)
                }
                Menu("Show in menu bar") {
                    ForEach(BarMetric.allCases) { m in
                        Toggle(m.label, isOn: Binding(
                            get: { barMetrics.split(separator: ",").contains(Substring(m.rawValue)) },
                            set: { _ in BarMetric.toggle(m); barMetrics = UserDefaults.standard.string(forKey: BarMetric.key) ?? "" }))
                    }
                }
                Toggle("Show info findings", isOn: $showInfo)
                Divider()
                Toggle("Open at login", isOn: $atLogin)
                Button("Open Sakshin folder") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: SakshinRunner.sakshinDir))
                }
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Settings")

            Button {
                NSApp.terminate(nil)
            } label: {
                Text("Quit")
            }
        }
        .buttonStyle(.borderless)
        .font(.system(size: 12))
        .foregroundStyle(.secondary)
        .onChange(of: since) { _ in Task { await store.scan() } }
        .onChange(of: interval) { _ in store.reschedule() }
        .onChange(of: atLogin) { on in LoginItem.set(on) }
    }
}
