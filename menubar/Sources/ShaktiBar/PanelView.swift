import AppKit
import SwiftUI

struct PanelView: View {
    @EnvironmentObject var store: ShaktiStore
    @AppStorage("showInfo") private var showInfo = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HeaderView()
            if let err = store.error {
                ErrorCard(message: err)
            }
            if let r = store.report {
                TriagedFindings(needsYou: visible(r).filter(\.needsYou),
                                notes: visible(r).filter { !$0.needsYou })
                if let sys = r.system {
                    MachineCard(stats: sys, ports: r.portsLine)
                }
            } else if store.error == nil {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Running the first scan…").foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, minHeight: 80)
            }
            Divider()
            FooterView()
        }
        .padding(14)
        .frame(width: 360)
        .tint(Theme.accent)
    }

    private func visible(_ r: AuditReport) -> [Finding] {
        r.findings
            .filter { showInfo || $0.severity != .info }
            .filter { !($0.category == "PORTS" && $0.severity == .info) } // shown in the machine card
            .sorted { $0.severity.rank < $1.severity.rank }
    }
}

// ─── Header ─────────────────────────────────────────────────────────────────

struct HeaderView: View {
    @EnvironmentObject var store: ShaktiStore

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack {
                Circle().fill(tone.opacity(0.14)).frame(width: 40, height: 40)
                Image(systemName: symbol)
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(tone)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(headline).font(.system(size: 15, weight: .semibold))
                Text(subline).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task { await store.scan() }
            } label: {
                if store.scanning {
                    ProgressView().controlSize(.small).frame(width: 16, height: 16)
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .buttonStyle(.borderless)
            .help("Scan now")
            .disabled(store.scanning)
        }
    }

    private var tone: Color {
        if let w = store.worst { return Theme.color(w) }
        return store.report == nil ? .secondary : Theme.clear
    }

    private var symbol: String {
        switch store.worst {
        case .some(.critical): return "xmark.shield.fill"
        case .some(.high), .some(.medium): return "exclamationmark.shield.fill"
        default: return store.report == nil ? "shield" : "checkmark.shield.fill"
        }
    }

    private var headline: String {
        guard let r = store.report else { return "Shakti" }
        let crit = r.count(.critical), high = r.count(.high)
        if crit > 0 { return crit == 1 ? "1 critical issue" : "\(crit) critical issues" }
        if high > 0 { return high == 1 ? "1 thing needs you" : "\(high) things need you" }
        return "All clear"
    }

    private var subline: String {
        guard let d = store.lastScan else { return "Claude Code security watch" }
        var parts = ["Scanned \(Fmt.ago(d))", Fmt.window(store.since)]
        if let ms = store.report?.elapsedMs { parts.append(String(format: "%.1fs", Double(ms) / 1000)) }
        return parts.joined(separator: " · ")
    }
}

// ─── Severity counts ────────────────────────────────────────────────────────

struct SeverityStrip: View {
    let report: AuditReport

    var body: some View {
        HStack(spacing: 6) {
            ForEach([Severity.critical, .high, .medium, .low], id: \.self) { s in
                let n = report.count(s)
                HStack(spacing: 5) {
                    Circle().fill(Theme.color(s)).frame(width: 7, height: 7)
                    Text("\(n)").font(.system(size: 12, weight: .semibold)).monospacedDigit()
                    Text(s.label).font(.system(size: 11)).foregroundStyle(.secondary)
                }
                .padding(.horizontal, 8).padding(.vertical, 5)
                .frame(maxWidth: .infinity)
                .background(RoundedRectangle(cornerRadius: 7).fill(n > 0 ? Theme.color(s).opacity(0.10) : Theme.card))
                .opacity(n > 0 ? 1 : 0.6)
            }
        }
    }
}

// ─── Findings ───────────────────────────────────────────────────────────────

/// "Needs you" up top, everything lower-risk folded away under "Probably fine".
struct TriagedFindings: View {
    let needsYou: [Finding]
    let notes: [Finding]
    @State private var showNotes = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !needsYou.isEmpty || notes.isEmpty {
                FindingsList(findings: needsYou, expanded: true)
            }
            if !notes.isEmpty {
                Button {
                    withAnimation(.easeOut(duration: 0.15)) { showNotes.toggle() }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9, weight: .bold))
                            .rotationEffect(.degrees(showNotes ? 90 : 0))
                        Text("Probably fine")
                            .font(.system(size: 12, weight: .semibold))
                        Text("\(notes.count) lower-risk notes")
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                if showNotes { FindingsList(findings: notes) }
            }
        }
    }
}

struct FindingsList: View {
    let findings: [Finding]
    var expanded = false
    @EnvironmentObject var store: ShaktiStore

    var body: some View {
        if findings.isEmpty {
            VStack(spacing: 6) {
                Image(systemName: "checkmark.seal").font(.system(size: 24)).foregroundStyle(Theme.clear)
                Text("Nothing suspicious in the \(Fmt.window(store.since)).")
                    .font(.callout).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: 90)
        } else {
            if findings.count <= 4 {
                rows
            } else {
                ScrollView { rows }.frame(height: 300)
            }
        }
    }
}

extension FindingsList {
    private var rows: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(findings) { FindingRow(finding: $0, open: expanded) }
        }
    }
}

struct FindingRow: View {
    let finding: Finding
    @EnvironmentObject var store: ShaktiStore
    @State var open = false
    @State private var hover = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 8) {
                Circle().fill(Theme.color(finding.severity)).frame(width: 7, height: 7)
                    .padding(.top, 4)
                VStack(alignment: .leading, spacing: 2) {
                    Text(finding.category.replacingOccurrences(of: "_", with: " ").capitalized)
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text(finding.message)
                        .font(.system(size: 12.5))
                        .lineLimit(open ? nil : 2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
                if hasDetail {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(open ? 90 : 0))
                }
            }
            if open { detail }
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 8).fill(hover || open ? Theme.card : .clear))
        .contentShape(Rectangle())
        .onHover { hover = $0 }
        .onTapGesture { withAnimation(.easeOut(duration: 0.15)) { open.toggle() } }
    }

    private var hasDetail: Bool { true }  // every row has actions

    @ViewBuilder private var detail: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let ev = finding.evidence, !ev.isEmpty {
                Text(ev)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
            }
            if let fix = finding.fix, !fix.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "arrow.right.circle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(.green)
                        .padding(.top, 1)
                    Text(fix)
                        .font(.system(size: 11.5))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            HStack(spacing: 12) {
                if let file = finding.file {
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: file)])
                    } label: {
                        Label(shortPath(file) + (finding.line.map { ":\($0)" } ?? ""), systemImage: "folder")
                            .lineLimit(1).truncationMode(.middle)
                    }
                }
                Spacer(minLength: 0)
                Button {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(copyText, forType: .string)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .help("Copy")
            }
            .buttonStyle(.borderless)
            .font(.system(size: 11))
            actions
        }
        .padding(.leading, 15)
    }

    /// Resolve it right here: fix it, accept it, or mark it fine.
    private var actions: some View {
        HStack(spacing: 8) {
            if finding.isConfigChange {
                Button {
                    Task { await store.acceptChanges() }
                } label: {
                    Label("Accept change", systemImage: "checkmark.circle")
                }
                .help("This change was yours. Make it the new normal.")
            } else {
                Button {
                    store.fixWithClaude(finding)
                } label: {
                    Label("Fix with Claude", systemImage: "wand.and.stars")
                }
                .help("Opens Claude Code with this finding. It explains, proposes a fix and waits for your OK.")
            }
            Button {
                withAnimation { store.looksFine(finding) }
            } label: {
                Label("Looks fine", systemImage: "hand.thumbsup")
            }
            .help("Hide this finding from now on.")
            Spacer(minLength: 0)
        }
        .buttonStyle(ActionButtonStyle())
        .padding(.top, 2)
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
        return p.hasPrefix(home) ? "~" + p.dropFirst(home.count) : p
    }
}

// ─── Machine ────────────────────────────────────────────────────────────────

struct MachineCard: View {
    let stats: SystemStats
    let ports: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("This Mac").font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary)
                Spacer()
                Text("up \(stats.uptime)").font(.system(size: 11)).foregroundStyle(.tertiary)
            }
            meter(label: "Memory",
                  value: stats.usedMemGB / max(stats.totalMemGB, 1),
                  text: String(format: "%.0f of %.0f GB", stats.usedMemGB, stats.totalMemGB),
                  color: pressureColor)
            meter(label: "CPU load",
                  value: min(stats.loadPerCore, 1),
                  text: String(format: "%.2f per core", stats.loadPerCore),
                  color: stats.loadPerCore > 0.8 ? Theme.color(.high) : Theme.accent)
            if let top = stats.topProcs.first {
                row(icon: "flame", text: "Busiest: \(top.name) · \(Int(top.cpu))% CPU · \(Int(top.memMB)) MB")
            }
            if let ports {
                row(icon: "dot.radiowaves.left.and.right", text: ports)
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).fill(Theme.card))
    }

    private var pressureColor: Color {
        switch stats.memPressure {
        case "critical": return Theme.color(.critical)
        case "warn": return Theme.color(.high)
        default: return Theme.accent
        }
    }

    private func meter(label: String, value: Double, text: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(label).font(.system(size: 11.5))
                Spacer()
                Text(text).font(.system(size: 11)).foregroundStyle(.secondary).monospacedDigit()
            }
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.primary.opacity(0.07))
                    Capsule().fill(color).frame(width: max(4, g.size.width * min(max(value, 0), 1)))
                }
            }
            .frame(height: 5)
        }
    }

    private func row(icon: String, text: String) -> some View {
        Label {
            Text(text).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2)
        } icon: {
            Image(systemName: icon).font(.system(size: 10)).foregroundStyle(.tertiary)
        }
    }
}

// ─── Error ──────────────────────────────────────────────────────────────────

struct ErrorCard: View {
    let message: String

    var body: some View {
        Label {
            Text(message).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.color(.high))
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Theme.color(.high).opacity(0.10)))
    }
}

// ─── Footer & settings ──────────────────────────────────────────────────────

struct FooterView: View {
    @EnvironmentObject var store: ShaktiStore
    @AppStorage("since") private var since = "24h"
    @AppStorage("intervalMinutes") private var interval = 15
    @AppStorage("showInfo") private var showInfo = false
    @State private var atLogin = LoginItem.isEnabled

    var body: some View {
        HStack(spacing: 14) {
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
                Toggle("Show info findings", isOn: $showInfo)
                Divider()
                Toggle("Open at login", isOn: $atLogin)
                Button("Open Shakti folder") {
                    NSWorkspace.shared.open(URL(fileURLWithPath: ShaktiRunner.shaktiDir))
                }
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()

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
        .onChange(of: atLogin) { LoginItem.set($0) }
    }
}

struct ActionButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 11, weight: .medium))
            .padding(.horizontal, 9).padding(.vertical, 4)
            .background(Capsule().fill(Theme.accent.opacity(configuration.isPressed ? 0.25 : 0.12)))
            .foregroundStyle(Theme.accent)
    }
}
