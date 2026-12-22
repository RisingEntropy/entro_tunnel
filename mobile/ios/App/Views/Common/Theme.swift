import SwiftUI

/// Colors of the desktop client, defined for both appearances in the asset catalog.
enum Theme {
    static let background = Color("Background")
    static let panel = Color("Panel")
    static let good = Color("Good")
    static let warn = Color("Warn")
    static let bad = Color("Bad")
    static let upload = Color("Upload")
    static let download = Color("Download")
}

/// A grouped form on the app's own surfaces.
struct BrandForm<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        Form {
            Group { content }.listRowBackground(Theme.panel)
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
    }
}

/// A message under a field or control. The icon keeps it from relying on color.
struct Notice: View {
    enum Kind { case info, warning, error }
    let kind: Kind
    let text: String

    init(_ kind: Kind, _ text: String) {
        self.kind = kind
        self.text = text
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol).foregroundStyle(tint).accessibilityHidden(true)
            Text(text).foregroundStyle(kind == .info ? Color.secondary : Color.primary)
        }
        .font(.footnote)
        .accessibilityElement(children: .combine)
    }

    private var symbol: String {
        switch kind {
        case .info: "info.circle"
        case .warning: "exclamationmark.triangle.fill"
        case .error: "exclamationmark.circle.fill"
        }
    }

    private var tint: Color {
        switch kind {
        case .info: .secondary
        case .warning: Theme.warn
        case .error: Theme.bad
        }
    }
}

struct Tag: View {
    let text: Text
    var tint = Color.secondary

    var body: some View {
        text
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(tint.opacity(0.13), in: Capsule())
    }
}

struct LatencyLabel: View {
    let latency: Latency?

    var body: some View {
        switch latency {
        case nil: EmptyView()
        case .testing: ProgressView().controlSize(.small).accessibilityLabel("Testing latency")
        case .ms(let ms): Text("\(ms) ms").foregroundStyle(tint(ms)).monospacedDigit().font(.subheadline)
        case .failed: Text("Timeout").foregroundStyle(Theme.bad).font(.subheadline)
        }
    }

    private func tint(_ ms: Int) -> Color { ms < 250 ? Theme.good : ms <= 500 ? Theme.warn : Theme.bad }
}

/// Shown where settings can be edited while a tunnel built from older ones runs.
struct ReconnectNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.needsReconnect && model.tunnelIsActive {
            Section {
                Notice(.warning, String(localized: "Your changes take effect after reconnecting."))
                Button("Reconnect now") { Task { await model.reconnect() } }
                    .disabled(model.vpn.phase == .disconnecting || model.state.connectionProblem != nil)
            }
        }
    }
}

/// A rule that silently does nothing could send traffic past the tunnel.
struct UnresolvedRulesNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let domains = model.vpn.status?.unresolvedRules, !domains.isEmpty {
            Section {
                Notice(.warning, String(localized: "No address was found for these rules, so they have no effect yet: \(domains.joined(separator: ", "))"))
            }
        }
    }
}

extension View {
    /// For addresses, tokens and the like: nothing may be "corrected".
    func technicalInput(_ keyboard: UIKeyboardType = .asciiCapable) -> some View {
        autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .keyboardType(keyboard)
    }

    func errorAlert(_ title: LocalizedStringKey, message: Binding<String?>) -> some View {
        alert(title, isPresented: Binding(get: { message.wrappedValue != nil }, set: { if !$0 { message.wrappedValue = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(message.wrappedValue ?? "")
        }
    }
}
