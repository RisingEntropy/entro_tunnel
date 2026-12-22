import SwiftUI

struct RulesView: View {
    @Environment(AppModel.self) private var model
    @State private var editing: RouteRule?

    var body: some View {
        let settings = model.state.settings
        NavigationStack {
            BrandForm {
                ReconnectNotice()
                if settings.mode == .vpn {
                    Section { Notice(.info, String(localized: "Rules apply to Global mode. The current mode is VPN.")) }
                }
                Section {
                    Picker("Split mode", selection: Binding(
                        get: { settings.splitMode },
                        set: { mode in model.commit { $0.settings.splitMode = mode } })
                    ) {
                        Text("Everything").tag(SplitMode.blacklist)
                        Text("Only listed").tag(SplitMode.whitelist)
                    }
                    .pickerStyle(.segmented)
                } header: {
                    Text("Send through the tunnel")
                } footer: {
                    switch settings.splitMode {
                    case .blacklist: Text("Blacklist: everything goes through the tunnel except the targets you send direct.")
                    case .whitelist:
                        Text("Whitelist: only the targets you send to the tunnel use it. Everything else stays direct.")
                            + Text(verbatim: "\n\n") + Text("On IPv6-only mobile networks, apps can reach a listed IPv4 address without the tunnel. Send everything through the tunnel if that matters.")
                    }
                }
                UnresolvedRulesNotice()
                rules(settings)
                Section {
                    NavigationLink {
                        ChainEditor()
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Proxy chain")
                            Group {
                                if model.state.hops.isEmpty {
                                    Text("Off")
                                } else {
                                    Text("\(model.state.hops.map(\.name).joined(separator: " → ")) → internet")
                                }
                            }
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Rules")
            .toolbar {
                if !settings.routes.isEmpty { ToolbarItem(placement: .topBarLeading) { EditButton() } }
                ToolbarItem(placement: .primaryAction) {
                    Button("Add rule", systemImage: "plus") {
                        editing = RouteRule(via: settings.splitMode == .whitelist ? .tunnel : .direct)
                    }
                }
            }
            .sheet(item: $editing) { RuleEditor(rule: $0) }
        }
    }

    private func rules(_ settings: ConnectionSettings) -> some View {
        Section {
            ForEach(settings.routes) { rule in
                Button { editing = rule } label: {
                    HStack {
                        Text(verbatim: rule.target).foregroundStyle(Color.primary)
                        Spacer()
                        Tag(text: Text(rule.via.label), tint: rule.via == .tunnel ? .accentColor : .secondary)
                    }
                }
            }
            .onDelete { offsets in model.commit { $0.settings.routes.remove(atOffsets: offsets) } }
            .onMove { from, to in model.commit { $0.settings.routes.move(fromOffsets: from, toOffset: to) } }
            if settings.routes.isEmpty {
                Group {
                    switch settings.splitMode {
                    case .blacklist: Text("No rules. Everything goes through the tunnel.")
                    case .whitelist: Text("No rules. Nothing is tunnelled yet.")
                    }
                }
                .foregroundStyle(.secondary)
            }
        } header: {
            Text("Rules")
        } footer: {
            Text("Domains are resolved to addresses when you connect. Subdomains are not included. If several rules match, the most specific one applies.")
        }
    }
}

private struct RuleEditor: View {
    @State private var rule: RouteRule
    @State private var showsProblem = false
    @State private var error: String?
    @FocusState private var focused: Bool
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    init(rule: RouteRule) { _rule = State(initialValue: rule) }

    private var isNew: Bool { !model.state.settings.routes.contains { $0.id == rule.id } }

    private var problem: String? {
        let target = rule.target.trimmed
        if model.state.settings.routes.contains(where: { $0.id != rule.id && $0.target == target }) {
            return String(localized: "There is already a rule for this target.")
        }
        return Validation.ruleTarget(target)
    }

    var body: some View {
        NavigationStack {
            BrandForm {
                Section {
                    TextField("Target", text: $rule.target, prompt: Text(verbatim: "192.168.0.0/16 / example.com"))
                        .technicalInput(.URL)
                        .focused($focused)
                        .submitLabel(.done)
                        .onSubmit { showsProblem = true }
                    if let error { Notice(.error, error) }
                    if showsProblem, let problem { Notice(.error, problem) }
                } header: {
                    Text("Target")
                } footer: {
                    Text("A domain, an IPv4 or IPv6 address, or a range such as 10.0.0.0/8.")
                }
                Section {
                    Picker("Via", selection: $rule.via) {
                        ForEach(RouteVia.allCases) { Text($0.label).tag($0) }
                    }
                } footer: {
                    switch rule.via {
                    case .direct: Text("Direct: bypasses the tunnel.")
                    case .tunnel: Text("Tunnel: goes through the server.")
                    }
                }
            }
            .navigationTitle(isNew ? "New rule" : "Edit rule")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: save) }
            }
        }
        .presentationDetents([.medium, .large])
        .hostsImportConfirmation()
        .onAppear { focused = rule.target.isEmpty }
        .onChange(of: rule.target) { showsProblem = false }
    }

    private func save() {
        guard problem == nil else {
            showsProblem = true
            return
        }
        var saved = rule
        saved.target = rule.target.trimmed
        do {
            try model.update { state in
                if let i = state.settings.routes.firstIndex(where: { $0.id == saved.id }) {
                    state.settings.routes[i] = saved
                } else {
                    state.settings.routes.append(saved)
                }
            }
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
