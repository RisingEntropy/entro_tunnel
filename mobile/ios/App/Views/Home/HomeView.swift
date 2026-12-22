import SwiftUI

struct HomeView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            BrandForm {
                hero
                errors
                ReconnectNotice()
                UnresolvedRulesNotice()
                if model.vpn.phase == .connected || model.vpn.phase == .reconnecting {
                    TrafficSection(status: model.vpn.status, samples: model.vpn.samples)
                    AddressSection(status: model.vpn.status)
                }
                ConnectionSection()
                if model.vpn.phase == .connected || model.vpn.phase == .reconnecting {
                    if joinsLAN { PeerSection(peers: model.vpn.status?.peers ?? []) }
                }
                ProbeSection()
            }
            .contentMargins(.top, 0, for: .scrollContent)
            .navigationTitle("EntroTunnel")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var joinsLAN: Bool {
        let state = model.state
        return state.settings.mode == .vpn || (state.settings.joinVPN && state.hops.isEmpty)
    }

    // MARK: Hero

    private var hero: some View {
        Section {
            VStack(spacing: 14) {
                ConnectButton(phase: model.vpn.phase, isEnabled: canToggle) {
                    Task { await model.toggleConnection() }
                }
                VStack(spacing: 4) {
                    Text(title).font(.title2.weight(.semibold))
                    if model.vpn.phase == .connected, let since = model.vpn.connectedDate {
                        Text(since, style: .timer)
                            .font(.title3)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    if let subtitle {
                        Text(subtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
        }
        .listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
    }

    private var canToggle: Bool {
        switch model.vpn.phase {
        case .connecting, .connected, .reconnecting: true
        case .disconnected: model.state.connectionProblem == nil && model.probe != .running
        case .disconnecting, .unavailable: false
        }
    }

    private var title: LocalizedStringKey {
        switch model.vpn.phase {
        case .unavailable: "Unavailable"
        case .disconnected: model.state.profiles.isEmpty ? "No profile" : "Not connected"
        case .connecting: "Connecting…"
        case .connected: "Connected"
        case .reconnecting: "Reconnecting…"
        case .disconnecting: "Disconnecting…"
        }
    }

    private var subtitle: String? {
        switch model.vpn.phase {
        case .unavailable(let message): message
        case .disconnected where model.probe == .running: String(localized: "Wait for the connection test to finish.")
        case .disconnected: model.state.connectionProblem ?? model.state.routeDescription
        case .reconnecting: model.vpn.status?.lastError ?? model.state.routeDescription
        case .connecting, .connected, .disconnecting: model.state.routeDescription
        }
    }

    @ViewBuilder
    private var errors: some View {
        if let error = model.vpn.lastError {
            Section {
                Notice(.error, error).textSelection(.enabled)
                Button("Dismiss") { model.vpn.clearError() }
            }
        }
    }
}

// MARK: - What to connect to, and how

private struct ConnectionSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let state = model.state
        let locked = model.tunnelIsActive
        if state.profiles.isEmpty {
            Section {
                Button("Add or import a profile") { model.tab = .profiles }
            }
        }
        Section {
            if let profile = state.activeProfile {
                Picker("Profile", selection: Binding(
                    get: { profile.id },
                    set: { id in model.commit { $0.activeProfileID = id } })
                ) {
                    ForEach(state.profiles) { Text($0.name).tag($0.id) }
                }
                .disabled(locked)
                if let server = profile.activeServer, state.hops.isEmpty {
                    Picker("Server", selection: Binding(
                        get: { server.id },
                        set: { id in model.commit { $0.selectServer(id, in: profile.id) } })
                    ) {
                        ForEach(profile.servers) { Text(verbatim: "\($0.name) · \($0.transport.shortLabel)").tag($0.id) }
                    }
                    .disabled(locked)
                }
            }
            if !state.hops.isEmpty { chain(state) }
            mode(state).disabled(locked)
            lan(state).disabled(locked)
        } header: {
            Text("Connection")
        } footer: {
            if locked { Text("Disconnect to change the profile, server or mode.") }
        }
    }

    private func chain(_ state: AppState) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Proxy chain")
            if state.settings.mode == .vpn {
                Text("VPN mode connects to the first hop only: \(state.routeDescription)")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                Text("\(state.routeDescription) → internet").font(.subheadline.weight(.medium))
                Text("The chain in Rules decides which servers are used.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func mode(_ state: AppState) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Picker("Mode", selection: Binding(
                get: { state.settings.mode },
                set: { mode in model.commit { $0.settings.mode = mode } })
            ) {
                ForEach(TunnelMode.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            Text(state.settings.mode.hint).font(.footnote).foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    private func lan(_ state: AppState) -> some View {
        let implied = state.settings.mode == .vpn
        let blocked = !implied && !state.hops.isEmpty
        return Toggle(isOn: Binding(
            get: { implied || (state.settings.joinVPN && !blocked) },
            set: { on in model.commit { $0.settings.joinVPN = on } })
        ) {
            Text("Also join VPN LAN")
            if implied {
                Text("Always on in VPN mode.")
            } else if blocked {
                Text("Not available with a proxy chain: iOS allows one virtual network interface.")
            } else {
                Text("Reach other devices by their virtual IP.")
            }
        }
        .disabled(implied || blocked)
    }
}

// MARK: - Session details

private struct AddressSection: View {
    let status: TunnelStatus?

    var body: some View {
        Section("Virtual IP") {
            if let ip = status?.assignedIP {
                LabeledContent("IPv4") { Text(ip).monospaced().textSelection(.enabled) }
            } else {
                Text("Not assigned").foregroundStyle(.secondary)
            }
            if let ip = status?.assignedIP6 {
                LabeledContent("IPv6") { Text(ip).monospaced().textSelection(.enabled) }
            }
            if let count = status?.reconnects, count > 0 {
                LabeledContent("Reconnects") { Text(count, format: .number) }
            }
        }
    }
}

private struct PeerSection: View {
    let peers: [VPNPeer]

    var body: some View {
        Section {
            ForEach(peers) { peer in
                VStack(alignment: .leading, spacing: 2) {
                    if peer.name.isEmpty { Text("Unnamed device") } else { Text(peer.name) }
                    Group {
                        Text(peer.ip)
                        if let ip6 = peer.ip6 { Text(ip6) }
                    }
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                }
                .accessibilityElement(children: .combine)
            }
            if peers.isEmpty {
                Text("No other devices are visible right now.").foregroundStyle(.secondary)
            }
        } header: {
            Text("VPN peers (\(peers.count))")
        }
    }
}

// MARK: - Connection test

private struct ProbeSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Button {
                Task { await model.runProbe() }
            } label: {
                HStack {
                    Text(model.probe == .running ? "Testing…" : "Test connection")
                    Spacer()
                    if model.probe == .running { ProgressView() }
                }
            }
            .disabled(model.tunnelIsActive || model.probe == .running || model.state.connectionProblem != nil)
            switch model.probe {
            case .idle, .running:
                EmptyView()
            case .success(let result):
                Label {
                    Text("The server accepted the connection.")
                } icon: {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.good)
                }
                LabeledContent("Latency") { LatencyLabel(latency: .ms(result.ms)) }
                LabeledContent("Virtual IP") { Text(result.assignedIP).monospaced().textSelection(.enabled) }
                if let ip6 = result.assignedIP6 {
                    LabeledContent("IPv6") { Text(ip6).monospaced().textSelection(.enabled) }
                }
                LabeledContent("Hops") { Text(result.hops, format: .number) }
            case .failure(let message):
                Notice(.error, message).textSelection(.enabled)
            }
        } footer: {
            if model.tunnelIsActive {
                Text("Disconnect to run a test.")
            } else {
                Text("Signs in briefly with this token. The server keeps one session per token, so another device using the same token is disconnected.")
            }
        }
    }
}
