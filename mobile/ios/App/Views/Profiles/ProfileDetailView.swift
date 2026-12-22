import SwiftUI

struct ProfileDetailView: View {
    let profileID: UUID
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var sheet: Sheet?
    @State private var deletingServer: ServerEntry?
    @State private var deletingProfile: Profile?

    private enum Sheet: Identifiable {
        case rename, addServer, export
        case edit(ServerEntry)

        var id: String {
            switch self {
            case .rename: "rename"
            case .addServer: "add"
            case .export: "export"
            case .edit(let server): server.id.uuidString
            }
        }
    }

    private var profile: Profile? { model.state.profiles.first { $0.id == profileID } }

    var body: some View {
        // The profile disappears while the pop animation of its deletion runs.
        if let profile {
            content(profile)
        } else {
            Color.clear.onAppear { dismiss() }
        }
    }

    private func content(_ profile: Profile) -> some View {
        let isActive = model.state.activeProfile?.id == profileID
        return BrandForm {
            ReconnectNotice()
            Section {
                ForEach(profile.servers) { server in
                    row(server, isSelected: profile.activeServer?.id == server.id)
                }
                Button("Add server", systemImage: "plus") { sheet = .addServer }
            } header: {
                HStack {
                    Text("Servers")
                    Spacer()
                    Button("Test latency") { Task { await model.latency.test(profile.servers) } }
                        .font(.footnote)
                        .textCase(nil)
                        .disabled(profile.servers.isEmpty || model.latency.isTesting(profile.servers))
                }
            } footer: {
                if model.tunnelIsActive && model.state.settings.mode == .globalProxy && model.state.settings.splitMode == .blacklist {
                    Text("While connected, latency is measured through the tunnel.")
                }
            }
            Section {
                if isActive {
                    Label("Active profile", systemImage: "checkmark.circle.fill").foregroundStyle(.secondary)
                } else {
                    Button("Make active") { model.commit { $0.activeProfileID = profileID } }
                        .disabled(model.tunnelIsActive)
                }
                Button("Rename") { sheet = .rename }
                Button("Export") { sheet = .export }.disabled(profile.servers.isEmpty)
            }
            Section {
                Button("Delete profile", role: .destructive) { deletingProfile = profile }
                    .disabled(isActive && model.tunnelIsActive)
            } footer: {
                if isActive && model.tunnelIsActive { Text("Disconnect to delete the active profile.") }
            }
        }
        .navigationTitle(profile.name)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .rename:
                NameEditor(title: "Rename profile", name: profile.name,
                           taken: Set(model.state.profiles.map(\.name)).subtracting([profile.name])) { name in
                    try model.update { $0.renameProfile(profileID, to: name) }
                }
            case .addServer:
                ServerEditor(server: newServer(in: profile), isNew: true, profile: profile)
            case .edit(let server):
                ServerEditor(server: server, isNew: false, profile: profile)
            case .export:
                ExportView(profiles: [profile])
            }
        }
        .alert(
            "Delete “\(deletingServer?.name ?? "")”?",
            isPresented: Binding(get: { deletingServer != nil }, set: { if !$0 { deletingServer = nil } }),
            presenting: deletingServer
        ) { server in
            Button("Delete", role: .destructive) { model.commit { $0.deleteServer(server.id, in: profileID) } }
            Button("Cancel", role: .cancel) {}
        } message: { server in
            if profile.chain.contains(server.name) {
                Text("It is also removed from the proxy chain.")
            } else {
                Text("Its credentials are removed from this device.")
            }
        }
        .deletesProfile($deletingProfile)
    }

    private func newServer(in profile: Profile) -> ServerEntry {
        let name = profile.servers.isEmpty ? "main" : "server\(profile.servers.count + 1)"
        return ServerEntry(name: AppState.unique(name, among: Set(profile.servers.map(\.name))))
    }

    private func row(_ server: ServerEntry, isSelected: Bool) -> some View {
        HStack(spacing: 14) {
            Button {
                model.commit { $0.selectServer(server.id, in: profileID) }
            } label: {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title2)
                    .foregroundStyle(isSelected ? Color.accentColor : .secondary)
            }
            .buttonStyle(.borderless)
            .disabled(model.tunnelIsActive)
            .accessibilityLabel(isSelected ? "Selected server" : "Select \(server.name)")
            Button { sheet = .edit(server) } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(server.name).font(.headline).foregroundStyle(Color.primary)
                        Text(verbatim: server.endpoint).font(.footnote).foregroundStyle(Color.secondary)
                        HStack(spacing: 6) {
                            Tag(text: Text(verbatim: server.transport.shortLabel), tint: .accentColor)
                            if server.tlsSkipVerify && server.transport != .tcp {
                                Tag(text: Text("TLS not verified"), tint: Theme.warn)
                            }
                            if Validation.problem(with: server) != nil {
                                Tag(text: Text("Incomplete"), tint: Theme.bad)
                            }
                        }
                    }
                    Spacer()
                    LatencyLabel(latency: model.latency[server])
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(Color(.tertiaryLabel))
                        .accessibilityHidden(true)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
        }
        .swipeActions {
            Button("Delete", systemImage: "trash") { deletingServer = server }.tint(.red)
        }
    }
}
