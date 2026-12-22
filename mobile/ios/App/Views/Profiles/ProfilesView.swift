import SwiftUI

struct ProfilesView: View {
    @Environment(AppModel.self) private var model
    @State private var path: [UUID] = []
    @State private var sheet: Sheet?
    @State private var deleting: Profile?

    private enum Sheet: Identifiable {
        case create, importing, exportAll
        var id: Self { self }
    }

    var body: some View {
        NavigationStack(path: $path) {
            BrandForm {
                ReconnectNotice()
                Section {
                    ForEach(model.state.profiles) { profile in
                        row(profile)
                    }
                } footer: {
                    if !model.state.profiles.isEmpty {
                        if model.tunnelIsActive {
                            Text("Disconnect to switch to another profile.")
                        } else {
                            Text("Tap the circle to choose the active profile.")
                        }
                    }
                }
            }
            .overlay {
                if model.state.profiles.isEmpty {
                    ContentUnavailableView {
                        Label("No profiles yet", systemImage: "server.rack")
                    } description: {
                        Text("Import a link or file from your server, or create a profile by hand.")
                    } actions: {
                        Button("Import") { sheet = .importing }.buttonStyle(.borderedProminent)
                        Button("New profile") { sheet = .create }
                    }
                }
            }
            .navigationTitle("Profiles")
            .navigationDestination(for: UUID.self) { ProfileDetailView(profileID: $0) }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Menu("Add", systemImage: "plus") {
                        Button("New profile", systemImage: "plus") { sheet = .create }
                        Button("Import", systemImage: "square.and.arrow.down") { sheet = .importing }
                        Divider()
                        Button("Export all", systemImage: "square.and.arrow.up") { sheet = .exportAll }
                            .disabled(model.state.profiles.isEmpty)
                    }
                }
            }
            .sheet(item: $sheet) { sheet in
                switch sheet {
                case .create:
                    NameEditor(title: "New profile", taken: Set(model.state.profiles.map(\.name))) { name in
                        let profile = Profile(name: name)
                        try model.update { $0.add(profile) }
                        path = [profile.id]
                    }
                case .importing: ImportView()
                case .exportAll: ExportView(profiles: model.state.profiles)
                }
            }
            .deletesProfile($deleting)
        }
    }

    private func row(_ profile: Profile) -> some View {
        let isActive = model.state.activeProfile?.id == profile.id
        return HStack(spacing: 14) {
            Button {
                model.commit { $0.activeProfileID = profile.id }
            } label: {
                Image(systemName: isActive ? "checkmark.circle.fill" : "circle")
                    .font(.title2)
                    .foregroundStyle(isActive ? Color.accentColor : .secondary)
            }
            .buttonStyle(.borderless)
            .disabled(model.tunnelIsActive)
            .accessibilityLabel(isActive ? "Active profile" : "Make \(profile.name) active")
            NavigationLink(value: profile.id) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(profile.name).font(.headline)
                    Text("\(profile.servers.count) servers").font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
        .swipeActions {
            // No destructive role: that would remove the row before it is confirmed.
            Button("Delete", systemImage: "trash") { deleting = profile }
                .tint(.red)
                .disabled(isActive && model.tunnelIsActive)
        }
    }
}

private struct ProfileDeletion: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var profile: Profile?

    func body(content: Content) -> some View {
        content.alert(
            "Delete “\(profile?.name ?? "")”?",
            isPresented: Binding(get: { profile != nil }, set: { if !$0 { profile = nil } }),
            presenting: profile
        ) { profile in
            Button("Delete", role: .destructive) { model.commit { $0.deleteProfile(profile.id) } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Its servers and credentials are removed from this device.")
        }
    }
}

extension View {
    func deletesProfile(_ profile: Binding<Profile?>) -> some View { modifier(ProfileDeletion(profile: profile)) }
}
