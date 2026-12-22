import SwiftUI
import UniformTypeIdentifiers

struct ImportView: View {
    @State private var text = ""
    @State private var error: String?
    @State private var picksFile = false
    @State private var found: [Profile] = []
    @State private var showsPreview = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            BrandForm {
                Section {
                    TextField("Link or TOML", text: $text, prompt: Text(verbatim: "entro://…"), axis: .vertical)
                        .lineLimit(5...12)
                        .font(.footnote.monospaced())
                        .technicalInput()
                    HStack {
                        PasteButton(payloadType: String.self) { strings in
                            Task { @MainActor in text = strings.joined(separator: "\n") }
                        }
                        Spacer()
                        Button("Clear") { text = "" }.disabled(text.isEmpty)
                    }
                    .buttonStyle(.borderless)
                    if let error { Notice(.error, error).textSelection(.enabled) }
                } footer: {
                    Text("Paste an entro:// link or the TOML exported by a server or another client.")
                }
                Section {
                    Button("Choose a file", systemImage: "folder") { picksFile = true }
                }
            }
            .navigationTitle("Import")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue") { preview { try ProfileImporter.parse(text) } }.disabled(text.trimmed.isEmpty)
                }
            }
            .navigationDestination(isPresented: $showsPreview) {
                ImportPreview(profiles: found, onImported: { dismiss() })
            }
            // TOML has no system-wide type, so any file can be chosen.
            .fileImporter(isPresented: $picksFile, allowedContentTypes: [.data]) { result in
                preview { try ProfileImporter.read(try result.get()) }
            }
        }
        .hostsImportConfirmation()
        .onChange(of: text) { error = nil }
    }

    private func preview(_ load: () throws -> [Profile]) {
        do {
            found = try load()
            error = nil
            showsPreview = true
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// What is about to be imported. Nothing is saved before the user agrees.
private struct ImportPreview: View {
    let profiles: [Profile]
    let onImported: () -> Void
    @Environment(AppModel.self) private var model
    @State private var error: String?

    var body: some View {
        BrandForm {
            if let error { Section { Notice(.error, error) } }
            ForEach(profiles) { profile in
                Section {
                    ForEach(profile.servers) { server in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(server.name).font(.headline)
                            Text(verbatim: server.endpoint).font(.footnote).foregroundStyle(.secondary).textSelection(.enabled)
                            HStack(spacing: 6) {
                                Tag(text: Text(verbatim: server.transport.shortLabel), tint: .accentColor)
                                if server.tlsSkipVerify && server.transport != .tcp {
                                    Tag(text: Text("TLS not verified"), tint: Theme.warn)
                                }
                            }
                            if let problem = Validation.problem(with: server) { Notice(.warning, problem) }
                        }
                    }
                    if profile.servers.isEmpty { Text("No servers").foregroundStyle(.secondary) }
                } header: {
                    Text(profile.name)
                } footer: {
                    if model.state.profiles.contains(where: { $0.name == profile.name }) {
                        Text("You already have a profile with this name. The new one gets a number.")
                    }
                }
            }
            Section {} footer: {
                Text("Import only from sources you trust: once connected, the server can see where your traffic goes.")
            }
        }
        .navigationTitle("Import \(profiles.count) profiles?")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Import") {
                    do {
                        try model.importProfiles(profiles)
                        onImported()
                    } catch {
                        self.error = error.localizedDescription
                    }
                }
            }
        }
    }
}

/// Confirmation for an entro:// URL opened from outside. Used on the root and on
/// every sheet, because only the topmost presentation can present another one.
private struct ImportConfirmationHost: ViewModifier {
    @Environment(AppModel.self) private var model
    @State private var level: Int?

    func body(content: Content) -> some View {
        content
            .onAppear {
                guard level == nil else { return }
                model.modalDepth += 1
                level = model.modalDepth
            }
            .onDisappear {
                guard level != nil else { return }
                model.modalDepth -= 1
                level = nil
            }
            .sheet(isPresented: Binding(
                get: { model.pendingImport != nil && level == model.modalDepth },
                set: { if !$0 { model.pendingImport = nil } })
            ) {
                NavigationStack {
                    Group {
                        switch model.pendingImport?.outcome {
                        case .success(let profiles):
                            ImportPreview(profiles: profiles, onImported: { model.pendingImport = nil })
                        case .failure(let error):
                            ContentUnavailableView("This link can't be imported", systemImage: "link",
                                                   description: Text(error.localizedDescription))
                                .background(Theme.background)
                        case nil:
                            EmptyView()
                        }
                    }
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { model.pendingImport = nil } }
                    }
                }
            }
    }
}

extension View {
    func hostsImportConfirmation() -> some View { modifier(ImportConfirmationHost()) }
}
