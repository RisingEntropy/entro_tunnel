import SwiftUI

struct ServerEditor: View {
    private enum Field: Hashable { case name, host, port, token, psk }

    private let original: ServerEntry
    private let isNew: Bool
    private let profileID: UUID
    private let takenNames: Set<String>
    @State private var server: ServerEntry
    @State private var port: String
    /// Fields the user has left once; only those show problems before saving.
    @State private var visited: Set<Field>
    @State private var error: String?
    @State private var confirmsGenerate = false
    @State private var confirmsDiscard = false
    @State private var revealsPSK = false
    @FocusState private var focus: Field?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    init(server: ServerEntry, isNew: Bool, profile: Profile) {
        original = server
        self.isNew = isNew
        profileID = profile.id
        takenNames = Set(profile.servers.filter { $0.id != server.id }.map(\.name))
        _server = State(initialValue: server)
        _port = State(initialValue: String(server.port))
        // An imported server can be incomplete: show what is missing right away.
        _visited = State(initialValue: isNew ? [] : [.name, .host, .port, .token, .psk])
    }

    var body: some View {
        NavigationStack {
            BrandForm {
                if let error { Section { Notice(.error, error) } }
                endpoint
                credentials
                if server.transport != .tcp {
                    Section {
                        Toggle("Skip TLS verify for self-signed WSS/QUIC", isOn: $server.tlsSkipVerify)
                    } footer: {
                        if server.tlsSkipVerify {
                            Text("The server's identity is not checked. Anyone able to intercept the connection could read this device's token.")
                        }
                    }
                }
            }
            .navigationTitle(isNew ? "New server" : "Edit server")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { if hasChanges { confirmsDiscard = true } else { dismiss() } }
                        .confirmationDialog("Discard your changes?", isPresented: $confirmsDiscard, titleVisibility: .visible) {
                            Button("Discard changes", role: .destructive) { dismiss() }
                        }
                }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: save) }
            }
        }
        .interactiveDismissDisabled(hasChanges)
        .hostsImportConfirmation()
        .onChange(of: focus) { old, _ in if let old { visited.insert(old) } }
    }

    private var endpoint: some View {
        Section {
            field("Name", .name) { TextField("Name", text: $server.name).autocorrectionDisabled() }
            field("Host", .host) {
                TextField("Host", text: $server.host, prompt: Text(verbatim: "203.0.113.5 / vpn.example.com")).technicalInput(.URL)
            }
            field("Port", .port) { TextField("Port", text: $port).keyboardType(.numberPad) }
            Picker("Transport", selection: $server.transport) {
                ForEach(Transport.allCases) { Text($0.label).tag($0) }
            }
        }
    }

    private var credentials: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                SecretField(title: "Token", text: $server.token).focused($focus, equals: .token)
                message(.token)
            }
            VStack(alignment: .leading, spacing: 6) {
                SecretField(title: "Noise PSK (base64)",
                            prompt: server.transport == .tcp ? "Required" : "Not used by this transport",
                            text: $server.noisePSK, isRevealed: $revealsPSK)
                    .focused($focus, equals: .psk)
                message(.psk)
            }
            if server.transport == .tcp {
                Button("Generate") { confirmsGenerate = true }
                    .confirmationDialog("Generate a new PSK?", isPresented: $confirmsGenerate, titleVisibility: .visible) {
                        Button("Generate", action: generatePSK)
                    } message: {
                        Text("The PSK must match the server's. A new one works only after you set the same key on the server.")
                    }
            }
        } header: {
            Text("Credentials")
        } footer: {
            Text("Token and PSK come from your server and are kept in this device's Keychain.")
        }
    }

    private func field(_ title: LocalizedStringKey, _ field: Field, @ViewBuilder input: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent(title) {
                input().multilineTextAlignment(.trailing).focused($focus, equals: field)
            }
            message(field)
        }
    }

    @ViewBuilder
    private func message(_ field: Field) -> some View {
        if visited.contains(field), focus != field, let problem = problem(field) { Notice(.error, problem) }
    }

    private func problem(_ field: Field) -> String? {
        switch field {
        case .name: Validation.name(server.name.trimmed, taken: takenNames)
        case .host: Validation.host(server.host.trimmed)
        case .port: Validation.port(port.trimmed)
        case .token: Validation.token(server.token.trimmed)
        case .psk: Validation.psk(server.noisePSK.trimmed, transport: server.transport)
        }
    }

    private var hasChanges: Bool { server != original || port != String(original.port) }

    private func generatePSK() {
        do {
            server.noisePSK = try Core.generatePSK()
            revealsPSK = true
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func save() {
        focus = nil
        let fields: [Field] = [.name, .host, .port, .token, .psk]
        visited.formUnion(fields)
        guard fields.allSatisfy({ problem($0) == nil }), let number = UInt16(port.trimmed) else { return }
        var saved = server
        saved.name = server.name.trimmed
        saved.host = server.host.trimmed
        saved.port = number
        saved.token = server.token.trimmed
        saved.noisePSK = server.noisePSK.trimmed
        do {
            try model.update { $0.saveServer(saved, in: profileID) }
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// A masked credential with a reveal button.
struct SecretField: View {
    let title: LocalizedStringKey
    let prompt: LocalizedStringKey
    @Binding var text: String
    @Binding private var isRevealed: Bool
    @State private var ownReveal = false
    private let usesOwnReveal: Bool

    init(title: LocalizedStringKey, prompt: LocalizedStringKey = "Required", text: Binding<String>, isRevealed: Binding<Bool>? = nil) {
        self.title = title
        self.prompt = prompt
        _text = text
        _isRevealed = isRevealed ?? .constant(false)
        usesOwnReveal = isRevealed == nil
    }

    private var revealed: Binding<Bool> { usesOwnReveal ? $ownReveal : $isRevealed }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.footnote).foregroundStyle(.secondary).accessibilityHidden(true)
            HStack(alignment: .firstTextBaseline) {
                Group {
                    if revealed.wrappedValue {
                        // One line: a wrapped key is shown with hyphens that are not part of it.
                        TextField(title, text: $text, prompt: Text(prompt)).monospaced()
                    } else {
                        SecureField(title, text: $text, prompt: Text(prompt))
                    }
                }
                .technicalInput()
                .accessibilityLabel(title)
                Button(revealed.wrappedValue ? "Hide" : "Reveal", systemImage: revealed.wrappedValue ? "eye.slash" : "eye") {
                    revealed.wrappedValue.toggle()
                }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
            }
        }
    }
}
