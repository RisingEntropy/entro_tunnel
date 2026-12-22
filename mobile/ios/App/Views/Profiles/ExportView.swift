import SwiftUI
import UniformTypeIdentifiers

struct ExportView: View {
    let profiles: [Profile]
    private let link: Result<String, Error>?
    private let toml: Result<ExportedTOML, Error>
    @Environment(\.dismiss) private var dismiss

    /// A link holds one profile; TOML any number.
    init(profiles: [Profile]) {
        self.profiles = profiles
        link = profiles.count == 1 ? Result { try Core.link(for: profiles[0]) } : nil
        let name = profiles.count == 1 ? profiles[0].name : "EntroTunnel"
        toml = Result { ExportedTOML(name: name, text: try Core.toml(for: profiles)) }
    }

    var body: some View {
        NavigationStack {
            BrandForm {
                Section {
                    Notice(.warning, String(localized: "The export contains tokens and keys. Anyone who has it can connect as this device. Share it privately."))
                }
                if let link {
                    Section {
                        switch link {
                        case .success(let link):
                            Text(link)
                                .font(.footnote.monospaced())
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .privacySensitive()
                                .accessibilityLabel("Profile link")
                            ShareLink("Share link", item: link)
                        case .failure(let error):
                            Notice(.error, error.localizedDescription)
                        }
                    } header: {
                        Text("Link")
                    } footer: {
                        Text("Opens in EntroTunnel on another device.")
                    }
                }
                Section {
                    switch toml {
                    case .success(let file):
                        ShareLink("Share TOML file", item: file, preview: SharePreview(file.fileName))
                    case .failure(let error):
                        Notice(.error, error.localizedDescription)
                    }
                } header: {
                    Text(verbatim: "TOML")
                } footer: {
                    Text("A text file that every EntroTunnel client can import.")
                }
            }
            .navigationTitle(profiles.count == 1 ? "Export \(profiles[0].name)" : "Export all profiles")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
        .hostsImportConfirmation()
        .onDisappear(perform: ExportedTOML.removeLeftovers)
    }
}

/// Written to disk only when the share sheet asks for it.
struct ExportedTOML: Transferable {
    let name: String
    let text: String

    var fileName: String {
        let safe = name.components(separatedBy: CharacterSet(charactersIn: "/\\:").union(.controlCharacters)).joined(separator: "-")
        return (safe.hasPrefix(".") ? "_" + safe : safe) + ".toml"
    }

    private static let folder = FileManager.default.temporaryDirectory.appendingPathComponent("export", isDirectory: true)

    /// The files hold credentials: removed after sharing and, should the app be
    /// killed before that, at the next launch.
    static func removeLeftovers() { try? FileManager.default.removeItem(at: folder) }

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .plainText) { export in
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let file = folder.appendingPathComponent(export.fileName)
            try Data(export.text.utf8).write(to: file, options: [.atomic, .completeFileProtection])
            return SentTransferredFile(file)
        }
    }
}
