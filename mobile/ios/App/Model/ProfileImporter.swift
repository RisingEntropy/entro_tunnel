import Foundation

enum ProfileImporter {
    static let maxBytes = 1 << 20

    /// An entro:// link, a TOML bundle, or a single client.toml.
    static func parse(_ text: String) throws -> [Profile] {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let isLink = text.lowercased().hasPrefix("entro://")
        let found = try isLink ? [Core.profile(fromLink: text)] : Core.profiles(fromTOML: text)
        guard !found.isEmpty else { throw CoreError(message: String(localized: "No profiles found.")) }
        return found.map(normalized)
    }

    static func read(_ file: URL) throws -> [Profile] {
        let scoped = file.startAccessingSecurityScopedResource()
        defer { if scoped { file.stopAccessingSecurityScopedResource() } }
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
        guard data.count <= maxBytes, let text = String(data: data, encoding: .utf8) else {
            throw CoreError(message: String(localized: "This is not a profile file."))
        }
        return try parse(text)
    }

    /// Foreign files may lack names or repeat them; the app relies on both.
    private static func normalized(_ profile: Profile) -> Profile {
        var profile = profile
        profile.name = profile.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if profile.name.isEmpty { profile.name = String(localized: "Imported") }
        var taken = Set<String>()
        for i in profile.servers.indices {
            let original = profile.servers[i].name
            let trimmed = original.trimmingCharacters(in: .whitespacesAndNewlines)
            let name = AppState.unique(trimmed.isEmpty ? profile.servers[i].host : trimmed, among: taken)
            // On duplicates the core means the first, which keeps its name here.
            if profile.selectedServer == original, !taken.contains(trimmed) { profile.selectedServer = name }
            profile.servers[i].name = name
            taken.insert(name)
        }
        return profile
    }
}
