import Foundation

struct LogSource: Identifiable, Hashable, Sendable {
    let id: String
    let file: URL
    static let tunnel = LogSource(id: "tunnel", file: AppGroup.tunnelLog)
    static let app = LogSource(id: "app", file: AppGroup.appLog)

    /// The core rotates `x.log` to `x.log.1`.
    var rotated: URL { file.appendingPathExtension("1") }
}

enum LogReader {
    static let tailBytes = 128 * 1024

    /// The last lines, oldest first, continuing into the rotated file when the
    /// current one is short. Blocking.
    static func tail(_ source: LogSource) throws -> [String] {
        var data = try tail(of: source.file, bytes: tailBytes)
        if data.count < tailBytes { data = try tail(of: source.rotated, bytes: tailBytes - data.count) + data }
        return String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).map(String.init)
    }

    private static func tail(of file: URL, bytes: Int) throws -> Data {
        guard FileManager.default.fileExists(atPath: file.path) else { return Data() }
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        let size = try handle.seekToEnd()
        guard size > UInt64(bytes) else {
            try handle.seek(toOffset: 0)
            return try handle.readToEnd() ?? Data()
        }
        try handle.seek(toOffset: size - UInt64(bytes))
        let data = try handle.readToEnd() ?? Data()
        // Drop the line that was cut in half.
        return data.firstIndex(of: 0x0A).map { data.suffix(from: data.index(after: $0)) } ?? data
    }

    /// Empties in place: the writer keeps the file open.
    static func clear(_ source: LogSource) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: source.rotated.path) { try fm.removeItem(at: source.rotated) }
        guard fm.fileExists(atPath: source.file.path) else { return }
        let handle = try FileHandle(forWritingTo: source.file)
        defer { try? handle.close() }
        try handle.truncate(atOffset: 0)
    }
}
