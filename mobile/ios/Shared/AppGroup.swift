import Foundation

/// Locations and identifiers shared by the app and the packet-tunnel extension.
/// Values come from Info.plist, which takes them from Config/*.xcconfig.
enum AppGroup {
    static let identifier = Bundle.main.object(forInfoDictionaryKey: "ETAppGroup") as? String ?? ""
    static let extensionBundleID = Bundle.main.object(forInfoDictionaryKey: "ETExtensionBundleID") as? String ?? ""

    /// False when the build is not entitled for the group (e.g. unsigned). The app
    /// still works on its own, but the extension would not see its data.
    static let isAvailable = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier) != nil

    static let container: URL = {
        let fm = FileManager.default
        let base = fm.containerURL(forSecurityApplicationGroupIdentifier: identifier)
            ?? fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let dir = base.appendingPathComponent("EntroTunnel", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }()

    static var stateFile: URL { container.appendingPathComponent("state.json") }
    /// Written by the extension.
    static var tunnelLog: URL { container.appendingPathComponent("tunnel.log") }
    /// Written by the app (imports, connection tests).
    static var appLog: URL { container.appendingPathComponent("app.log") }
    static let maxLogBytes: UInt64 = 256 * 1024
}
