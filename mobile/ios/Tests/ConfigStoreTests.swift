import XCTest
@testable import EntroTunnel

final class ConfigStoreTests: XCTestCase {
    private var store: ConfigStore!

    override func setUp() {
        let id = UUID().uuidString
        store = ConfigStore(file: FileManager.default.temporaryDirectory.appendingPathComponent("state-\(id).json"),
                            secrets: SecretStore(service: "EntroTunnel.tests.\(id)"))
    }

    override func tearDownWithError() throws {
        for id in try store.secrets.allIDs() { try store.secrets.delete(id) }
        try? FileManager.default.removeItem(at: store.file)
    }

    func testFreshInstallIsEmpty() throws {
        XCTAssertEqual(try store.load(), AppState())
    }

    func testRoundTripRestoresSecrets() throws {
        try store.save(Fixture.state)
        XCTAssertEqual(try store.load(), Fixture.state)
    }

    func testFileHasNoSecrets() throws {
        try store.save(Fixture.state)
        let text = try String(contentsOf: store.file, encoding: .utf8)
        XCTAssertTrue(text.contains("203.0.113.2"))
        XCTAssertFalse(text.contains("FAKE-TOKEN"))
        XCTAssertFalse(text.contains("FAKE-PSK"))
    }

    func testChangedSecretIsUpdated() throws {
        var state = Fixture.state
        try store.save(state)
        state.profiles[0].servers[0].token = "FAKE-TOKEN-new"
        try store.save(state)
        XCTAssertEqual(try store.load().profiles[0].servers[0].token, "FAKE-TOKEN-new")
        XCTAssertEqual(try store.secrets.allIDs().count, 2)
    }

    func testRemovedServersLoseTheirSecrets() throws {
        var state = Fixture.state
        try store.save(state)
        let removed = state.profiles[0].servers.removeFirst()
        try store.save(state)
        XCTAssertNil(try store.secrets.read(removed.id))
        XCTAssertEqual(try store.secrets.allIDs(), [state.profiles[0].servers[0].id])
        state.profiles = []
        try store.save(state)
        XCTAssertEqual(try store.secrets.allIDs(), [])
    }

    func testMissingSecretLoadsAsEmpty() throws {
        try store.save(Fixture.state)
        try store.secrets.delete(Fixture.state.profiles[0].servers[0].id)
        let server = try store.load().profiles[0].servers[0]
        XCTAssertEqual(server.token, "")
        XCTAssertEqual(server.host, "203.0.113.1")
    }

    func testCorruptFileThrows() throws {
        try Data("{".utf8).write(to: store.file)
        XCTAssertThrowsError(try store.load())
    }

    func testServicesAreIsolated() throws {
        let other = SecretStore(service: store.secrets.service + ".other")
        let id = UUID()
        try store.secrets.write(ServerSecrets(token: "FAKE", noisePSK: "FAKE"), for: id)
        XCTAssertNil(try other.read(id))
        XCTAssertEqual(try other.allIDs(), [])
    }

    func testDeletingAnAbsentSecretSucceeds() throws {
        XCTAssertNoThrow(try store.secrets.delete(UUID()))
    }
}
