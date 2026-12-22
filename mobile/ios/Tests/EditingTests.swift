import XCTest
@testable import EntroTunnel

final class EditingTests: XCTestCase {
    private var state = Fixture.state
    private var lab: Profile { state.profiles[0] }

    func testRenamingAServerKeepsSelectionAndChain() {
        var server = lab.servers[1]
        server.name = "c"
        state.saveServer(server, in: lab.id)
        XCTAssertEqual(lab.chain, ["a", "c"])
        XCTAssertEqual(lab.selectedServer, "c")
        XCTAssertEqual(state.hops.map(\.name), ["a", "c"])
    }

    func testDeletingAServerTurnsTheChainOff() {
        state.deleteServer(lab.servers[1].id, in: lab.id)
        XCTAssertEqual(lab.chain, ["a"])
        XCTAssertEqual(lab.selectedServer, "a")
        XCTAssertEqual(state.route.map(\.name), ["a"])
    }

    /// Server names repeat between profiles, so a chain must not carry over.
    func testAChainStaysWithItsProfile() {
        let other = Profile(name: "other", servers: [Fixture.server("a"), Fixture.server("b")])
        state.add(other)
        state.activeProfileID = other.id
        XCTAssertEqual(state.hops, [])
        state.editChain { $0 = ["b", "a"] }
        XCTAssertEqual(lab.chain, ["a", "b"])
        state.deleteProfile(lab.id)
        XCTAssertEqual(state.hops.map(\.name), ["b", "a"])
    }

    func testVPNModeEndsAtTheFirstHop() {
        XCTAssertEqual(state.settings.mode, .vpn)
        XCTAssertEqual(state.route.map(\.name), ["a"])
        state.settings.mode = .globalProxy
        XCTAssertEqual(state.route.map(\.name), ["a", "b"])
    }

    func testOnlyRelevantEditsNeedAReconnect() {
        let before = state.connectionInputs
        state.settings.onDemand.toggle()
        state.renameProfile(lab.id, to: "renamed")
        state.settings.routes = [] // without effect in VPN mode
        XCTAssertEqual(state.connectionInputs, before)
        state.settings.mode = .globalProxy
        XCTAssertNotEqual(state.connectionInputs, before)
    }

    func testTheCoreGetsTheChainAsASetting() throws {
        let json = try Core.settingsJSON(state.settings, chain: lab.chain)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        XCTAssertEqual(object["chain"] as? [String], ["a", "b"])
        XCTAssertEqual(object["mode"] as? String, "vpn")
    }
}
