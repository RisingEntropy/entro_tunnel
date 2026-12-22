import XCTest
@testable import EntroTunnel

final class PathTrackerTests: XCTestCase {
    private var tracker = PathTracker()
    private let home = NetworkFingerprint(interface: "en0", addresses4: ["a1"], prefixes6: ["p1"],
                                          gateways4: ["g1"], gateways6: ["r1"])

    override func setUp() { tracker = PathTracker() }

    private func observe(_ network: NetworkFingerprint?) -> PathTracker.Report? {
        tracker.observe(.init(satisfied: true, network: network))
    }

    private func observeOffline() -> PathTracker.Report? { tracker.observe(.init(satisfied: false)) }

    func testFirstObservationIsTheBaseline() {
        XCTAssertEqual(observe(home), .init(satisfied: true, changed: false))
        XCTAssertNil(observe(home))
    }

    func testInterfaceChange() {
        _ = observe(home)
        XCTAssertEqual(observe(.init(interface: "pdp_ip0", addresses4: ["a1"])), .init(satisfied: true, changed: true))
        XCTAssertNil(observe(.init(interface: "pdp_ip0", addresses4: ["a1"])))
    }

    func testOtherWiFiOnTheSameInterface() {
        for facet in [\NetworkFingerprint.addresses4, \.prefixes6, \.gateways4, \.gateways6] {
            tracker = PathTracker()
            _ = observe(home)
            var other = home
            other[keyPath: facet] = ["other"]
            XCTAssertEqual(observe(other), .init(satisfied: true, changed: true))
        }
    }

    /// IPv6 usually arrives after IPv4, and routers announce extra prefixes.
    func testAdditionsAreNotAChange() {
        var early = home
        early.prefixes6 = []
        early.gateways6 = []
        _ = observe(early)
        XCTAssertNil(observe(home))
        var more = home
        more.prefixes6.insert("p2")
        XCTAssertNil(observe(more))
    }

    func testChangeAcrossAMomentWithoutAddress() {
        _ = observe(home)
        XCTAssertNil(observe(.init(interface: "en0")))
        XCTAssertEqual(observe(.init(interface: "en0", addresses4: ["a2"])), .init(satisfied: true, changed: true))
    }

    func testOutageOnTheSameNetwork() {
        _ = observe(home)
        XCTAssertEqual(observeOffline(), .init(satisfied: false, changed: false))
        XCTAssertNil(observeOffline())
        XCTAssertEqual(observe(home), .init(satisfied: true, changed: false))
    }

    func testOutageThenOtherNetwork() {
        _ = observe(home)
        _ = observeOffline()
        XCTAssertEqual(observe(.init(interface: "pdp_ip0")), .init(satisfied: true, changed: true))
    }

    /// While the tunnel comes up only its own interface may be listed.
    func testVirtualOnlyPathIsIgnored() {
        _ = observe(home)
        XCTAssertNil(observe(nil))
        XCTAssertNil(observe(home))
    }

    func testWatcherReportsTheHostNetworkOnce() {
        let queue = DispatchQueue(label: "test.path")
        let first = expectation(description: "baseline")
        let watcher = PathWatcher(queue: queue) { report in
            XCTAssertFalse(report.changed)
            first.fulfill()
        }
        wait(for: [first], timeout: 5)
        withExtendedLifetime(watcher) {}
    }
}
