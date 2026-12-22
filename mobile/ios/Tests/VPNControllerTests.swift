import XCTest
@testable import EntroTunnel

final class VPNControllerTests: XCTestCase {
    #if targetEnvironment(simulator)
    @MainActor
    func testSimulatorIsUnavailableAndStaysSo() async {
        let vpn = VPNController()
        await vpn.load()
        await vpn.connect(settings: ConnectionSettings(), serverDescription: "test")
        await vpn.apply(settings: ConnectionSettings())
        vpn.setForeground(true)
        await vpn.disconnect()
        guard case .unavailable(let reason) = vpn.phase else { return XCTFail("\(vpn.phase)") }
        XCTAssertFalse(reason.isEmpty)
        XCTAssertNil(vpn.lastError)
        XCTAssertNil(vpn.status)
    }
    #endif

    func testRates() {
        var meter = RateMeter()
        let start = ContinuousClock.now
        XCTAssertEqual(meter.measure(up: 100, down: 1000, at: start), .skipped)
        XCTAssertEqual(meter.measure(up: 300, down: 5000, at: start + .seconds(2)), .rate(up: 100, down: 2000))
    }

    func testCounterResetIsANewSession() {
        var meter = RateMeter()
        let start = ContinuousClock.now
        _ = meter.measure(up: 100, down: 1000, at: start)
        XCTAssertEqual(meter.measure(up: 10, down: 2000, at: start + .seconds(1)), .restarted)
        XCTAssertEqual(meter.measure(up: 20, down: 2000, at: start + .seconds(2)), .rate(up: 10, down: 0))
    }

    /// Bytes of a reply that came too early count in the next interval.
    func testRepliesInABurst() {
        var meter = RateMeter()
        let start = ContinuousClock.now
        _ = meter.measure(up: 0, down: 0, at: start)
        XCTAssertEqual(meter.measure(up: 50, down: 50, at: start + .milliseconds(10)), .skipped)
        XCTAssertEqual(meter.measure(up: 100, down: 200, at: start + .seconds(1)), .rate(up: 100, down: 200))
    }

    func testBackgroundGapGivesNoRate() {
        var meter = RateMeter()
        let start = ContinuousClock.now
        _ = meter.measure(up: 0, down: 0, at: start)
        XCTAssertEqual(meter.measure(up: 9000, down: 9000, at: start + .seconds(600)), .skipped)
        XCTAssertEqual(meter.measure(up: 9100, down: 9000, at: start + .seconds(601)), .rate(up: 100, down: 0))
    }
}
