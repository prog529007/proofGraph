import XCTest
@testable import ProofGraphVerifierVMLifecycle

final class LifecycleBudgetTests: XCTestCase {
    private final class Resource {}
    private struct SyntheticFailure: Error {}

    func testColdBootDoesNotConsumeTargetResponseBudget() throws {
        let second: UInt64 = 1_000_000_000
        let bootStarted: UInt64 = 100 * second
        let startup = try MonotonicDeadline(
            seconds: vmStartupTimeoutSeconds,
            nowNanoseconds: bootStarted
        )
        let connected = bootStarted + UInt64(vmStartupTimeoutSeconds - 1) * second

        XCTAssertEqual(startup.remainingSeconds(atNanoseconds: connected), 1)

        let targetSeconds = 2
        let response = try MonotonicDeadline(
            seconds: targetSeconds + vmResponseGraceSeconds,
            nowNanoseconds: connected
        )
        XCTAssertEqual(
            response.remainingSeconds(atNanoseconds: connected),
            Double(targetSeconds + vmResponseGraceSeconds)
        )
    }

    func testEveryPhaseDeadlineExpiresFailClosedAtItsBoundary() throws {
        let second: UInt64 = 1_000_000_000
        let started: UInt64 = 17 * second
        let phases = [
            vmStartupTimeoutSeconds,
            2 + vmResponseGraceSeconds,
            vmCleanupTimeoutSeconds,
        ]

        for duration in phases {
            let deadline = try MonotonicDeadline(
                seconds: duration,
                nowNanoseconds: started
            )
            XCTAssertGreaterThan(
                deadline.remainingSeconds(
                    atNanoseconds: started + UInt64(duration) * second - 1
                ),
                0
            )
            XCTAssertEqual(
                deadline.remainingSeconds(
                    atNanoseconds: started + UInt64(duration) * second
                ),
                0
            )
        }
    }

    func testDeadlineRejectsInvalidOrOverflowingDurations() {
        XCTAssertThrowsError(
            try MonotonicDeadline(seconds: -1, nowNanoseconds: 0)
        )
        XCTAssertThrowsError(
            try MonotonicDeadline(
                seconds: Int.max,
                nowNanoseconds: UInt64.max
            )
        )
    }

    func testLateCompletionAfterAbandonmentReturnsResourceForCleanup() {
        let gate = LateCompletionGate<Resource>()
        XCTAssertNil(gate.abandon())

        let resource = Resource()
        XCTAssertTrue(gate.complete(.success(resource)) === resource)
        XCTAssertNil(gate.result().0)
    }

    func testAbandonmentAfterCompletionTakesResourceForCleanup() {
        let gate = LateCompletionGate<Resource>()
        let resource = Resource()
        XCTAssertNil(gate.complete(.success(resource)))

        XCTAssertTrue(gate.abandon() === resource)
        XCTAssertNil(gate.result().0)
    }

    func testCompletedConnectionFailureRemainsObservable() {
        let gate = LateCompletionGate<Resource>()
        XCTAssertNil(gate.complete(.failure(SyntheticFailure())))

        XCTAssertNotNil(gate.result().1)
        XCTAssertNil(gate.abandon())
    }
}
