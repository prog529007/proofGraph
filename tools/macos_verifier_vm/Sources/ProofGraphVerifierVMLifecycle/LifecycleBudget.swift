import Dispatch
import Foundation

package let vmStartupTimeoutSeconds = 30
package let vmResponseGraceSeconds = 30
package let vmCleanupTimeoutSeconds = 10

/// Serializes one asynchronous resource completion against abandonment.
///
/// If the waiter abandons first, a later successful resource is returned to
/// the completion callback so that callback can close it. If completion wins,
/// abandonment takes ownership instead. Exactly one side can therefore own a
/// late connection, including at the timeout boundary.
package final class LateCompletionGate<Value: AnyObject>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value?
    private var failure: Error?
    private var abandoned = false

    package init() {}

    package func complete(_ result: Result<Value, Error>) -> Value? {
        lock.lock()
        defer { lock.unlock() }
        switch result {
        case let .success(observed):
            if abandoned {
                return observed
            }
            value = observed
        case let .failure(observed):
            if !abandoned {
                failure = observed
            }
        }
        return nil
    }

    package func abandon() -> Value? {
        lock.lock()
        defer { lock.unlock() }
        abandoned = true
        let observed = value
        value = nil
        return observed
    }

    package func result() -> (Value?, Error?) {
        lock.lock()
        defer { lock.unlock() }
        return (value, failure)
    }
}

package struct LifecycleDeadlineError: Error, CustomStringConvertible {
    package let description: String

    package init(_ description: String) {
        self.description = description
    }
}

package struct MonotonicDeadline: Sendable {
    private let nanoseconds: UInt64

    package init(
        seconds: Int,
        nowNanoseconds: UInt64 = DispatchTime.now().uptimeNanoseconds
    ) throws {
        guard seconds >= 0 else {
            throw LifecycleDeadlineError("deadline duration must be nonnegative")
        }
        let delta = UInt64(seconds).multipliedReportingOverflow(by: 1_000_000_000)
        let absolute = nowNanoseconds.addingReportingOverflow(delta.partialValue)
        guard !delta.overflow, !absolute.overflow else {
            throw LifecycleDeadlineError("deadline duration overflowed")
        }
        nanoseconds = absolute.partialValue
    }

    package var remainingSeconds: Double {
        remainingSeconds(atNanoseconds: DispatchTime.now().uptimeNanoseconds)
    }

    package func remainingSeconds(atNanoseconds now: UInt64) -> Double {
        guard now < nanoseconds else { return 0 }
        return Double(nanoseconds - now) / 1_000_000_000
    }

    package var dispatchTime: DispatchTime {
        DispatchTime(uptimeNanoseconds: nanoseconds)
    }
}
