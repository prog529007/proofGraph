import CryptoKit
import Darwin
import Foundation
import ProofGraphVerifierVMLifecycle
// Virtualization.framework is queue-confined rather than Swift-Sendable. The
// runner enforces that confinement explicitly through VirtualMachineSession.
@preconcurrency import Virtualization

private let runnerProfile = "proofgraph.macos-linux-verifier-vm-runner/1"
private let maximumManifestBytes = 1024 * 1024
private let maximumRequestBytes = 256 * 1024 * 1024
// Matches ProofGraph's canonical response cap.  This is deliberately larger
// than the decoded 256 MiB aggregate-output ceiling because response payloads
// are base64-encoded and also retain bounded streams, paths, and evidence.
private let maximumResponseBytes = 416 * 1024 * 1024
private let maximumTimeoutSeconds = 24 * 60 * 60
private let minimumScratchBytes: UInt64 = 64 * 1024 * 1024
private let maximumScratchBytes: UInt64 = 512 * 1024 * 1024 * 1024

private struct RunnerFailure: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}

private final class VMStopAttempt: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Error?

    func complete(_ error: Error?) {
        lock.lock()
        value = error
        lock.unlock()
    }

    func error() -> Error? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private enum VMTermination {
    case stopped
    case terminalError
}

private struct BoundFile: Decodable {
    let path: String
    let digest: String
}

private struct LaunchManifest: Decodable {
    let schemaVersion: Int
    let profile: String
    let hostArchitecture: String
    let guestArchitecture: String
    let kernel: BoundFile
    let initialRamdisk: BoundFile
    let rootDisk: BoundFile
    let scratchPath: String
    let scratchBytes: UInt64
    let cpuCount: Int
    let memoryBytes: UInt64
    let guestPort: UInt32
    let kernelCommandLine: String
    let requestPath: String
    let responsePath: String
    let startupTimeoutSeconds: Int
    let timeoutSeconds: Int
    let responseGraceSeconds: Int
    let maximumResponseBytes: Int

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case profile
        case hostArchitecture = "host_architecture"
        case guestArchitecture = "guest_architecture"
        case kernel
        case initialRamdisk = "initial_ramdisk"
        case rootDisk = "root_disk"
        case scratchPath = "scratch_path"
        case scratchBytes = "scratch_bytes"
        case cpuCount = "cpu_count"
        case memoryBytes = "memory_bytes"
        case guestPort = "guest_port"
        case kernelCommandLine = "kernel_command_line"
        case requestPath = "request_path"
        case responsePath = "response_path"
        case startupTimeoutSeconds = "startup_timeout_seconds"
        case timeoutSeconds = "timeout_seconds"
        case responseGraceSeconds = "response_grace_seconds"
        case maximumResponseBytes = "maximum_response_bytes"
    }
}

private struct FileIdentity: Equatable {
    let path: String
    let digest: String
    let device: UInt64
    let inode: UInt64
    let size: UInt64
    let mode: mode_t
}

private func nativeHostArchitecture() -> String {
#if arch(arm64)
    return "arm64"
#elseif arch(x86_64)
    return "x86_64"
#else
    return "unsupported"
#endif
}

private func exactSHA256(path: String, maximumBytes: UInt64? = nil) throws -> String {
    let handle: FileHandle
    do {
        handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
    } catch {
        throw RunnerFailure("cannot open bound file")
    }
    defer {
        try? handle.close()
    }
    var hasher = SHA256()
    var total: UInt64 = 0
    while true {
        let chunk: Data
        do {
            chunk = try handle.read(upToCount: 1024 * 1024) ?? Data()
        } catch {
            throw RunnerFailure("cannot read bound file")
        }
        if chunk.isEmpty {
            break
        }
        total += UInt64(chunk.count)
        if let maximumBytes, total > maximumBytes {
            throw RunnerFailure("bound file exceeds its byte cap")
        }
        hasher.update(data: chunk)
    }
    return "sha256:" + hasher.finalize().map { String(format: "%02x", $0) }.joined()
}

private func boundFileIdentity(_ binding: BoundFile) throws -> FileIdentity {
    guard binding.path.hasPrefix("/"),
          !binding.path.contains("\0"),
          binding.path.canBeConverted(to: .ascii) else {
        throw RunnerFailure("bound file path must be absolute ASCII and NUL-free")
    }
    guard binding.digest.range(
        of: #"\Asha256:[0-9a-f]{64}\z"#,
        options: .regularExpression
    ) != nil else {
        throw RunnerFailure("bound file digest is malformed")
    }
    var metadata = stat()
    guard lstat(binding.path, &metadata) == 0 else {
        throw RunnerFailure("cannot stat bound file")
    }
    guard (metadata.st_mode & S_IFMT) == S_IFREG else {
        throw RunnerFailure("bound file must be a regular file, not a link")
    }
    guard metadata.st_uid == 0 || metadata.st_uid == geteuid() else {
        throw RunnerFailure("bound file has an untrusted owner")
    }
    guard metadata.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
        throw RunnerFailure("bound file must not be group/world writable")
    }
    let digest = try exactSHA256(path: binding.path)
    guard digest == binding.digest else {
        throw RunnerFailure("bound file differs from its declared digest")
    }
    return FileIdentity(
        path: binding.path,
        digest: digest,
        device: UInt64(metadata.st_dev),
        inode: UInt64(metadata.st_ino),
        size: UInt64(metadata.st_size),
        mode: metadata.st_mode
    )
}

private func requireStable(_ expected: FileIdentity) throws {
    let observed = try boundFileIdentity(
        BoundFile(path: expected.path, digest: expected.digest)
    )
    guard observed == expected else {
        throw RunnerFailure("bound VM artifact identity drifted")
    }
}

private func requireRegularRequest(path: String) throws -> Data {
    guard path.hasPrefix("/"),
          !path.contains("\0"),
          path.canBeConverted(to: .ascii) else {
        throw RunnerFailure("request path must be absolute ASCII and NUL-free")
    }
    var metadata = stat()
    guard lstat(path, &metadata) == 0, (metadata.st_mode & S_IFMT) == S_IFREG else {
        throw RunnerFailure("request must be a regular file, not a link")
    }
    guard metadata.st_uid == geteuid(), metadata.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
        throw RunnerFailure("request must be current-user-owned and private")
    }
    guard metadata.st_size >= 0, metadata.st_size <= maximumRequestBytes else {
        throw RunnerFailure("request exceeds its byte cap")
    }
    do {
        return try Data(contentsOf: URL(fileURLWithPath: path), options: [.mappedIfSafe])
    } catch {
        throw RunnerFailure("cannot read request")
    }
}

private func createScratch(path: String, size: UInt64) throws {
    guard path.hasPrefix("/"),
          !path.contains("\0"),
          path.canBeConverted(to: .ascii) else {
        throw RunnerFailure("scratch path must be absolute ASCII and NUL-free")
    }
    guard size >= minimumScratchBytes, size <= maximumScratchBytes else {
        throw RunnerFailure("scratch size is outside its bounded range")
    }
    let descriptor = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR)
    guard descriptor >= 0 else {
        throw RunnerFailure("scratch image must be newly created")
    }
    var keep = false
    defer {
        close(descriptor)
        if !keep {
            unlink(path)
        }
    }
    guard ftruncate(descriptor, off_t(size)) == 0, fsync(descriptor) == 0 else {
        throw RunnerFailure("cannot allocate scratch image")
    }
    keep = true
}

private func removeScratch(path: String) throws {
    guard unlink(path) == 0 else {
        throw RunnerFailure("cannot remove the disposable scratch image")
    }
    var metadata = stat()
    if lstat(path, &metadata) == 0 || errno != ENOENT {
        throw RunnerFailure("disposable scratch image remained after cleanup")
    }
}

private func validateManifest(_ manifest: LaunchManifest) throws {
    guard manifest.schemaVersion == 1, manifest.profile == runnerProfile else {
        throw RunnerFailure("runner manifest profile is unsupported")
    }
    guard manifest.hostArchitecture == nativeHostArchitecture() else {
        throw RunnerFailure("declared host architecture must match the native Mac process")
    }
    let nativePair =
        (manifest.hostArchitecture == "arm64" && manifest.guestArchitecture == "aarch64")
        || (manifest.hostArchitecture == "x86_64" && manifest.guestArchitecture == "x86_64")
    guard nativePair else {
        throw RunnerFailure("VM requires a native Darwin-host/Linux-guest architecture pair")
    }
    guard manifest.cpuCount >= 1,
          manifest.cpuCount <= VZVirtualMachineConfiguration.maximumAllowedCPUCount else {
        throw RunnerFailure("VM CPU count is outside the supported range")
    }
    guard manifest.memoryBytes >= VZVirtualMachineConfiguration.minimumAllowedMemorySize,
          manifest.memoryBytes <= VZVirtualMachineConfiguration.maximumAllowedMemorySize,
          manifest.memoryBytes % (1024 * 1024) == 0 else {
        throw RunnerFailure("VM memory is outside the supported aligned range")
    }
    guard manifest.guestPort >= 1024 else {
        throw RunnerFailure("guest port must be non-privileged")
    }
    guard manifest.timeoutSeconds >= 1,
          manifest.timeoutSeconds <= maximumTimeoutSeconds else {
        throw RunnerFailure("guest target timeout is outside its bounded range")
    }
    guard manifest.startupTimeoutSeconds == vmStartupTimeoutSeconds,
          manifest.responseGraceSeconds == vmResponseGraceSeconds else {
        throw RunnerFailure("VM host phase budgets differ from the fixed runner contract")
    }
    guard manifest.maximumResponseBytes >= 1,
          manifest.maximumResponseBytes <= maximumResponseBytes else {
        throw RunnerFailure("maximum response size is outside its bounded range")
    }
    guard !manifest.kernelCommandLine.isEmpty,
          manifest.kernelCommandLine.utf8.count <= 16 * 1024,
          !manifest.kernelCommandLine.contains("\0"),
          manifest.kernelCommandLine.canBeConverted(to: .ascii) else {
        throw RunnerFailure("kernel command line is invalid")
    }
    guard manifest.responsePath.hasPrefix("/"),
          !manifest.responsePath.contains("\0"),
          manifest.responsePath.canBeConverted(to: .ascii),
          !FileManager.default.fileExists(atPath: manifest.responsePath) else {
        throw RunnerFailure("response path must be a new absolute path")
    }
}

private func loadManifest(path: String) throws -> LaunchManifest {
    var metadata = stat()
    guard lstat(path, &metadata) == 0, (metadata.st_mode & S_IFMT) == S_IFREG else {
        throw RunnerFailure("manifest must be a regular file, not a link")
    }
    guard metadata.st_size >= 0, metadata.st_size <= maximumManifestBytes else {
        throw RunnerFailure("manifest exceeds its byte cap")
    }
    let data: Data
    do {
        data = try Data(contentsOf: URL(fileURLWithPath: path))
    } catch {
        throw RunnerFailure("cannot read runner manifest")
    }
    let json: Any
    do {
        json = try JSONSerialization.jsonObject(with: data, options: [])
        let canonical = try JSONSerialization.data(
            withJSONObject: json,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        guard canonical == data else {
            throw RunnerFailure("runner manifest must use canonical JSON encoding")
        }
    } catch let failure as RunnerFailure {
        throw failure
    } catch {
        throw RunnerFailure("runner manifest is not valid JSON")
    }
    let expectedKeys: Set<String> = [
        "schema_version", "profile", "host_architecture", "guest_architecture", "kernel",
        "initial_ramdisk", "root_disk", "scratch_path", "scratch_bytes",
        "cpu_count", "memory_bytes", "guest_port", "kernel_command_line",
        "request_path", "response_path", "startup_timeout_seconds",
        "timeout_seconds", "response_grace_seconds", "maximum_response_bytes",
    ]
    guard let object = json as? [String: Any], Set(object.keys) == expectedKeys else {
        throw RunnerFailure("runner manifest fields are not exact")
    }
    for name in ["kernel", "initial_ramdisk", "root_disk"] {
        guard let binding = object[name] as? [String: Any],
              Set(binding.keys) == ["path", "digest"] else {
            throw RunnerFailure("bound VM artifact fields are not exact")
        }
    }
    do {
        let decoder = JSONDecoder()
        return try decoder.decode(LaunchManifest.self, from: data)
    } catch {
        throw RunnerFailure("runner manifest is not an exact supported JSON object")
    }
}

private func waitForDescriptor(
    _ descriptor: Int32,
    events: Int16,
    deadline: MonotonicDeadline
) throws {
    while true {
        let remaining = deadline.remainingSeconds
        guard remaining > 0 else {
            throw RunnerFailure("virtio socket deadline expired")
        }
        let milliseconds = Int32(min(remaining * 1000, Double(Int32.max)))
        var descriptorState = pollfd(fd: descriptor, events: events, revents: 0)
        let result = Darwin.poll(&descriptorState, 1, max(milliseconds, 1))
        if result < 0 {
            if errno == EINTR { continue }
            throw RunnerFailure("virtio socket polling failed")
        }
        if result == 0 {
            throw RunnerFailure("virtio socket deadline expired")
        }
        let failureEvents = Int16(POLLERR | POLLHUP | POLLNVAL)
        if descriptorState.revents & failureEvents != 0 {
            throw RunnerFailure("virtio socket closed before a complete frame")
        }
        if descriptorState.revents & events != 0 {
            return
        }
    }
}

private func writeAll(
    descriptor: Int32,
    data: Data,
    deadline: MonotonicDeadline? = nil
) throws {
    try data.withUnsafeBytes { rawBuffer in
        guard let baseAddress = rawBuffer.baseAddress else {
            return
        }
        var written = 0
        while written < rawBuffer.count {
            if let deadline {
                try waitForDescriptor(descriptor, events: Int16(POLLOUT), deadline: deadline)
            }
            let result = Darwin.write(
                descriptor,
                baseAddress.advanced(by: written),
                rawBuffer.count - written
            )
            if result < 0 {
                if errno == EINTR { continue }
                throw RunnerFailure("virtio socket write failed")
            }
            if result == 0 {
                throw RunnerFailure("virtio socket closed during write")
            }
            written += result
        }
    }
}

private func readExact(
    descriptor: Int32,
    count: Int,
    deadline: MonotonicDeadline
) throws -> Data {
    var result = Data(count: count)
    try result.withUnsafeMutableBytes { rawBuffer in
        guard let baseAddress = rawBuffer.baseAddress else {
            return
        }
        var received = 0
        while received < count {
            try waitForDescriptor(descriptor, events: Int16(POLLIN), deadline: deadline)
            let amount = Darwin.read(
                descriptor,
                baseAddress.advanced(by: received),
                count - received
            )
            if amount < 0 {
                if errno == EINTR { continue }
                throw RunnerFailure("virtio socket read failed")
            }
            if amount == 0 {
                throw RunnerFailure("virtio socket closed during read")
            }
            received += amount
        }
    }
    return result
}

private func frame(_ payload: Data) -> Data {
    var length = UInt64(payload.count).bigEndian
    var result = Data(bytes: &length, count: MemoryLayout<UInt64>.size)
    result.append(payload)
    return result
}

private func receiveFrame(
    descriptor: Int32,
    maximumBytes: Int,
    deadline: MonotonicDeadline
) throws -> Data {
    let header = try readExact(
        descriptor: descriptor,
        count: MemoryLayout<UInt64>.size,
        deadline: deadline
    )
    let length = header.withUnsafeBytes { rawBuffer -> UInt64 in
        rawBuffer.loadUnaligned(as: UInt64.self).bigEndian
    }
    guard length <= UInt64(maximumBytes), length <= UInt64(Int.max) else {
        throw RunnerFailure("guest response exceeds its byte cap")
    }
    return try readExact(descriptor: descriptor, count: Int(length), deadline: deadline)
}

private func atomicWriteNew(path: String, payload: Data) throws {
    let directory = URL(fileURLWithPath: path).deletingLastPathComponent()
    let temporary = directory.appendingPathComponent(".proofgraph-response-\(UUID().uuidString)")
    let descriptor = open(
        temporary.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
        S_IRUSR | S_IWUSR
    )
    guard descriptor >= 0 else {
        throw RunnerFailure("cannot create temporary response")
    }
    var installed = false
    defer {
        close(descriptor)
        if !installed {
            unlink(temporary.path)
        }
    }
    try writeAll(descriptor: descriptor, data: payload)
    guard fsync(descriptor) == 0 else {
        throw RunnerFailure("cannot flush response")
    }
    guard link(temporary.path, path) == 0 else {
        throw RunnerFailure("response destination already exists or is unavailable")
    }
    installed = true
    unlink(temporary.path)
}

@available(macOS 13.0, *)
private final class VirtualMachineSession: NSObject, VZVirtualMachineDelegate {
    let queue = DispatchQueue(label: "proofgraph.verifier-vm")
    private var virtualMachine: VZVirtualMachine?
    private var startPending = false
    private var startResult: Result<Void, Error>?
    private var guestStopObserved = false
    private var stoppedWithError: Error?

    func install(_ machine: VZVirtualMachine) {
        dispatchPrecondition(condition: .onQueue(queue))
        precondition(virtualMachine == nil && !startPending && startResult == nil)
        virtualMachine = machine
        startPending = true
    }

    func completeStart(_ result: Result<Void, Error>) {
        dispatchPrecondition(condition: .onQueue(queue))
        precondition(startPending && startResult == nil)
        startPending = false
        startResult = result
    }

    func completedStartResult() -> Result<Void, Error>? {
        queue.sync { startResult }
    }

    func machine() -> VZVirtualMachine? {
        queue.sync { virtualMachine }
    }

    func observation(
        for machine: VZVirtualMachine
    ) -> (VZVirtualMachine.State, Bool, Bool) {
        queue.sync { (machine.state, machine.canStop, startPending) }
    }

    func stopError() -> Error? {
        queue.sync { stoppedWithError }
    }

    func guestStopped() -> Bool {
        queue.sync { guestStopObserved }
    }

    func releaseMachine() {
        queue.sync { virtualMachine = nil }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        dispatchPrecondition(condition: .onQueue(queue))
        guestStopObserved = true
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        dispatchPrecondition(condition: .onQueue(queue))
        if stoppedWithError == nil {
            stoppedWithError = error
        }
    }
}

@available(macOS 13.0, *)
private func buildConfiguration(
    manifest: LaunchManifest,
    kernel: FileIdentity,
    ramdisk: FileIdentity,
    rootDisk: FileIdentity
) throws -> VZVirtualMachineConfiguration {
    let configuration = VZVirtualMachineConfiguration()
    configuration.platform = VZGenericPlatformConfiguration()
    configuration.cpuCount = manifest.cpuCount
    configuration.memorySize = manifest.memoryBytes

    let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: kernel.path))
    bootLoader.initialRamdiskURL = URL(fileURLWithPath: ramdisk.path)
    bootLoader.commandLine = manifest.kernelCommandLine
    configuration.bootLoader = bootLoader

    let rootAttachment = try VZDiskImageStorageDeviceAttachment(
        url: URL(fileURLWithPath: rootDisk.path),
        readOnly: true,
        cachingMode: .cached,
        synchronizationMode: .full
    )
    let rootDevice = VZVirtioBlockDeviceConfiguration(attachment: rootAttachment)
    rootDevice.blockDeviceIdentifier = "proofgraph-root"

    let scratchAttachment = try VZDiskImageStorageDeviceAttachment(
        url: URL(fileURLWithPath: manifest.scratchPath),
        readOnly: false,
        cachingMode: .uncached,
        synchronizationMode: .full
    )
    let scratchDevice = VZVirtioBlockDeviceConfiguration(attachment: scratchAttachment)
    scratchDevice.blockDeviceIdentifier = "proofgraph-scratch"
    configuration.storageDevices = [rootDevice, scratchDevice]

    configuration.networkDevices = []
    configuration.directorySharingDevices = []
    configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    try configuration.validate()
    return configuration
}

@available(macOS 13.0, *)
private func startVM(
    session: VirtualMachineSession,
    configuration: VZVirtualMachineConfiguration,
    deadline: MonotonicDeadline
) throws -> VZVirtualMachine {
    let started = DispatchSemaphore(value: 0)
    session.queue.sync {
        let machine = VZVirtualMachine(configuration: configuration, queue: session.queue)
        machine.delegate = session
        session.install(machine)
        machine.start { result in
            session.completeStart(result)
            started.signal()
        }
    }
    guard started.wait(timeout: deadline.dispatchTime) == .success else {
        throw RunnerFailure("verifier VM start timed out")
    }
    guard let startResult = session.completedStartResult() else {
        throw RunnerFailure("verifier VM start completed without a result")
    }
    if case let .failure(startError) = startResult {
        throw startError
    }
    guard let machine = session.machine() else {
        throw RunnerFailure("verifier VM was not constructed")
    }
    let state = session.queue.sync { machine.state }
    guard state == .running else {
        throw RunnerFailure(
            "verifier VM start completed in state \(state.rawValue)"
        )
    }
    return machine
}

@available(macOS 13.0, *)
private func connectGuest(
    session: VirtualMachineSession,
    machine: VZVirtualMachine,
    port: UInt32,
    deadline: MonotonicDeadline
) throws -> VZVirtioSocketConnection {
    guard let socket = session.queue.sync(
        execute: { machine.socketDevices.first as? VZVirtioSocketDevice }
    ) else {
        throw RunnerFailure("verifier VM has no virtio socket device")
    }
    while deadline.remainingSeconds > 0 {
        if let stopError = session.stopError() {
            throw stopError
        }
        if session.guestStopped() {
            throw RunnerFailure("verifier VM stopped before accepting a guest connection")
        }
        let completed = DispatchSemaphore(value: 0)
        let attempt = LateCompletionGate<VZVirtioSocketConnection>()
        session.queue.async {
            socket.connect(toPort: port) { result in
                attempt.complete(result)?.close()
                completed.signal()
            }
        }
        let remaining = deadline.remainingSeconds
        let attemptSeconds = min(2, remaining)
        let attemptMilliseconds = max(1, Int(attemptSeconds * 1000))
        guard completed.wait(
            timeout: .now() + .milliseconds(attemptMilliseconds)
        ) == .success else {
            attempt.abandon()?.close()
            throw RunnerFailure(
                "verifier guest connection attempt did not complete before its deadline"
            )
        }
        let (completedConnection, completedError) = attempt.result()
        if let completedConnection {
            return completedConnection
        }
        // A completed refusal is retryable until the one absolute deadline;
        // an incomplete attempt above is not, because Virtualization.framework
        // exposes no cancellation handle for an outstanding connect.
        let retryDelay = completedError == nil ? 0.1 : 0.25
        Thread.sleep(forTimeInterval: min(retryDelay, deadline.remainingSeconds))
    }
    throw RunnerFailure("verifier guest did not accept the bounded virtio connection")
}

@available(macOS 13.0, *)
private func stopVM(
    _ machine: VZVirtualMachine,
    session: VirtualMachineSession
) throws -> VMTermination {
    // Startup, guest failure, and an operator timeout can race a transient VM
    // state.  Wait only for a bounded transition into a stoppable/stopped
    // state, then require Virtualization.framework to positively acknowledge
    // the destructive stop.  Process exit is not treated as evidence of
    // successful cleanup.
    let deadline = try MonotonicDeadline(seconds: vmCleanupTimeoutSeconds)
    while deadline.remainingSeconds > 0 {
        let observation = session.observation(for: machine)
        if observation.0 == .stopped && !observation.2 {
            return .stopped
        }
        if observation.0 == .error && !observation.2 {
            return .terminalError
        }
        if observation.1 {
            let stopped = DispatchSemaphore(value: 0)
            let attempt = VMStopAttempt()
            session.queue.async {
                machine.stop { error in
                    attempt.complete(error)
                    stopped.signal()
                }
            }
            guard stopped.wait(timeout: deadline.dispatchTime) == .success else {
                throw RunnerFailure("verifier VM stop timed out")
            }
            if let stopError = attempt.error() {
                let state = session.queue.sync { machine.state }
                if state == .stopped {
                    return .stopped
                }
                if state == .error {
                    return .terminalError
                }
                throw stopError
            }
            let finalState = session.queue.sync { machine.state }
            guard finalState == .stopped else {
                throw RunnerFailure(
                    "verifier VM stop completed in state \(finalState.rawValue)"
                )
            }
            return .stopped
        }
        Thread.sleep(forTimeInterval: 0.05)
    }
    let finalState = session.queue.sync { machine.state }
    throw RunnerFailure(
        "verifier VM cleanup timed out in state \(finalState.rawValue)"
    )
}

@available(macOS 13.0, *)
private func executeVM(
    manifest: LaunchManifest,
    request: Data,
    kernel: FileIdentity,
    ramdisk: FileIdentity,
    rootDisk: FileIdentity,
    startupDeadline: MonotonicDeadline
) throws -> Data {
    let configuration = try buildConfiguration(
        manifest: manifest,
        kernel: kernel,
        ramdisk: ramdisk,
        rootDisk: rootDisk
    )
    try requireStable(kernel)
    try requireStable(ramdisk)
    try requireStable(rootDisk)

    let session = VirtualMachineSession()
    defer { session.releaseMachine() }
    let machine: VZVirtualMachine
    do {
        machine = try startVM(
            session: session,
            configuration: configuration,
            deadline: startupDeadline
        )
    } catch {
        let startupError = error
        if let incompleteMachine = session.machine() {
            do {
                _ = try stopVM(incompleteMachine, session: session)
            } catch {
                throw RunnerFailure(
                    "verifier VM cleanup failed after startup failure: \(error)"
                )
            }
        }
        throw startupError
    }
    var response: Data?
    var executionError: Error?
    do {
        let connection = try connectGuest(
            session: session,
            machine: machine,
            port: manifest.guestPort,
            deadline: startupDeadline
        )
        defer {
            connection.close()
        }
        let responseDuration = manifest.timeoutSeconds.addingReportingOverflow(
            manifest.responseGraceSeconds
        )
        guard !responseDuration.overflow else {
            throw RunnerFailure("guest target and response deadline overflowed")
        }
        // Create this deadline only after cold boot and connect complete. The
        // guest target receives exactly timeoutSeconds; responseGraceSeconds
        // covers bounded request/response transport and guest serialization.
        let responseDeadline = try MonotonicDeadline(
            seconds: responseDuration.partialValue
        )
        try writeAll(
            descriptor: connection.fileDescriptor,
            data: frame(request),
            deadline: responseDeadline
        )
        response = try receiveFrame(
            descriptor: connection.fileDescriptor,
            maximumBytes: manifest.maximumResponseBytes,
            deadline: responseDeadline
        )
        if let stopError = session.stopError() {
            throw stopError
        }
        try requireStable(kernel)
        try requireStable(ramdisk)
        try requireStable(rootDisk)
    } catch {
        executionError = error
    }
    let termination: VMTermination
    do {
        termination = try stopVM(machine, session: session)
    } catch {
        throw RunnerFailure("verifier VM cleanup failed: \(error)")
    }
    if let stopError = session.stopError() {
        throw stopError
    }
    if case .terminalError = termination {
        throw RunnerFailure("verifier VM terminated in an error state")
    }
    if let executionError {
        throw executionError
    }
    guard let response else {
        throw RunnerFailure("verifier VM completed without a response")
    }
    return response
}

@available(macOS 13.0, *)
private func run(manifestPath: String) throws {
    guard VZVirtualMachine.isSupported else {
        throw RunnerFailure("Virtualization.framework is unavailable on this Mac")
    }
    let manifest = try loadManifest(path: manifestPath)
    try validateManifest(manifest)
    let request = try requireRegularRequest(path: manifest.requestPath)
    let kernel = try boundFileIdentity(manifest.kernel)
    let ramdisk = try boundFileIdentity(manifest.initialRamdisk)
    let rootDisk = try boundFileIdentity(manifest.rootDisk)
    let startupDeadline = try MonotonicDeadline(
        seconds: manifest.startupTimeoutSeconds
    )
    try createScratch(path: manifest.scratchPath, size: manifest.scratchBytes)

    let outcome: Result<Data, Error>
    do {
        outcome = .success(
            try executeVM(
                manifest: manifest,
                request: request,
                kernel: kernel,
                ramdisk: ramdisk,
                rootDisk: rootDisk,
                startupDeadline: startupDeadline
            )
        )
    } catch {
        outcome = .failure(error)
    }
    // Scratch removal is part of the baseline lifecycle boundary. It is
    // completed and positively checked before either response publication or
    // an ordinary operation error is reported; a cleanup failure wins.
    try removeScratch(path: manifest.scratchPath)
    let response = try outcome.get()
    try atomicWriteNew(path: manifest.responsePath, payload: response)
    let digest = "sha256:" + SHA256.hash(data: response).map {
        String(format: "%02x", $0)
    }.joined()
    print("{\"profile\":\"\(runnerProfile)\",\"response_digest\":\"\(digest)\"}")
}

private func main() throws {
    guard #available(macOS 13.0, *) else {
        throw RunnerFailure("the verifier VM runner requires macOS 13 or newer")
    }
    let arguments = ProcessInfo.processInfo.arguments
    guard arguments.count == 3, arguments[1] == "run" else {
        throw RunnerFailure("usage: proofgraph-verifier-vm run MANIFEST.json")
    }
    try run(manifestPath: arguments[2])
}

do {
    try main()
} catch {
    FileHandle.standardError.write(Data("proofgraph-verifier-vm: \(error)\n".utf8))
    exit(1)
}
