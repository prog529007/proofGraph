import Darwin
import Foundation
// Virtualization.framework objects are confined to the runner's VM queue.
// This helper constructs configuration before the VM exists and does not move
// the objects across concurrency domains.
import Virtualization

public enum DiscardingVirtioConsoleError: Error, Equatable, CustomStringConvertible {
    case cannotOpenInput(Int32)
    case cannotOpenOutput(Int32)

    public var description: String {
        switch self {
        case let .cannotOpenInput(code):
            return "cannot open /dev/null for virtio-console input: errno \(code)"
        case let .cannotOpenOutput(code):
            return "cannot open /dev/null for virtio-console output: errno \(code)"
        }
    }
}

@available(macOS 13.0, *)
public func configureDiscardingVirtioConsole(
    on configuration: VZVirtualMachineConfiguration
) throws {
    let inputDescriptor = open(
        "/dev/null",
        O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW
    )
    guard inputDescriptor >= 0 else {
        throw DiscardingVirtioConsoleError.cannotOpenInput(errno)
    }

    let outputDescriptor = open(
        "/dev/null",
        O_WRONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW
    )
    guard outputDescriptor >= 0 else {
        let failure = errno
        close(inputDescriptor)
        throw DiscardingVirtioConsoleError.cannotOpenOutput(failure)
    }

    let input = FileHandle(
        fileDescriptor: inputDescriptor,
        closeOnDealloc: true
    )
    let output = FileHandle(
        fileDescriptor: outputDescriptor,
        closeOnDealloc: true
    )
    let attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: input,
        fileHandleForWriting: output
    )
    let console = VZVirtioConsoleDeviceSerialPortConfiguration()
    console.attachment = attachment
    configuration.serialPorts = [console]
}
