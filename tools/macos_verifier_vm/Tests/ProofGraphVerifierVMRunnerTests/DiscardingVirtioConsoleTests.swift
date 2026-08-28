import Darwin
import Foundation
@testable import ProofGraphVerifierVMConfiguration
import Virtualization
import XCTest

final class DiscardingVirtioConsoleTests: XCTestCase {
    @available(macOS 13.0, *)
    func testInstallsExactlyOneVirtioConsoleBackedByNullDevices() throws {
        let configuration = VZVirtualMachineConfiguration()

        try configureDiscardingVirtioConsole(on: configuration)

        XCTAssertEqual(configuration.serialPorts.count, 1)
        let console = try XCTUnwrap(
            configuration.serialPorts.first
                as? VZVirtioConsoleDeviceSerialPortConfiguration
        )
        let attachment = try XCTUnwrap(
            console.attachment as? VZFileHandleSerialPortAttachment
        )
        let input = try XCTUnwrap(attachment.fileHandleForReading)
        let output = try XCTUnwrap(attachment.fileHandleForWriting)

        try requireNullDevice(
            descriptor: input.fileDescriptor,
            expectedAccessMode: O_RDONLY
        )
        try requireNullDevice(
            descriptor: output.fileDescriptor,
            expectedAccessMode: O_WRONLY
        )
    }

    @available(macOS 13.0, *)
    func testConsoleInputIsImmediateEOFAndOutputIsDiscarded() throws {
        let configuration = VZVirtualMachineConfiguration()
        try configureDiscardingVirtioConsole(on: configuration)
        let console = try XCTUnwrap(
            configuration.serialPorts.first
                as? VZVirtioConsoleDeviceSerialPortConfiguration
        )
        let attachment = try XCTUnwrap(
            console.attachment as? VZFileHandleSerialPortAttachment
        )
        let input = try XCTUnwrap(attachment.fileHandleForReading)
        let output = try XCTUnwrap(attachment.fileHandleForWriting)

        var byte: UInt8 = 0x50
        XCTAssertEqual(Darwin.read(input.fileDescriptor, &byte, 1), 0)
        XCTAssertEqual(Darwin.write(output.fileDescriptor, &byte, 1), 1)
    }

    private func requireNullDevice(
        descriptor: Int32,
        expectedAccessMode: Int32,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        var expected = stat()
        XCTAssertEqual(
            lstat("/dev/null", &expected),
            0,
            file: file,
            line: line
        )
        var observed = stat()
        XCTAssertEqual(
            fstat(descriptor, &observed),
            0,
            file: file,
            line: line
        )
        XCTAssertEqual(
            observed.st_rdev,
            expected.st_rdev,
            file: file,
            line: line
        )
        XCTAssertEqual(
            observed.st_mode & S_IFMT,
            S_IFCHR,
            file: file,
            line: line
        )

        let statusFlags = fcntl(descriptor, F_GETFL)
        XCTAssertGreaterThanOrEqual(statusFlags, 0, file: file, line: line)
        XCTAssertEqual(
            statusFlags & O_ACCMODE,
            expectedAccessMode,
            file: file,
            line: line
        )
        XCTAssertNotEqual(
            statusFlags & O_NONBLOCK,
            0,
            file: file,
            line: line
        )

        let descriptorFlags = fcntl(descriptor, F_GETFD)
        XCTAssertGreaterThanOrEqual(descriptorFlags, 0, file: file, line: line)
        XCTAssertNotEqual(
            descriptorFlags & FD_CLOEXEC,
            0,
            file: file,
            line: line
        )
    }
}
