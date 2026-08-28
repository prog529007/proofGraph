import CryptoKit
import Darwin
import Foundation
@testable import ProofGraphVerifierVMFileIntegrity
import XCTest

final class BoundRegularFileIdentityTests: XCTestCase {
    private func digest(_ payload: Data) -> String {
        "sha256:" + SHA256.hash(data: payload).map {
            String(format: "%02x", $0)
        }.joined()
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
            "proofgraph-vm-file-integrity-\(UUID().uuidString)",
            isDirectory: true
        )
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
        }
        return directory
    }

    private func write(_ payload: Data, to path: URL) throws {
        try payload.write(to: path, options: .withoutOverwriting)
        guard chmod(path.path, S_IRUSR) == 0 else {
            throw CocoaError(.fileWriteNoPermission)
        }
    }

    func testCapturesOneExactDescriptorAndNamedIdentity() throws {
        let directory = try temporaryDirectory()
        let path = directory.appendingPathComponent("artifact")
        let payload = Data("bound-artifact".utf8)
        try write(payload, to: path)

        let identity = try captureBoundRegularFileIdentity(
            path: path.path,
            expectedDigest: digest(payload),
            maximumBytes: 1024
        )
        XCTAssertEqual(identity.path, path.path)
        XCTAssertEqual(identity.digest, digest(payload))
        XCTAssertEqual(identity.size, UInt64(payload.count))
        XCTAssertEqual(identity.linkCount, 1)
        XCTAssertEqual(identity.mode & S_IFMT, S_IFREG)
    }

    func testRejectsSymlinkAndHardlinkAliases() throws {
        let directory = try temporaryDirectory()
        let path = directory.appendingPathComponent("artifact")
        let symlink = directory.appendingPathComponent("artifact-symlink")
        let hardlink = directory.appendingPathComponent("artifact-hardlink")
        let payload = Data("bound-artifact".utf8)
        try write(payload, to: path)
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: path)
        XCTAssertThrowsError(
            try captureBoundRegularFileIdentity(
                path: symlink.path,
                expectedDigest: digest(payload),
                maximumBytes: 1024
            )
        )

        try FileManager.default.linkItem(at: path, to: hardlink)
        XCTAssertThrowsError(
            try captureBoundRegularFileIdentity(
                path: path.path,
                expectedDigest: digest(payload),
                maximumBytes: 1024
            )
        )
    }

    func testRejectsRenameAndSubstitutionAfterDescriptorOpen() throws {
        let directory = try temporaryDirectory()
        let path = directory.appendingPathComponent("artifact")
        let displaced = directory.appendingPathComponent("artifact-displaced")
        let payload = Data("bound-artifact".utf8)
        let substitute = Data("substitution".utf8)
        try write(payload, to: path)

        XCTAssertThrowsError(
            try _captureBoundRegularFileIdentity(
                path: path.path,
                expectedDigest: digest(payload),
                maximumBytes: 1024,
                afterDescriptorOpened: {
                    try FileManager.default.moveItem(at: path, to: displaced)
                    try self.write(substitute, to: path)
                }
            )
        )
        XCTAssertEqual(try Data(contentsOf: path), substitute)
        XCTAssertEqual(try Data(contentsOf: displaced), payload)
    }

    func testRejectsUnlinkAfterDescriptorOpen() throws {
        let directory = try temporaryDirectory()
        let path = directory.appendingPathComponent("artifact")
        let payload = Data("bound-artifact".utf8)
        try write(payload, to: path)

        XCTAssertThrowsError(
            try _captureBoundRegularFileIdentity(
                path: path.path,
                expectedDigest: digest(payload),
                maximumBytes: 1024,
                afterDescriptorOpened: {
                    try FileManager.default.removeItem(at: path)
                }
            )
        )
        XCTAssertFalse(FileManager.default.fileExists(atPath: path.path))
    }
}
