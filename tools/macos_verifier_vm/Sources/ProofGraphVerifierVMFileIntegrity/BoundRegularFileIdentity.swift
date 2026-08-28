import CryptoKit
import Darwin
import Foundation

public struct BoundRegularFileIdentity: Equatable, Sendable {
    public let path: String
    public let digest: String
    public let device: UInt64
    public let inode: UInt64
    public let size: UInt64
    public let mode: mode_t
    public let owner: uid_t
    public let group: gid_t
    public let linkCount: UInt64
    public let modificationSeconds: Int64
    public let modificationNanoseconds: Int64
    public let changeSeconds: Int64
    public let changeNanoseconds: Int64
}

public struct BoundRegularFileIntegrityFailure: Error, CustomStringConvertible {
    public let description: String

    init(_ description: String) {
        self.description = description
    }
}

private struct StableFileMetadata: Equatable {
    let device: UInt64
    let inode: UInt64
    let size: UInt64
    let mode: mode_t
    let owner: uid_t
    let group: gid_t
    let linkCount: UInt64
    let modificationSeconds: Int64
    let modificationNanoseconds: Int64
    let changeSeconds: Int64
    let changeNanoseconds: Int64

    init(_ value: stat) throws {
        guard value.st_size >= 0 else {
            throw BoundRegularFileIntegrityFailure("bound file has a negative size")
        }
        device = UInt64(value.st_dev)
        inode = UInt64(value.st_ino)
        size = UInt64(value.st_size)
        mode = value.st_mode
        owner = value.st_uid
        group = value.st_gid
        linkCount = UInt64(value.st_nlink)
        modificationSeconds = Int64(value.st_mtimespec.tv_sec)
        modificationNanoseconds = Int64(value.st_mtimespec.tv_nsec)
        changeSeconds = Int64(value.st_ctimespec.tv_sec)
        changeNanoseconds = Int64(value.st_ctimespec.tv_nsec)
    }
}

private func requireCanonicalDigest(_ digest: String) throws {
    let prefix = "sha256:"
    let hexadecimal = digest.dropFirst(prefix.count)
    guard digest.hasPrefix(prefix),
          hexadecimal.count == 64,
          hexadecimal.allSatisfy({ character in
              ("0"..."9").contains(character) || ("a"..."f").contains(character)
          }) else {
        throw BoundRegularFileIntegrityFailure("bound file digest is malformed")
    }
}

private func readDigest(
    descriptor: Int32,
    maximumBytes: UInt64
) throws -> (String, UInt64) {
    var hasher = SHA256()
    var total: UInt64 = 0
    var buffer = [UInt8](repeating: 0, count: 1024 * 1024)
    while true {
        let amount = buffer.withUnsafeMutableBytes { rawBuffer in
            Darwin.read(descriptor, rawBuffer.baseAddress, rawBuffer.count)
        }
        if amount < 0 {
            if errno == EINTR {
                continue
            }
            throw BoundRegularFileIntegrityFailure("cannot read bound file")
        }
        if amount == 0 {
            break
        }
        let count = UInt64(amount)
        let added = total.addingReportingOverflow(count)
        guard !added.overflow, added.partialValue <= maximumBytes else {
            throw BoundRegularFileIntegrityFailure(
                "bound file exceeds its identity byte cap"
            )
        }
        total = added.partialValue
        hasher.update(data: Data(buffer[0..<Int(amount)]))
    }
    let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    return ("sha256:" + digest, total)
}

public func captureBoundRegularFileIdentity(
    path: String,
    expectedDigest: String,
    maximumBytes: UInt64
) throws -> BoundRegularFileIdentity {
    try _captureBoundRegularFileIdentity(
        path: path,
        expectedDigest: expectedDigest,
        maximumBytes: maximumBytes,
        afterDescriptorOpened: {}
    )
}

// Internal deterministic interposition exists only for @testable race tests;
// the executable exposes no environment switch or command-line fault hook.
func _captureBoundRegularFileIdentity(
    path: String,
    expectedDigest: String,
    maximumBytes: UInt64,
    afterDescriptorOpened: () throws -> Void
) throws -> BoundRegularFileIdentity {
    guard path.hasPrefix("/"),
          !path.contains("\0"),
          path.canBeConverted(to: .ascii) else {
        throw BoundRegularFileIntegrityFailure(
            "bound file path must be absolute ASCII and NUL-free"
        )
    }
    try requireCanonicalDigest(expectedDigest)
    guard maximumBytes > 0 else {
        throw BoundRegularFileIntegrityFailure(
            "bound file identity byte cap must be positive"
        )
    }

    let descriptor = Darwin.open(
        path,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
    )
    guard descriptor >= 0 else {
        throw BoundRegularFileIntegrityFailure("cannot open bound file safely")
    }
    var descriptorNeedsClose = true
    defer {
        if descriptorNeedsClose {
            _ = Darwin.close(descriptor)
        }
    }

    var beforeValue = stat()
    guard fstat(descriptor, &beforeValue) == 0 else {
        throw BoundRegularFileIntegrityFailure("cannot stat opened bound file")
    }
    let before = try StableFileMetadata(beforeValue)
    guard (before.mode & S_IFMT) == S_IFREG else {
        throw BoundRegularFileIntegrityFailure("bound file must be a regular file")
    }
    guard before.owner == 0 || before.owner == geteuid() else {
        throw BoundRegularFileIntegrityFailure("bound file has an untrusted owner")
    }
    guard before.mode & (S_IWGRP | S_IWOTH) == 0 else {
        throw BoundRegularFileIntegrityFailure(
            "bound file must not be group/world writable"
        )
    }
    guard before.linkCount == 1 else {
        throw BoundRegularFileIntegrityFailure(
            "bound file must have exactly one filesystem link"
        )
    }
    guard before.size <= maximumBytes else {
        throw BoundRegularFileIntegrityFailure(
            "bound file exceeds its identity byte cap"
        )
    }

    try afterDescriptorOpened()
    let (digest, bytesRead) = try readDigest(
        descriptor: descriptor,
        maximumBytes: maximumBytes
    )
    var afterValue = stat()
    guard fstat(descriptor, &afterValue) == 0 else {
        throw BoundRegularFileIntegrityFailure("cannot restat opened bound file")
    }
    let after = try StableFileMetadata(afterValue)
    guard before == after, bytesRead == after.size else {
        throw BoundRegularFileIntegrityFailure("bound file changed while being hashed")
    }
    guard digest == expectedDigest else {
        throw BoundRegularFileIntegrityFailure(
            "bound file differs from its declared digest"
        )
    }

    var namedValue = stat()
    guard lstat(path, &namedValue) == 0 else {
        throw BoundRegularFileIntegrityFailure(
            "bound file pathname disappeared while being hashed"
        )
    }
    let named = try StableFileMetadata(namedValue)
    guard named == after else {
        throw BoundRegularFileIntegrityFailure(
            "bound file pathname identity changed while being hashed"
        )
    }

    let closeStatus = Darwin.close(descriptor)
    descriptorNeedsClose = false
    guard closeStatus == 0 else {
        throw BoundRegularFileIntegrityFailure(
            "bound file descriptor could not be closed"
        )
    }
    return BoundRegularFileIdentity(
        path: path,
        digest: digest,
        device: after.device,
        inode: after.inode,
        size: after.size,
        mode: after.mode,
        owner: after.owner,
        group: after.group,
        linkCount: after.linkCount,
        modificationSeconds: after.modificationSeconds,
        modificationNanoseconds: after.modificationNanoseconds,
        changeSeconds: after.changeSeconds,
        changeNanoseconds: after.changeNanoseconds
    )
}
