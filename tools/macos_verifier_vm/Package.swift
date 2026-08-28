// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ProofGraphVerifierVMRunner",
    platforms: [.macOS(.v13)],
    products: [
        .executable(
            name: "proofgraph-verifier-vm",
            targets: ["ProofGraphVerifierVMRunner"]
        )
    ],
    targets: [
        .target(name: "ProofGraphVerifierVMLifecycle"),
        .target(name: "ProofGraphVerifierVMFileIntegrity"),
        .executableTarget(
            name: "ProofGraphVerifierVMRunner",
            dependencies: [
                "ProofGraphVerifierVMFileIntegrity",
                "ProofGraphVerifierVMLifecycle",
            ]
        ),
        .testTarget(
            name: "ProofGraphVerifierVMRunnerTests",
            dependencies: [
                "ProofGraphVerifierVMFileIntegrity",
                "ProofGraphVerifierVMLifecycle",
            ]
        )
    ]
)
