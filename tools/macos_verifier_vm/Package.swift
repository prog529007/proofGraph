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
        .target(name: "ProofGraphVerifierVMConfiguration"),
        .target(name: "ProofGraphVerifierVMLifecycle"),
        .target(name: "ProofGraphVerifierVMFileIntegrity"),
        .executableTarget(
            name: "ProofGraphVerifierVMRunner",
            dependencies: [
                "ProofGraphVerifierVMConfiguration",
                "ProofGraphVerifierVMFileIntegrity",
                "ProofGraphVerifierVMLifecycle",
            ]
        ),
        .testTarget(
            name: "ProofGraphVerifierVMRunnerTests",
            dependencies: [
                "ProofGraphVerifierVMConfiguration",
                "ProofGraphVerifierVMFileIntegrity",
                "ProofGraphVerifierVMLifecycle",
            ]
        )
    ]
)
