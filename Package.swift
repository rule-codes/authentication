// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "authentication",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "Authentication", targets: ["Authentication"]),
        .library(name: "Authentication OAuth", targets: ["Authentication OAuth"]),
    ],
    traits: [
        .trait(
            name: "OAuth",
            description: "Authentication OAuth: the OAuth 2.0 sign-in providers GitHub, Google and X as values"
        )
    ],
    dependencies: [
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-6238",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-4648",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-3986",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/nist-fips-180-4",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/time",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/byte",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ascii",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-6749",
            branch: "main"
        ),
        .package(url: "https://github.com/rule-codes/email", branch: "main"),
        .package(url: "https://github.com/rule-codes/cardinal", branch: "main"),
    ],
    targets: [
        .target(
            name: "Authentication",
            dependencies: [
                .product(name: "IETF RFC 6238", package: "ietf-rfc-6238"),
                .product(name: "IETF RFC 4648", package: "ietf-rfc-4648"),
                .product(name: "IETF RFC 3986", package: "ietf-rfc-3986"),
                .product(name: "FIPS 180-4", package: "nist-fips-180-4"),
                .product(name: "Time", package: "time"),
                .product(name: "Byte", package: "byte"),
                .product(name: "ASCII", package: "ascii"),
                .product(name: "Cardinal", package: "cardinal"),
            ]
        ),
        .target(
            name: "Authentication OAuth",
            dependencies: [
                .target(name: "Authentication"),
                .product(name: "IETF RFC 6749", package: "ietf-rfc-6749"),
                .product(name: "Email", package: "email"),
                .product(name: "Byte", package: "byte"),
            ]
        ),
        .testTarget(
            name: "Authentication Tests",
            dependencies: [
                .target(name: "Authentication")
            ]
        ),
        .testTarget(
            name: "Authentication OAuth Tests",
            dependencies: [
                .target(name: "Authentication OAuth")
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
