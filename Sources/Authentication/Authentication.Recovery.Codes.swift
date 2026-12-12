internal import ASCII
internal import Byte
internal import IETF_RFC_4648

extension Authentication.Recovery {

    public struct Codes: Sendable, Hashable {

        public let digests: [Authentication.Digest]

        public init(digests: [Authentication.Digest]) {
            self.digests = digests
        }
    }
}

extension Authentication.Recovery.Codes {

    public static let count = 10

    public static func generate(
        using generator: inout some RandomNumberGenerator
    ) -> (codes: [String], stored: Self) {
        var codes: [String] = []
        for _ in 0..<count {
            var bytes: [UInt8] = []
            for _ in 0..<10 {
                bytes.append(UInt8.random(in: 0...255, using: &generator))
            }
            let letters = IETF.RFC.`4648`.Base32.encode(bytes.map(Byte.init(_:)), padding: .omitted)
            let text = String(decoding: letters.map(\.underlying), as: UTF8.self).lowercased()
            let groups = stride(from: 0, to: 16, by: 4).map { start in
                String(text.dropFirst(start).prefix(4))
            }
            codes.append(groups.joined(separator: "-"))
        }
        return (codes, Self(digests: codes.map { Authentication.Digest(of: normalized($0).utf8.span.bytes) }))
    }

    public static func normalized(_ input: String) -> String {
        var result = ""
        for character in input {
            for lower in character.lowercased() {
                switch lower {
                case " ", "-": continue
                case "0": result.append("o")
                case "1": result.append("l")
                default: result.append(lower)
                }
            }
        }
        return result
    }

    public var remaining: Int { digests.count }

    public func redeem(_ input: String) -> Self? {
        let candidate = Self.normalized(input)
        var matched: Int? = nil
        for (index, digest) in digests.enumerated() where digest.matches(candidate.utf8.span.bytes) && matched == nil {
            matched = index
        }
        guard let matched else { return nil }
        var left = digests
        left.remove(at: matched)
        return Self(digests: left)
    }
}
