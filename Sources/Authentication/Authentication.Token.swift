internal import ASCII
internal import Byte
internal import IETF_RFC_4648

extension Authentication {

    public struct Token: Sendable, Hashable {

        public let bytes: [UInt8]

        public init(using generator: inout some RandomNumberGenerator) {
            var bytes: [UInt8] = []
            bytes.reserveCapacity(32)
            for _ in 0..<4 {
                let word = generator.next()
                for shift in stride(from: 0, to: 64, by: 8) {
                    bytes.append(UInt8(truncatingIfNeeded: word >> UInt64(shift)))
                }
            }
            self.bytes = bytes
        }

        public init?(encoded: String) {
            guard !encoded.contains("="),
                let decoded = IETF.RFC.`4648`.Base64.URL.decode(encoded, strictness: .strict),
                decoded.count == 32
            else { return nil }
            self.bytes = decoded.map(\.underlying)
        }
    }
}

extension Authentication.Token {

    public var encoded: String {
        let codes = IETF.RFC.`4648`.Base64.URL.encode(bytes.map(Byte.init(_:)), padding: .omitted)
        return String(decoding: codes.map(\.underlying), as: UTF8.self)
    }

    public var digest: Authentication.Digest { Authentication.Digest(of: bytes) }
}
