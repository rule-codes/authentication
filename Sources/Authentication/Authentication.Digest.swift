internal import Byte
internal import FIPS_180_4

extension Authentication {

    public struct Digest: Sendable, Hashable {

        public let bytes: [UInt8]

        public init(of secret: [UInt8]) {
            self.init(of: secret.span.bytes)
        }

        init(of secret: borrowing RawSpan) {
            let digest = NIST.FIPS.`180`.`4`.SHA256.digest(secret).span
            var bytes: [UInt8] = []
            bytes.reserveCapacity(digest.count)
            for index in digest.indices { bytes.append(digest[index].underlying) }
            self.bytes = bytes
        }

        public init?(bytes: [UInt8]) {
            guard bytes.count == 32 else { return nil }
            self.bytes = bytes
        }
    }
}

extension Authentication.Digest {

    public func matches(_ secret: [UInt8]) -> Bool {
        matches(secret.span.bytes)
    }

    func matches(_ secret: borrowing RawSpan) -> Bool {
        let digest = NIST.FIPS.`180`.`4`.SHA256.digest(secret)
        let other = digest.span
        guard other.count == bytes.count else { return false }
        var difference: UInt8 = 0
        for index in bytes.indices {
            difference |= bytes[index] ^ other[index].underlying
        }
        return difference == 0
    }
}
