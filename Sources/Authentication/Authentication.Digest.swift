internal import Byte
internal import FIPS_180_4

extension Authentication {

    public struct Digest: Sendable, Hashable {

        public let bytes: [UInt8]

        public init(of secret: [UInt8]) {
            self.bytes = NIST.FIPS.`180`.`4`.SHA256.digest(secret.map(Byte.init(_:))).bytes.map(\.underlying)
        }

        public init?(bytes: [UInt8]) {
            guard bytes.count == 32 else { return nil }
            self.bytes = bytes
        }
    }
}

extension Authentication.Digest {

    public func matches(_ secret: [UInt8]) -> Bool {
        let other = Self(of: secret).bytes
        var difference: UInt8 = 0
        for index in bytes.indices {
            difference |= bytes[index] ^ other[index]
        }
        return difference == 0
    }
}
