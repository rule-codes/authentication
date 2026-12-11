extension Authentication {

    public struct Challenge: Sendable, Hashable {

        public let digest: Digest

        public let expiry: Time.Instant

        public init(digest: Digest, expiry: Time.Instant) {
            self.digest = digest
            self.expiry = expiry
        }
    }
}

extension Authentication.Challenge {

    public static let lifetime: Int64 = 300

    public static func issue(
        at now: Time.Instant,
        using generator: inout some RandomNumberGenerator
    ) -> (token: Authentication.Token, challenge: Authentication.Challenge) {
        let token = Authentication.Token(using: &generator)
        let expiry = Time.Instant(secondsSinceUnixEpoch: now.seconds + lifetime)
        return (token, Authentication.Challenge(digest: token.digest, expiry: expiry))
    }

    public func check(_ bytes: [UInt8], at now: Time.Instant) throws(Authentication.Error) {
        guard digest.matches(bytes) else { throw .token }
        guard now < expiry else { throw .expired }
    }
}
