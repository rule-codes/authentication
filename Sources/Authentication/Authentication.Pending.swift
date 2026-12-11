extension Authentication {

    public struct Pending: Sendable, Hashable {

        public let digest: Digest

        public let binding: Digest

        public let first: Proof

        public let expiry: Time.Instant

        public private(set) var remaining: Cardinal

        public init(digest: Digest, binding: Digest, first: Proof, expiry: Time.Instant, remaining: Cardinal) {
            self.digest = digest
            self.binding = binding
            self.first = first
            self.expiry = expiry
            self.remaining = remaining
        }
    }
}

extension Authentication.Pending {

    public static let lifetime: Int64 = 300

    public static let attempts: Cardinal = 5

    public static func begin(
        after first: Authentication.Proof,
        browser: Authentication.Token,
        using generator: inout some RandomNumberGenerator
    ) -> (token: Authentication.Token, pending: Authentication.Pending) {
        let token = Authentication.Token(using: &generator)
        let expiry = Time.Instant(secondsSinceUnixEpoch: first.instant.seconds + lifetime)
        let pending = Authentication.Pending(
            digest: token.digest,
            binding: browser.digest,
            first: first,
            expiry: expiry,
            remaining: attempts
        )
        return (token, pending)
    }

    public func check(
        token: Authentication.Token,
        browser: Authentication.Token,
        at now: Time.Instant
    ) throws(Authentication.Error) {
        guard digest.matches(token.bytes) else { throw .token }
        guard binding.matches(browser.bytes) else { throw .binding }
        guard now < expiry else { throw .expired }
        guard remaining > .zero else { throw .exhausted }
    }

    public mutating func fail() {
        remaining = remaining.subtract.saturating(.one)
    }

    public func complete(with second: Authentication.Proof) throws(Authentication.Error) -> Authentication.Grant {
        guard second.factor.isSecond else { throw .factor(second.factor) }
        return Authentication.Grant(proofs: [first, second])
    }
}

extension Authentication.Pending {

    @available(
        *,
        deprecated,
        message: "attemptsLeft is remaining, a Cardinal; where an Int is needed, convert it with Int(clamping:)"
    )
    public var attemptsLeft: Int { Int(clamping: remaining) }
}
