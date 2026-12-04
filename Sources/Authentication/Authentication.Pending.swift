extension Authentication {

    /// A sign-in that passed its first factor and waits for a second: never a session itself.
    ///
    /// The client holds the pending token and a browser token (in a cookie); the server stores this value, which
    /// holds only their digests. It lasts five minutes and allows five attempts.
    public struct Pending: Sendable, Hashable {

        /// The digest of the pending token.
        public let digest: Digest

        /// The digest of the browser token it is tied to.
        public let binding: Digest

        /// The first factor.
        public let first: Proof

        /// When it stops being accepted.
        public let expiry: Time.Instant

        /// Attempts at a second factor still allowed.
        public private(set) var remaining: Cardinal

        /// A pending sign-in read back from storage.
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

    /// Five minutes.
    public static let lifetime: Int64 = 300

    /// Five attempts.
    public static let attempts: Cardinal = 5

    /// A new pending sign-in after `first`, tied to the browser that holds `browser`, and the token to hand
    /// that browser.
    public static func begin(
        after first: Authentication.Proof,
        browser: Authentication.Token,
        using generator: inout some RandomNumberGenerator
    ) -> (token: Authentication.Token, pending: Authentication.Pending) {
        let token = Authentication.Token(using: &generator)
        let expiry = Time.Instant(secondsSinceUnixEpoch: first.instant.secondsSinceUnixEpoch + lifetime)
        let pending = Authentication.Pending(
            digest: token.digest,
            binding: browser.digest,
            first: first,
            expiry: expiry,
            remaining: attempts
        )
        return (token, pending)
    }

    /// Whether `token`, presented by the browser holding `browser`, may attempt a second factor at `now`.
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

    /// The pending sign-in after a second factor that did not verify.
    public mutating func fail() {
        remaining = remaining.subtract.saturating(.one)
    }

    /// The grant of a session, once `second` has verified.
    public func complete(with second: Authentication.Proof) throws(Authentication.Error) -> Authentication.Grant {
        guard second.factor.isSecond else { throw .factor(second.factor) }
        return Authentication.Grant(proofs: [first, second])
    }
}

extension Authentication.Pending {

    @available(
        *,
        deprecated,
        message: "rewrite: Pending.init(digest: $0, binding: $1, first: $2, expiry: $3, remaining: Cardinal(UInt(clamping: $4)))"
    )
    public init(
        digest: Authentication.Digest,
        binding: Authentication.Digest,
        first: Authentication.Proof,
        expiry: Time.Instant,
        attemptsLeft: Int
    ) {
        self.init(
            digest: digest,
            binding: binding,
            first: first,
            expiry: expiry,
            remaining: Cardinal(UInt(clamping: attemptsLeft))
        )
    }

    @available(
        *,
        deprecated,
        message: "attemptsLeft is remaining, a Cardinal; where an Int is needed, convert it with Int(clamping:)"
    )
    public var attemptsLeft: Int { Int(clamping: remaining) }
}
