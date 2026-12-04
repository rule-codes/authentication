extension Authentication {

    /// What a sensitive action asks of a session before it goes ahead (a step-up): a fresh proof by one of `ways`.
    public struct Reauthentication: Sendable, Hashable {

        /// The factors that may give the fresh proof; empty when any factor may.
        public let ways: [Factor]

        /// The ways for an account that holds `held`, under `passkey`.
        public init(holding held: Set<Factor>, passkey policy: Passkey.Policy) {
            if policy == .required && held.contains(.passkey) {
                ways = [.passkey]
                return
            }
            var ways: [Factor] = []
            if held.contains(.passkey) {
                ways.append(.passkey)
            } else if held.contains(.authenticatorApp) {
                ways.append(.authenticatorApp)
            }
            if held.contains(.recoveryCode) { ways.append(.recoveryCode) }
            self.ways = ways
        }
    }
}

extension Authentication {
    @available(*, deprecated, renamed: "Authentication.Reauthentication")
    public typealias StepUp = Authentication.Reauthentication
}

extension Authentication.Reauthentication {

    /// Whether `grant` holds a proof by one of `ways` within `window` seconds before `now`.
    public func isMet(
        by grant: Authentication.Grant,
        at now: Time.Instant,
        window: Int64 = Authentication.Grant.stepUpWindow
    ) -> Bool {
        let earliest = now.secondsSinceUnixEpoch - window
        return grant.proofs.contains { proof in
            proof.instant.secondsSinceUnixEpoch >= earliest
                && proof.instant.secondsSinceUnixEpoch <= now.secondsSinceUnixEpoch
                && (ways.isEmpty || ways.contains(proof.factor))
        }
    }
}

extension Authentication.Reauthentication {

    @available(*, deprecated, message: "rewrite: Reauthentication.init(holding: $0, passkey: $1 ? .required : .accepted)")
    public init(holding held: Set<Authentication.Factor>, passkeyOnly: Bool) {
        self.init(holding: held, passkey: passkeyOnly ? .required : .accepted)
    }
}
