extension Authentication {

    public struct Reauthentication: Sendable, Hashable {

        public let ways: [Factor]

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

extension Authentication.Reauthentication {

    public func isMet(
        by grant: Authentication.Grant,
        at now: Time.Instant,
        window: Int64 = Authentication.Grant.stepUpWindow
    ) -> Bool {
        let earliest = now.seconds - window
        return grant.proofs.contains { proof in
            proof.instant.seconds >= earliest
                && proof.instant.seconds <= now.seconds
                && (ways.isEmpty || ways.contains(proof.factor))
        }
    }
}
