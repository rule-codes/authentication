extension Authentication {

    public struct Grant: Sendable, Hashable {

        public private(set) var proofs: [Proof]

        public init(proofs: [Proof]) {
            self.proofs = proofs
        }
    }
}

extension Authentication.Grant {

    public static let stepUpWindow: Int64 = 300

    public func isFresh(at now: Time.Instant, window: Int64 = Self.stepUpWindow) -> Bool {
        let earliest = now.seconds - window
        return proofs.contains { proof in
            proof.factor.isSecond
                && proof.instant.seconds >= earliest
                && proof.instant.seconds <= now.seconds
        }
    }

    public mutating func record(_ proof: Authentication.Proof) {
        proofs.append(proof)
    }
}
