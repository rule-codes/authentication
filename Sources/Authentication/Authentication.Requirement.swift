extension Authentication {

    public enum Requirement: String, Sendable, Hashable, CaseIterable {

        case oneFactor = "one-factor"

        case secondFactor = "second-factor"

        case passkey
    }
}

extension Authentication.Requirement {

    public func isSatisfied(by proofs: [Authentication.Proof]) -> Bool {
        let factors = Set(proofs.map(\.factor))
        switch self {
        case .oneFactor:
            return !factors.isEmpty

        case .secondFactor:
            let hasFirst = factors.contains { !$0.isSecond }
            let hasSecond = factors.contains { $0.isSecond }
            return factors.contains(.passkey) || (hasFirst && hasSecond)

        case .passkey:
            return factors.contains(.passkey)
        }
    }
}

extension Authentication.Requirement {

    public static func after(
        _ first: Authentication.Factor,
        holding held: Set<Authentication.Factor>,
        passkey policy: Authentication.Passkey.Policy,
        trusting trusted: Set<Authentication.Factor> = Authentication.Requirement.trusted
    ) -> Self {
        if policy == .required && held.contains(.passkey) { return .passkey }
        if trusted.contains(first) { return .oneFactor }
        return held.contains(where: \.isSecond) ? .secondFactor : .oneFactor
    }
}

extension Authentication.Requirement {

    @usableFromInline static let trusted: Set<Authentication.Factor> = [.passkey]
}
