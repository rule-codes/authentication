extension Authentication {

    public enum Factor: String, Sendable, Hashable, CaseIterable {

        case emailCode = "email-code"

        case provider

        case passkey

        case authenticatorApp = "authenticator-app"

        case recoveryCode = "recovery-code"
    }
}

extension Authentication.Factor {

    public var isSecond: Bool {
        switch self {
        case .passkey, .authenticatorApp, .recoveryCode: true
        case .emailCode, .provider: false
        }
    }
}
