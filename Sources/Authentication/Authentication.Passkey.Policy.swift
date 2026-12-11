extension Authentication.Passkey {

    public enum Policy: Sendable, Hashable, CaseIterable {

        case required

        case accepted
    }
}
