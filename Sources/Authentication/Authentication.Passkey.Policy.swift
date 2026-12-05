extension Authentication.Passkey {

    /// Whether an account that holds a passkey must use it.
    public enum Policy: Sendable, Hashable, CaseIterable {

        /// An account that holds a passkey signs in and steps up with the passkey only.
        case required

        /// A passkey is one way among the factors the account holds.
        case accepted
    }
}
