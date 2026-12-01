#if OAuth
    extension Authentication.Provider {

        /// Whether a provider needs PKCE (RFC 7636) on the authorization code grant.
        public enum PKCE: Sendable, Hashable {

            /// The provider refuses the grant without it.
            case required

            /// The provider accepts the grant with or without it. This never forbids PKCE: a caller may
            /// send it to every provider.
            case optional
        }
    }
#endif
