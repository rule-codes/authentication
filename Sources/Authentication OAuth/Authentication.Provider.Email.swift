#if OAuth
    extension Authentication.Provider {

        /// Where a provider gives the verified email address.
        public enum Email: Sendable, Hashable {

            /// In the profile response itself.
            case profile

            /// In a list of addresses read from a separate endpoint, each marked verified or not.
            case list(IETF.RFC.`3986`.URI)
        }
    }
#endif
