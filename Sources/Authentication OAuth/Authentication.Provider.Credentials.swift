#if OAuth
    extension Authentication.Provider {

        /// How a confidential client authenticates at the token endpoint (RFC 6749 section 2.3.1).
        public enum Credentials: Sendable, Hashable {

            /// The identifier and secret in an `Authorization: Basic` header.
            case basic

            /// The identifier and secret as `client_id` and `client_secret` in the request body.
            case body
        }
    }
#endif
