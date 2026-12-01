#if OAuth
    extension Authentication.Provider {

        /// The three addresses a sign-in uses.
        public struct Endpoint: Sendable, Hashable {

            /// Where the person is sent to approve the sign-in (RFC 6749 section 3.1).
            public let authorization: IETF.RFC.`3986`.URI

            /// Where the code is exchanged for an access token (RFC 6749 section 3.2).
            public let token: IETF.RFC.`3986`.URI

            /// Where the profile is read with the access token.
            public let profile: IETF.RFC.`3986`.URI

            public init(
                authorization: IETF.RFC.`3986`.URI,
                token: IETF.RFC.`3986`.URI,
                profile: IETF.RFC.`3986`.URI
            ) {
                self.authorization = authorization
                self.token = token
                self.profile = profile
            }
        }
    }
#endif
