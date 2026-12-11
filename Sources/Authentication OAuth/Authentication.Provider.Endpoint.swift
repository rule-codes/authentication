#if OAuth
    extension Authentication.Provider {

        public struct Endpoint: Sendable, Hashable {

            public let authorization: IETF.RFC.`3986`.URI

            public let token: IETF.RFC.`3986`.URI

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
