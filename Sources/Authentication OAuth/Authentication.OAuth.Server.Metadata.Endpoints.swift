#if OAuth
    public import Authentication

    extension Authentication.OAuth.Server.Metadata {
        public struct Endpoints: Equatable, Hashable, Sendable {
            public let authorization: String
            public let token: String
            public let registration: String?

            public init(authorization: String, token: String, registration: String? = nil) {
                self.authorization = authorization
                self.token = token
                self.registration = registration
            }
        }
    }
#endif
