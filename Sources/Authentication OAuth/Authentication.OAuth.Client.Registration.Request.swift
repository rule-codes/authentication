#if OAuth
    public import Authentication

    extension Authentication.OAuth.Client.Registration {
        public struct Request: Equatable, Hashable, Sendable {
            public let name: String?
            public let redirectURIs: [String]
            public let grants: [String]
            public let responses: [String]
            public let method: String

            public init(
                name: String? = nil,
                redirectURIs: [String],
                grants: [String] = ["authorization_code"],
                responses: [String] = ["code"],
                method: String = "none"
            ) {
                self.name = name
                self.redirectURIs = redirectURIs
                self.grants = grants
                self.responses = responses
                self.method = method
            }
        }
    }
#endif
