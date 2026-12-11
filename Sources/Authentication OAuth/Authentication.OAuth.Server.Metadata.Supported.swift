#if OAuth
    public import Authentication

    extension Authentication.OAuth.Server.Metadata {
        public struct Supported: Equatable, Hashable, Sendable {
            public let responses: [String]
            public let grants: [String]
            public let challenges: [String]
            public let authentication: [String]
            public let issuerParameter: Bool

            public init(
                responses: [String] = ["code"],
                grants: [String] = ["authorization_code"],
                challenges: [String] = ["S256"],
                authentication: [String] = ["none"],
                issuerParameter: Bool = true
            ) {
                self.responses = responses
                self.grants = grants
                self.challenges = challenges
                self.authentication = authentication
                self.issuerParameter = issuerParameter
            }
        }
    }
#endif
