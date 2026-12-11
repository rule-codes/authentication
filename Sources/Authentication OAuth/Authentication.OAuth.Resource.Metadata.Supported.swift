#if OAuth
    public import Authentication

    extension Authentication.OAuth.Resource.Metadata {
        public struct Supported: Equatable, Hashable, Sendable {
            public let bearers: [String]
            public let scopes: [String]

            public init(bearers: [String] = ["header"], scopes: [String] = []) {
                self.bearers = bearers
                self.scopes = scopes
            }
        }
    }
#endif
