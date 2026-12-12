#if OAuth
    public import Authentication

    extension Authentication.OAuth.Resource {
        public struct Metadata: Equatable, Hashable, Sendable {
            public let resource: String
            public let servers: [String]
            public let supported: Supported

            public init(
                resource: String,
                servers: [String],
                supported: Supported = Supported()
            ) {
                self.resource = resource
                self.servers = servers
                self.supported = supported
            }
        }
    }

    extension Authentication.OAuth.Resource.Metadata {
        public static let wellKnownPath = "/.well-known/oauth-protected-resource"

        public var json: String {
            var json = Authentication.OAuth.JSON(
                capacity: 96 + resource.utf8.count + Authentication.OAuth.JSON.size(servers)
                    + Authentication.OAuth.JSON.size(supported.bearers) + Authentication.OAuth.JSON.size(supported.scopes)
            )
            json.string("resource", resource)
            json.strings("authorization_servers", servers)
            json.strings("bearer_methods_supported", supported.bearers)
            if !supported.scopes.isEmpty {
                json.strings("scopes_supported", supported.scopes)
            }
            return json.closed()
        }
    }
#endif
