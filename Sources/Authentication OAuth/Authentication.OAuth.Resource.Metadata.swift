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
            var fields: [String] = [
                "\"resource\":\(jsonString(resource))",
                "\"authorization_servers\":\(jsonStringArray(servers))",
                "\"bearer_methods_supported\":\(jsonStringArray(supported.bearers))",
            ]
            if !supported.scopes.isEmpty {
                fields.append("\"scopes_supported\":\(jsonStringArray(supported.scopes))")
            }
            return "{\(fields.joined(separator: ","))}"
        }
    }
#endif
