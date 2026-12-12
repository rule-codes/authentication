#if OAuth
    public import Authentication

    extension Authentication.OAuth.Server {
        public struct Metadata: Equatable, Hashable, Sendable {
            public let issuer: String
            public let endpoint: Endpoints
            public let supported: Supported

            public init(
                issuer: String,
                endpoint: Endpoints,
                supported: Supported = Supported()
            ) {
                self.issuer = issuer
                self.endpoint = endpoint
                self.supported = supported
            }
        }
    }

    extension Authentication.OAuth.Server.Metadata {
        public static let wellKnownPath = "/.well-known/oauth-authorization-server"

        public var json: String {
            var json = Authentication.OAuth.JSON(
                capacity: 256 + issuer.utf8.count + endpoint.authorization.utf8.count + endpoint.token.utf8.count
                    + (endpoint.registration?.utf8.count ?? 0) + Authentication.OAuth.JSON.size(supported.responses)
                    + Authentication.OAuth.JSON.size(supported.grants) + Authentication.OAuth.JSON.size(supported.challenges)
                    + Authentication.OAuth.JSON.size(supported.authentication)
            )
            json.string("issuer", issuer)
            json.string("authorization_endpoint", endpoint.authorization)
            json.string("token_endpoint", endpoint.token)
            if let registration = endpoint.registration {
                json.string("registration_endpoint", registration)
            }
            json.strings("response_types_supported", supported.responses)
            json.strings("grant_types_supported", supported.grants)
            json.strings("code_challenge_methods_supported", supported.challenges)
            json.strings("token_endpoint_auth_methods_supported", supported.authentication)
            json.literal("authorization_response_iss_parameter_supported", supported.issuerParameter ? "true" : "false")
            return json.closed()
        }
    }
#endif
