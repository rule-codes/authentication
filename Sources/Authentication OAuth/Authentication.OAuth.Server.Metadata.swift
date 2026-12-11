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
            var fields: [String] = [
                "\"issuer\":\(jsonString(issuer))",
                "\"authorization_endpoint\":\(jsonString(endpoint.authorization))",
                "\"token_endpoint\":\(jsonString(endpoint.token))",
            ]
            if let registration = endpoint.registration {
                fields.append("\"registration_endpoint\":\(jsonString(registration))")
            }
            fields.append("\"response_types_supported\":\(jsonStringArray(supported.responses))")
            fields.append("\"grant_types_supported\":\(jsonStringArray(supported.grants))")
            fields.append("\"code_challenge_methods_supported\":\(jsonStringArray(supported.challenges))")
            fields.append("\"token_endpoint_auth_methods_supported\":\(jsonStringArray(supported.authentication))")
            fields.append(
                "\"authorization_response_iss_parameter_supported\":\(supported.issuerParameter ? "true" : "false")"
            )
            return "{\(fields.joined(separator: ","))}"
        }
    }
#endif
