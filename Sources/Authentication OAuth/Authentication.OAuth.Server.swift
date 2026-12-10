public import Authentication

extension Authentication {
    /// OAuth 2.1 Authorization Server (RFC 8414, RFC 7591, RFC 9207) and
    /// Protected Resource (RFC 9728, RFC 6750) protocol types.
    public enum OAuth {
        /// RFC 8414 Authorization Server Metadata (with RFC 9207 `iss` parameter support).
        public struct AuthorizationServerMetadata: Equatable, Hashable, Sendable {
            public let issuer: String
            public let authorizationEndpoint: String
            public let tokenEndpoint: String
            public let registrationEndpoint: String?
            public let responseTypesSupported: [String]
            public let grantTypesSupported: [String]
            public let codeChallengeMethodsSupported: [String]
            public let tokenEndpointAuthMethodsSupported: [String]
            public let authorizationResponseIssParameterSupported: Bool

            public init(
                issuer: String,
                authorizationEndpoint: String,
                tokenEndpoint: String,
                registrationEndpoint: String? = nil,
                responseTypesSupported: [String] = ["code"],
                grantTypesSupported: [String] = ["authorization_code"],
                codeChallengeMethodsSupported: [String] = ["S256"],
                tokenEndpointAuthMethodsSupported: [String] = ["none"],
                authorizationResponseIssParameterSupported: Bool = true
            ) {
                self.issuer = issuer
                self.authorizationEndpoint = authorizationEndpoint
                self.tokenEndpoint = tokenEndpoint
                self.registrationEndpoint = registrationEndpoint
                self.responseTypesSupported = responseTypesSupported
                self.grantTypesSupported = grantTypesSupported
                self.codeChallengeMethodsSupported = codeChallengeMethodsSupported
                self.tokenEndpointAuthMethodsSupported = tokenEndpointAuthMethodsSupported
                self.authorizationResponseIssParameterSupported = authorizationResponseIssParameterSupported
            }

            public static let wellKnownPath = "/.well-known/oauth-authorization-server"

            public var json: String {
                var fields: [String] = [
                    "\"issuer\":\(jsonString(issuer))",
                    "\"authorization_endpoint\":\(jsonString(authorizationEndpoint))",
                    "\"token_endpoint\":\(jsonString(tokenEndpoint))",
                ]
                if let registrationEndpoint {
                    fields.append("\"registration_endpoint\":\(jsonString(registrationEndpoint))")
                }
                fields.append("\"response_types_supported\":\(jsonStringArray(responseTypesSupported))")
                fields.append("\"grant_types_supported\":\(jsonStringArray(grantTypesSupported))")
                fields.append("\"code_challenge_methods_supported\":\(jsonStringArray(codeChallengeMethodsSupported))")
                fields.append("\"token_endpoint_auth_methods_supported\":\(jsonStringArray(tokenEndpointAuthMethodsSupported))")
                fields.append(
                    "\"authorization_response_iss_parameter_supported\":\(authorizationResponseIssParameterSupported ? "true" : "false")"
                )
                return "{\(fields.joined(separator: ","))}"
            }
        }

        /// RFC 7591 Dynamic Client Registration request and response.
        public enum DynamicClientRegistration {
            public struct Request: Equatable, Hashable, Sendable {
                public let clientName: String?
                public let redirectURIs: [String]
                public let grantTypes: [String]
                public let responseTypes: [String]
                public let tokenEndpointAuthMethod: String

                public init(
                    clientName: String? = nil,
                    redirectURIs: [String],
                    grantTypes: [String] = ["authorization_code"],
                    responseTypes: [String] = ["code"],
                    tokenEndpointAuthMethod: String = "none"
                ) {
                    self.clientName = clientName
                    self.redirectURIs = redirectURIs
                    self.grantTypes = grantTypes
                    self.responseTypes = responseTypes
                    self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
                }
            }

            public struct Response: Equatable, Hashable, Sendable {
                public let clientID: String
                public let clientName: String?
                public let redirectURIs: [String]
                public let grantTypes: [String]
                public let responseTypes: [String]
                public let tokenEndpointAuthMethod: String
                public let clientIDIssuedAt: Int64

                public init(
                    clientID: String,
                    clientName: String? = nil,
                    redirectURIs: [String],
                    grantTypes: [String] = ["authorization_code"],
                    responseTypes: [String] = ["code"],
                    tokenEndpointAuthMethod: String = "none",
                    clientIDIssuedAt: Int64
                ) {
                    self.clientID = clientID
                    self.clientName = clientName
                    self.redirectURIs = redirectURIs
                    self.grantTypes = grantTypes
                    self.responseTypes = responseTypes
                    self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
                    self.clientIDIssuedAt = clientIDIssuedAt
                }

                public var json: String {
                    var fields: [String] = ["\"client_id\":\(jsonString(clientID))"]
                    if let clientName {
                        fields.append("\"client_name\":\(jsonString(clientName))")
                    }
                    fields.append("\"redirect_uris\":\(jsonStringArray(redirectURIs))")
                    fields.append("\"grant_types\":\(jsonStringArray(grantTypes))")
                    fields.append("\"response_types\":\(jsonStringArray(responseTypes))")
                    fields.append("\"token_endpoint_auth_method\":\(jsonString(tokenEndpointAuthMethod))")
                    fields.append("\"client_id_issued_at\":\(clientIDIssuedAt)")
                    return "{\(fields.joined(separator: ","))}"
                }
            }
        }

        /// RFC 9728 OAuth 2.0 Protected Resource Metadata (`/.well-known/oauth-protected-resource`).
        public struct ProtectedResourceMetadata: Equatable, Hashable, Sendable {
            public let resource: String
            public let authorizationServers: [String]
            public let bearerMethodsSupported: [String]
            public let scopesSupported: [String]

            public init(
                resource: String,
                authorizationServers: [String],
                bearerMethodsSupported: [String] = ["header"],
                scopesSupported: [String] = []
            ) {
                self.resource = resource
                self.authorizationServers = authorizationServers
                self.bearerMethodsSupported = bearerMethodsSupported
                self.scopesSupported = scopesSupported
            }

            public static let wellKnownPath = "/.well-known/oauth-protected-resource"

            public var json: String {
                var fields: [String] = [
                    "\"resource\":\(jsonString(resource))",
                    "\"authorization_servers\":\(jsonStringArray(authorizationServers))",
                    "\"bearer_methods_supported\":\(jsonStringArray(bearerMethodsSupported))",
                ]
                if !scopesSupported.isEmpty {
                    fields.append("\"scopes_supported\":\(jsonStringArray(scopesSupported))")
                }
                return "{\(fields.joined(separator: ","))}"
            }
        }

        /// RFC 6750 `WWW-Authenticate: Bearer` challenge header value.
        public struct BearerChallenge: Equatable, Hashable, Sendable {
            public let realm: String?
            public let resourceMetadata: String?
            public let scope: String?
            public let error: String?
            public let errorDescription: String?

            public init(
                realm: String? = nil,
                resourceMetadata: String? = nil,
                scope: String? = nil,
                error: String? = nil,
                errorDescription: String? = nil
            ) {
                self.realm = realm
                self.resourceMetadata = resourceMetadata
                self.scope = scope
                self.error = error
                self.errorDescription = errorDescription
            }

            public var headerValue: String {
                var params: [String] = []
                if let realm { params.append("realm=\(quoted(realm))") }
                if let resourceMetadata { params.append("resource_metadata=\(quoted(resourceMetadata))") }
                if let scope { params.append("scope=\(quoted(scope))") }
                if let error { params.append("error=\(quoted(error))") }
                if let errorDescription { params.append("error_description=\(quoted(errorDescription))") }
                guard !params.isEmpty else { return "Bearer" }
                return "Bearer " + params.joined(separator: ", ")
            }
        }
    }
}

private func quoted(_ value: String) -> String {
    let escaped = value.replacing("\\", with: "\\\\").replacing("\"", with: "\\\"")
    return "\"\(escaped)\""
}

private func jsonString(_ value: String) -> String {
    quoted(value)
}

private func jsonStringArray(_ values: [String]) -> String {
    "[\(values.map(jsonString).joined(separator: ","))]"
}
