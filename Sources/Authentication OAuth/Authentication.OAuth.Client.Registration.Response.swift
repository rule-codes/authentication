#if OAuth
    public import Authentication

    extension Authentication.OAuth.Client.Registration {
        public struct Response: Equatable, Hashable, Sendable {
            public let id: String
            public let name: String?
            public let redirectURIs: [String]
            public let grants: [String]
            public let responses: [String]
            public let method: String
            public let issuedAt: Int64

            public init(
                id: String,
                name: String? = nil,
                redirectURIs: [String],
                grants: [String] = ["authorization_code"],
                responses: [String] = ["code"],
                method: String = "none",
                issuedAt: Int64
            ) {
                self.id = id
                self.name = name
                self.redirectURIs = redirectURIs
                self.grants = grants
                self.responses = responses
                self.method = method
                self.issuedAt = issuedAt
            }
        }
    }

    extension Authentication.OAuth.Client.Registration.Response {
        public var json: String {
            var fields: [String] = ["\"client_id\":\(jsonString(id))"]
            if let name {
                fields.append("\"client_name\":\(jsonString(name))")
            }
            fields.append("\"redirect_uris\":\(jsonStringArray(redirectURIs))")
            fields.append("\"grant_types\":\(jsonStringArray(grants))")
            fields.append("\"response_types\":\(jsonStringArray(responses))")
            fields.append("\"token_endpoint_auth_method\":\(jsonString(method))")
            fields.append("\"client_id_issued_at\":\(issuedAt)")
            return "{\(fields.joined(separator: ","))}"
        }
    }
#endif
