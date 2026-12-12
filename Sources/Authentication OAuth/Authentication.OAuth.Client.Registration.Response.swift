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
            var json = Authentication.OAuth.JSON(
                capacity: 160 + id.utf8.count + (name?.utf8.count ?? 0) + method.utf8.count
                    + Authentication.OAuth.JSON.size(redirectURIs) + Authentication.OAuth.JSON.size(grants)
                    + Authentication.OAuth.JSON.size(responses)
            )
            json.string("client_id", id)
            if let name {
                json.string("client_name", name)
            }
            json.strings("redirect_uris", redirectURIs)
            json.strings("grant_types", grants)
            json.strings("response_types", responses)
            json.string("token_endpoint_auth_method", method)
            json.literal("client_id_issued_at", issuedAt.description)
            return json.closed()
        }
    }
#endif
