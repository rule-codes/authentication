#if OAuth
    public import Authentication

    extension Authentication.OAuth.Bearer {
        public struct Challenge: Equatable, Hashable, Sendable {
            public let realm: String?
            public let metadata: String?
            public let scope: String?
            public let error: String?
            public let description: String?

            public init(
                realm: String? = nil,
                metadata: String? = nil,
                scope: String? = nil,
                error: String? = nil,
                description: String? = nil
            ) {
                self.realm = realm
                self.metadata = metadata
                self.scope = scope
                self.error = error
                self.description = description
            }
        }
    }

    extension Authentication.OAuth.Bearer.Challenge {
        public var headerValue: String {
            var params: [String] = []
            if let realm { params.append("realm=\(quoted(realm))") }
            if let metadata { params.append("resource_metadata=\(quoted(metadata))") }
            if let scope { params.append("scope=\(quoted(scope))") }
            if let error { params.append("error=\(quoted(error))") }
            if let description { params.append("error_description=\(quoted(description))") }
            guard !params.isEmpty else { return "Bearer" }
            return "Bearer " + params.joined(separator: ", ")
        }
    }
#endif
