#if OAuth
    extension Authentication {

        public struct Provider: Sendable, Hashable {

            public let name: String

            public let endpoint: Endpoint

            public let scope: IETF.RFC.`6749`.Scope

            public let credentials: Credentials

            public let pkce: PKCE

            public let email: Email

            public init(
                name: String,
                endpoint: Endpoint,
                scope: IETF.RFC.`6749`.Scope,
                credentials: Credentials,
                pkce: PKCE,
                email: Email
            ) {
                self.name = name
                self.endpoint = endpoint
                self.scope = scope
                self.credentials = credentials
                self.pkce = pkce
                self.email = email
            }
        }
    }

    extension Authentication.Provider {

        public static let github = Self(
            name: "GitHub",
            endpoint: Endpoint(
                authorization: uri("https://github.com/login/oauth/authorize"),
                token: uri("https://github.com/login/oauth/access_token"),
                profile: uri("https://api.github.com/user")
            ),
            scope: scope("user:email"),
            credentials: .body,
            pkce: .optional,
            email: .list(uri("https://api.github.com/user/emails"))
        )

        public static let google = Self(
            name: "Google",
            endpoint: Endpoint(
                authorization: uri("https://accounts.google.com/o/oauth2/v2/auth"),
                token: uri("https://oauth2.googleapis.com/token"),
                profile: uri("https://openidconnect.googleapis.com/v1/userinfo")
            ),
            scope: scope("openid", "email", "profile"),
            credentials: .body,
            pkce: .optional,
            email: .profile
        )

        public static let x = Self(
            name: "X",
            endpoint: Endpoint(
                authorization: uri("https://x.com/i/oauth2/authorize"),
                token: uri("https://api.x.com/2/oauth2/token"),
                profile: uri("https://api.x.com/2/users/me?user.fields=confirmed_email,profile_image_url")
            ),
            scope: scope("tweet.read", "users.read", "users.email"),
            credentials: .basic,
            pkce: .required,
            email: .profile
        )

        public static let all: [Self] = [.github, .google, .x]

        private static func uri(_ text: String) -> IETF.RFC.`3986`.URI {
            IETF.RFC.`3986`.URI(unchecked: text)
        }

        private static func scope(_ tokens: String...) -> IETF.RFC.`6749`.Scope {
            do throws(IETF.RFC.`6749`.Error) {
                return try IETF.RFC.`6749`.Scope(
                    tokens.map { token throws(IETF.RFC.`6749`.Error) in
                        try IETF.RFC.`6749`.Scope.Token(token)
                    }
                )
            } catch {
                preconditionFailure("A provider's documented scope is valid: \(error)")
            }
        }
    }

    extension Authentication.Provider {

        public func authorization(
            client: IETF.RFC.`6749`.Client.Identifier,
            redirect: IETF.RFC.`3986`.URI,
            state: IETF.RFC.`6749`.State,
            scope: IETF.RFC.`6749`.Scope? = nil,
            extensions: [IETF.RFC.`6749`.Parameter] = []
        ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`6749`.Authorization.Request {
            try IETF.RFC.`6749`.Authorization.Request(
                clientID: client,
                redirectURI: redirect,
                scope: scope ?? self.scope,
                state: state,
                extensions: extensions
            )
        }

        public func uri(_ request: IETF.RFC.`6749`.Authorization.Request) -> IETF.RFC.`3986`.URI {
            request.uri(endpoint: endpoint.authorization)
        }

        public func token(
            code: IETF.RFC.`6749`.Authorization.Code,
            redirect: IETF.RFC.`3986`.URI,
            client: IETF.RFC.`6749`.Client.Password,
            extensions: [IETF.RFC.`6749`.Parameter] = []
        ) throws(IETF.RFC.`6749`.Error) -> Exchange {
            switch credentials {
            case .basic:
                Exchange(
                    endpoint: endpoint.token,
                    request: try IETF.RFC.`6749`.Token.Request(
                        code: code,
                        redirectURI: redirect,
                        extensions: extensions
                    ),
                    basic: client.basic
                )

            case .body:
                Exchange(
                    endpoint: endpoint.token,
                    request: try IETF.RFC.`6749`.Token.Request(
                        code: code,
                        redirectURI: redirect,
                        clientID: client.identifier,
                        extensions: client.parameters.filter { $0.name != "client_id" } + extensions
                    ),
                    basic: nil
                )
            }
        }
    }
#endif
