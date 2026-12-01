#if OAuth
    extension Authentication {

        /// An OAuth 2.0 identity provider that a person signs in with: where to send them, where to exchange
        /// the code, and where their profile and verified email address are read.
        ///
        /// Values only: the server makes the requests these values describe.
        public struct Provider: Sendable, Hashable {

            /// The provider's own name, as people know it.
            public let name: String

            /// Where the person approves, where the code is exchanged, and where the profile is read.
            public let endpoint: Endpoint

            /// The scope asked for when the server names none: enough to read the profile and the
            /// verified email address, and no more.
            public let scope: IETF.RFC.`6749`.Scope

            /// How the client authenticates at the token endpoint.
            public let credentials: Credentials

            /// Whether the provider refuses an authorization code grant without PKCE (RFC 7636).
            public let pkce: PKCE

            /// Where the verified email address is read.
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

        /// GitHub, as its OAuth app documentation describes it: credentials in the body, PKCE optional,
        /// and the verified address read from `/user/emails`, since the profile's `email` is only the
        /// public one. The scope is `user:email` alone: reading `/user` needs no scope.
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

        /// Google, as its OpenID Connect discovery document describes it: credentials in the body, PKCE
        /// optional, and the address with `email_verified` in the userinfo response.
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

        /// X, as its OAuth 2.0 documentation describes it: HTTP Basic for a confidential client, PKCE
        /// required, and the address as `confirmed_email` in `/2/users/me` with the `users.email` scope.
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

        /// The three providers, in the order above.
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

        /// The authorization request for this provider, with its default scope unless `scope` is given.
        ///
        /// PKCE parameters (`code_challenge`, `code_challenge_method`) go in `extensions`, for any
        /// provider; one whose `pkce` is `.required` refuses the request without them.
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

        /// The address the person is sent to: `request` written to the authorization endpoint.
        public func uri(_ request: IETF.RFC.`6749`.Authorization.Request) -> IETF.RFC.`3986`.URI {
            request.uri(endpoint: endpoint.authorization)
        }

        /// The token request that exchanges `code`, authenticated the way this provider expects.
        ///
        /// A PKCE `code_verifier` goes in `extensions`.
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
