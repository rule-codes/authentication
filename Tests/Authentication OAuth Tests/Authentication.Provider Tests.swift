#if OAuth
    import Testing

    @testable import Authentication_OAuth

    extension Authentication.Provider {

        @Suite
        struct Test {

            static let redirect = IETF.RFC.`3986`.URI(unchecked: "https://example.com/auth/callback")

            static let challenge: [IETF.RFC.`6749`.Parameter] = [
                .init(name: "code_challenge", value: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
                .init(name: "code_challenge_method", value: "S256"),
            ]

            static let verifier: [IETF.RFC.`6749`.Parameter] = [
                .init(name: "code_verifier", value: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
            ]

            static func client(_ identifier: String, _ secret: String) throws -> IETF.RFC.`6749`.Client.Password {
                IETF.RFC.`6749`.Client.Password(
                    identifier: try IETF.RFC.`6749`.Client.Identifier(identifier),
                    secret: try IETF.RFC.`6749`.Client.Secret(secret)
                )
            }

            static func email(_ text: String) throws -> Email::Email.Address {
                try Email::Email.Address(text)
            }

            @Test
            func `GitHub's authorization request goes to its documented address`() throws {
                let provider = Authentication.Provider.github
                let request = try provider.authorization(
                    client: IETF.RFC.`6749`.Client.Identifier("Iv1.8a61f9b3a7aba766"),
                    redirect: Self.redirect,
                    state: IETF.RFC.`6749`.State("af0ifjsldkj")
                )
                #expect(
                    provider.uri(request).value
                        == "https://github.com/login/oauth/authorize?response_type=code"
                        + "&client_id=Iv1.8a61f9b3a7aba766"
                        + "&redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fcallback&scope=user%3Aemail"
                        + "&state=af0ifjsldkj"
                )
                #expect(try IETF.RFC.`6749`.Authorization.Request(uri: provider.uri(request)) == request)
            }

            @Test
            func `Google's authorization request goes to its documented address`() throws {
                let provider = Authentication.Provider.google
                let request = try provider.authorization(
                    client: IETF.RFC.`6749`.Client.Identifier("424911365001.apps.googleusercontent.com"),
                    redirect: Self.redirect,
                    state: IETF.RFC.`6749`.State("security_token=138r5719ru3e1")
                )
                #expect(
                    provider.uri(request).value
                        == "https://accounts.google.com/o/oauth2/v2/auth?response_type=code"
                        + "&client_id=424911365001.apps.googleusercontent.com"
                        + "&redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fcallback&scope=openid+email+profile"
                        + "&state=security_token%3D138r5719ru3e1"
                )
            }

            @Test
            func `X's authorization request goes to its documented address with PKCE`() throws {
                let provider = Authentication.Provider.x
                let request = try provider.authorization(
                    client: IETF.RFC.`6749`.Client.Identifier("M1M5R3BMVy13QmpScXkzTUt5OE46MTpjaQ"),
                    redirect: Self.redirect,
                    state: IETF.RFC.`6749`.State("state"),
                    extensions: Self.challenge
                )
                #expect(
                    provider.uri(request).value
                        == "https://x.com/i/oauth2/authorize?response_type=code"
                        + "&client_id=M1M5R3BMVy13QmpScXkzTUt5OE46MTpjaQ"
                        + "&redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fcallback"
                        + "&scope=tweet.read+users.read+users.email&state=state"
                        + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
                )
            }

            @Test
            func `a scope the server names replaces the default`() throws {
                let request = try Authentication.Provider.github.authorization(
                    client: IETF.RFC.`6749`.Client.Identifier("client"),
                    redirect: Self.redirect,
                    state: IETF.RFC.`6749`.State("s"),
                    scope: IETF.RFC.`6749`.Scope("read:user user:email")
                )
                #expect(request.scope?.rawValue == "read:user user:email")
            }

            @Test
            func `a provider that does not require PKCE still takes it`() throws {
                for provider in [Authentication.Provider.github, .google] {
                    #expect(provider.pkce == .optional)
                    let request = try provider.authorization(
                        client: IETF.RFC.`6749`.Client.Identifier("client"),
                        redirect: Self.redirect,
                        state: IETF.RFC.`6749`.State("s"),
                        extensions: Self.challenge
                    )
                    #expect(
                        provider.uri(request).value.hasSuffix(
                            "&state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                                + "&code_challenge_method=S256"
                        )
                    )
                    let exchange = try provider.token(
                        code: IETF.RFC.`6749`.Authorization.Code("code"),
                        redirect: Self.redirect,
                        client: Self.client("client", "secret"),
                        extensions: Self.verifier
                    )
                    #expect(
                        exchange.body.hasSuffix(
                            "&client_id=client&client_secret=secret"
                                + "&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                        )
                    )
                }
            }

            @Test
            func `GitHub's token request carries the credentials in the body`() throws {
                let exchange = try Authentication.Provider.github.token(
                    code: IETF.RFC.`6749`.Authorization.Code("SplxlOBeZQQYbYS6WxSbIA"),
                    redirect: Self.redirect,
                    client: Self.client("Iv1.8a61f9b3a7aba766", "s3cr3t")
                )
                #expect(exchange.endpoint.value == "https://github.com/login/oauth/access_token")
                #expect(exchange.authorization == nil)
                #expect(
                    exchange.body
                        == "grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA"
                        + "&redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fcallback"
                        + "&client_id=Iv1.8a61f9b3a7aba766&client_secret=s3cr3t"
                )
                #expect(Authentication.Provider.Exchange.accept == "application/json")
            }

            @Test
            func `Google's token request carries the credentials in the body`() throws {
                let exchange = try Authentication.Provider.google.token(
                    code: IETF.RFC.`6749`.Authorization.Code("4/P7q7W91a-oMsCeLvIaQm6bTrgtp7"),
                    redirect: Self.redirect,
                    client: Self.client("424911365001.apps.googleusercontent.com", "GOCSPX-secret")
                )
                #expect(exchange.endpoint.value == "https://oauth2.googleapis.com/token")
                #expect(exchange.basic == nil)
                #expect(
                    exchange.body
                        == "grant_type=authorization_code&code=4%2FP7q7W91a-oMsCeLvIaQm6bTrgtp7"
                        + "&redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fcallback"
                        + "&client_id=424911365001.apps.googleusercontent.com&client_secret=GOCSPX-secret"
                )
            }

            @Test
            func `X's token request authenticates with HTTP Basic`() throws {
                let code = "VGNibzFWSWREZm01bjN1N3dicWlNUG1oa2xRRVNNdmVHelJGY2hPWGxNd2dxOjE2MjIx"
                let exchange = try Authentication.Provider.x.token(
                    code: IETF.RFC.`6749`.Authorization.Code(code),
                    redirect: Self.redirect,
                    client: Self.client("client", "secret"),
                    extensions: Self.verifier
                )
                #expect(exchange.endpoint.value == "https://api.x.com/2/oauth2/token")
                #expect(exchange.authorization == "Basic Y2xpZW50OnNlY3JldA==")
                #expect(
                    exchange.body
                        == "grant_type=authorization_code&code=\(code)"
                        + "&redirect_uri=https%3A%2F%2Fexample.com%2Fauth%2Fcallback"
                        + "&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                )
                #expect(!exchange.body.contains("client_secret"))
            }

            @Test
            func `GitHub's documented user and emails read into the profile`() throws {
                let user = #"""
                    {
                      "login": "octocat",
                      "id": 1,
                      "node_id": "MDQ6VXNlcjE=",
                      "avatar_url": "https://github.com/images/error/octocat_happy.gif",
                      "gravatar_id": "",
                      "url": "https://api.github.com/users/octocat",
                      "html_url": "https://github.com/octocat",
                      "type": "User",
                      "site_admin": false,
                      "name": "monalisa octocat",
                      "company": "GitHub",
                      "blog": "https://github.com/blog",
                      "location": "San Francisco",
                      "email": "octocat@github.com",
                      "hireable": false,
                      "bio": "There once was...",
                      "twitter_username": "monatheoctocat",
                      "public_repos": 2,
                      "public_gists": 1,
                      "followers": 20,
                      "following": 0,
                      "created_at": "2008-01-14T04:33:35Z",
                      "updated_at": "2008-01-14T04:33:35Z"
                    }
                    """#
                let emails = #"""
                    [
                      {
                        "email": "octocat@github.com",
                        "verified": true,
                        "primary": true,
                        "visibility": "public"
                      }
                    ]
                    """#
                #expect(
                    try Authentication.Provider.Profile(github: Array(user.utf8), emails: Array(emails.utf8))
                        == .init(
                            provider: "GitHub",
                            subject: "1",
                            name: "monalisa octocat",
                            username: "octocat",
                            email: Self.email("octocat@github.com"),
                            picture: IETF.RFC.`3986`.URI("https://github.com/images/error/octocat_happy.gif")
                        )
                )
            }

            @Test
            func `a GitHub address that is not both primary and verified is not the profile's`() throws {
                let user = #"{"id": 7, "login": "someone", "email": "public@example.com"}"#
                let emails = #"""
                    [
                      {"email": "primary@example.com", "primary": true, "verified": false, "visibility": "private"},
                      {"email": "other@example.com", "primary": false, "verified": true, "visibility": null}
                    ]
                    """#
                let profile = try Authentication.Provider.Profile(
                    github: Array(user.utf8),
                    emails: Array(emails.utf8)
                )
                #expect(profile.email == nil)
                #expect(profile.picture == nil)
            }

            @Test
            func `Google's documented userinfo reads into the profile`() throws {
                let userinfo = #"""
                    {
                      "sub": "110169484474386276334",
                      "name": "Jane Smith",
                      "given_name": "Jane",
                      "family_name": "Smith",
                      "picture": "https://lh3.googleusercontent.com/a/photo.jpg",
                      "email": "jsmith@example.com",
                      "email_verified": true,
                      "locale": "en",
                      "hd": "example.com"
                    }
                    """#
                #expect(
                    try Authentication.Provider.Profile(google: Array(userinfo.utf8))
                        == .init(
                            provider: "Google",
                            subject: "110169484474386276334",
                            name: "Jane Smith",
                            username: nil,
                            email: Self.email("jsmith@example.com"),
                            picture: IETF.RFC.`3986`.URI("https://lh3.googleusercontent.com/a/photo.jpg")
                        )
                )
                let text = #"{"sub": "1", "email": "a@example.com", "email_verified": "true"}"#
                #expect(try Authentication.Provider.Profile(google: Array(text.utf8)).email == Self.email("a@example.com"))
                let unverified = #"{"sub": "1", "email": "a@example.com", "email_verified": false}"#
                #expect(try Authentication.Provider.Profile(google: Array(unverified.utf8)).email == nil)
            }

            @Test
            func `X's documented users me reads into the profile`() throws {
                let user = #"""
                    {
                      "data": {
                        "id": "2244994945",
                        "name": "X Dev",
                        "username": "TwitterDev",
                        "profile_image_url": "https://pbs.twimg.com/profile_images/1445764922474827784/W2zEPN7U_normal.jpg",
                        "confirmed_email": "dev@example.com"
                      }
                    }
                    """#
                #expect(
                    try Authentication.Provider.Profile(x: Array(user.utf8))
                        == .init(
                            provider: "X",
                            subject: "2244994945",
                            name: "X Dev",
                            username: "TwitterDev",
                            email: Self.email("dev@example.com"),
                            picture: IETF.RFC.`3986`.URI(
                                "https://pbs.twimg.com/profile_images/1445764922474827784/W2zEPN7U_normal.jpg"
                            )
                        )
                )
                let plain = #"{"data": {"id": "2244994945", "name": "X Dev", "username": "TwitterDev"}}"#
                #expect(try Authentication.Provider.Profile(x: Array(plain.utf8)).email == nil)
            }

            @Test
            func `a profile response of another shape is refused`() {
                typealias Error = Authentication.Provider.Error
                let list = Array("[]".utf8)
                #expect(throws: Error.json) {
                    try Authentication.Provider.Profile(github: list, emails: list)
                }
                #expect(throws: Error.json) {
                    try Authentication.Provider.Profile(github: Array(#"{"id": 1, "login": "a"}"#.utf8), emails: Array("{}".utf8))
                }
                #expect(throws: Error.missing("login")) {
                    try Authentication.Provider.Profile(github: Array(#"{"id": 1}"#.utf8), emails: list)
                }
                #expect(throws: Error.invalid("id")) {
                    try Authentication.Provider.Profile(github: Array(#"{"id": "1", "login": "a"}"#.utf8), emails: list)
                }
                #expect(throws: Error.missing("sub")) {
                    try Authentication.Provider.Profile(google: Array("{}".utf8))
                }
                #expect(throws: Error.invalid("email")) {
                    try Authentication.Provider.Profile(
                        google: Array(#"{"sub": "1", "email": "not an address", "email_verified": true}"#.utf8)
                    )
                }
                #expect(throws: Error.missing("data")) {
                    try Authentication.Provider.Profile(x: Array(#"{"errors": []}"#.utf8))
                }
            }

            @Test
            func `the table holds the three providers`() {
                #expect(Authentication.Provider.all.map(\.name) == ["GitHub", "Google", "X"])
                #expect(Authentication.Provider.all.map(\.credentials) == [.body, .body, .basic])
                #expect(Authentication.Provider.all.map(\.pkce) == [.optional, .optional, .required])
                #expect(
                    Authentication.Provider.github.email
                        == .list(IETF.RFC.`3986`.URI(unchecked: "https://api.github.com/user/emails"))
                )
                #expect(Authentication.Provider.google.email == .profile)
                #expect(
                    Authentication.Provider.x.endpoint.profile.value
                        == "https://api.x.com/2/users/me?user.fields=confirmed_email,profile_image_url"
                )
            }
        }
    }
#endif
