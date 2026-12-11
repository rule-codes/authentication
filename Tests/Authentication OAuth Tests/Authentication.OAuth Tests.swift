#if OAuth
    import Authentication
    import Authentication_OAuth
    import Testing

    @Suite
    struct `Authentication.OAuth Tests` {

        @Test
        func `RFC 8414 metadata and RFC 9728 protected-resource metadata serialize cleanly`() {
            let asMeta = Authentication.OAuth.Server.Metadata(
                issuer: "https://id.rule.codes",
                endpoint: .init(
                    authorization: "https://id.rule.codes/oauth/authorize",
                    token: "https://id.rule.codes/oauth/token",
                    registration: "https://id.rule.codes/oauth/register"
                )
            )
            #expect(asMeta.json.contains("\"issuer\":\"https://id.rule.codes\""))
            #expect(asMeta.json.contains("\"authorization_response_iss_parameter_supported\":true"))

            let prMeta = Authentication.OAuth.Resource.Metadata(
                resource: "https://rule.codes/mcp",
                servers: ["https://id.rule.codes"]
            )
            #expect(prMeta.json.contains("\"resource\":\"https://rule.codes/mcp\""))
            #expect(prMeta.json.contains("\"authorization_servers\":[\"https://id.rule.codes\"]"))
        }

        @Test
        func `RFC 6750 BearerChallenge formats WWW-Authenticate header`() {
            let challenge = Authentication.OAuth.Bearer.Challenge(
                metadata: "https://rule.codes/.well-known/oauth-protected-resource",
                error: "invalid_token"
            )
            #expect(
                challenge.headerValue
                    == "Bearer resource_metadata=\"https://rule.codes/.well-known/oauth-protected-resource\", error=\"invalid_token\""
            )
        }
    }
#endif
