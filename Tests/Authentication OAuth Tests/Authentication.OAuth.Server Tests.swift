import Authentication_OAuth
import Testing

@Suite
struct `Authentication.OAuth.Server Tests` {

    @Test
    func `RFC 8414 metadata and RFC 9728 protected-resource metadata serialize cleanly`() {
        let asMeta = Authentication.OAuth.AuthorizationServerMetadata(
            issuer: "https://id.rule.codes",
            authorizationEndpoint: "https://id.rule.codes/oauth/authorize",
            tokenEndpoint: "https://id.rule.codes/oauth/token",
            registrationEndpoint: "https://id.rule.codes/oauth/register"
        )
        #expect(asMeta.json.contains("\"issuer\":\"https://id.rule.codes\""))
        #expect(asMeta.json.contains("\"authorization_response_iss_parameter_supported\":true"))

        let prMeta = Authentication.OAuth.ProtectedResourceMetadata(
            resource: "https://rule.codes/mcp",
            authorizationServers: ["https://id.rule.codes"]
        )
        #expect(prMeta.json.contains("\"resource\":\"https://rule.codes/mcp\""))
        #expect(prMeta.json.contains("\"authorization_servers\":[\"https://id.rule.codes\"]"))
    }

    @Test
    func `RFC 6750 BearerChallenge formats WWW-Authenticate header`() {
        let challenge = Authentication.OAuth.BearerChallenge(
            resourceMetadata: "https://rule.codes/.well-known/oauth-protected-resource",
            error: "invalid_token"
        )
        #expect(
            challenge.headerValue
                == "Bearer resource_metadata=\"https://rule.codes/.well-known/oauth-protected-resource\", error=\"invalid_token\""
        )
    }
}
