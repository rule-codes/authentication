#if (os(macOS) || os(Linux)) && !DEBUG
    import Authentication
    import Benchmark
    import Testing

    extension Allocations {
        static let secret = Array("abcdefghijklmnop".utf8)

        static let codes = Authentication.Recovery.Codes(digests: [
            Authentication.Digest(of: Array("abcdefghijklmnop".utf8)),
            Authentication.Digest(of: Array("qrstuvwxyz234567".utf8)),
        ])

        @Test
        func `Authentication.Digest.init(of:) keeps the 32 bytes of the digest`() {
            Self.record("Authentication.Digest.init(of:)", expected: 1) { Benchmark.consume(Authentication.Digest(of: Self.secret)) }
        }

        @Test
        func `Authentication.Token.init(encoded:) decodes base64url text`() {
            Self.record("Authentication.Token.init(encoded:)", expected: 4) {
                Benchmark.consume(Authentication.Token(encoded: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"))
            }
        }

        @Test
        func `Authentication.Recovery.Codes.redeem(_:) keeps the codes not redeemed`() {
            Self.record("Authentication.Recovery.Codes.redeem(_:)", expected: 2) { Benchmark.consume(Self.codes.redeem("abcd-efgh-ijkl-mnop")) }
        }
    }
#endif
