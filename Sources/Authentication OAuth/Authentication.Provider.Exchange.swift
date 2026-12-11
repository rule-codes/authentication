#if OAuth
    extension Authentication.Provider {

        public struct Exchange: Sendable, Hashable {

            public let endpoint: IETF.RFC.`3986`.URI

            public let request: IETF.RFC.`6749`.Token.Request

            public let basic: IETF.RFC.`7617`.Basic?

            public init(
                endpoint: IETF.RFC.`3986`.URI,
                request: IETF.RFC.`6749`.Token.Request,
                basic: IETF.RFC.`7617`.Basic?
            ) {
                self.endpoint = endpoint
                self.request = request
                self.basic = basic
            }
        }
    }

    extension Authentication.Provider.Exchange {

        public static let accept = "application/json"

        public var body: String { request.body }

        public var authorization: String? { basic?.authorizationHeaderValue() }
    }
#endif
