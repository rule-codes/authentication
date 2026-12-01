#if OAuth
    extension Authentication.Provider {

        /// A token request ready to send: where, what, and how the client authenticates.
        public struct Exchange: Sendable, Hashable {

            /// The token endpoint, to `POST` to.
            public let endpoint: IETF.RFC.`3986`.URI

            /// The request, whose `body` is sent with the `Content-Type` of
            /// `IETF.RFC.`6749`.Token.Request.contentType`.
            public let request: IETF.RFC.`6749`.Token.Request

            /// The client's credentials for the `Authorization` header, or `nil` when they are in the body.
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

        /// The `Accept` header to send: GitHub answers with a form instead of JSON without it.
        public static let accept = "application/json"

        /// The request body.
        public var body: String { request.body }

        /// The `Authorization` header value, or `nil` when the credentials are in the body.
        public var authorization: String? { basic?.authorizationHeaderValue() }
    }
#endif
