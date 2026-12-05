#if OAuth
    extension Authentication.Provider {

        /// Who signed in, read from a provider's documented profile response.
        public struct Profile: Sendable, Hashable {

            /// The provider's `name`.
            public let provider: String

            /// The provider's stable identifier for the account. An account is keyed on this with
            /// `provider`, never on a handle or an address, which can change.
            public let subject: String

            public let name: String?

            /// The handle, where the provider has one.
            public let username: String?

            /// A verified address, or `nil` when the provider gives none.
            public let email: Email::Email.Address?

            /// The account's picture.
            public let picture: IETF.RFC.`3986`.URI?

            public init(
                provider: String,
                subject: String,
                name: String?,
                username: String?,
                email: Email::Email.Address?,
                picture: IETF.RFC.`3986`.URI?
            ) {
                self.provider = provider
                self.subject = subject
                self.name = name
                self.username = username
                self.email = email
                self.picture = picture
            }
        }
    }

    extension Authentication.Provider.Profile {

        /// GitHub's `GET /user` response and its `GET /user/emails` response.
        ///
        /// The subject is the numeric `id`, the username `login`, and the picture `avatar_url`. The address
        /// is the entry of `emails` that is both `primary` and `verified`; the profile's own `email` is only
        /// the public one and is never taken.
        public init(
            github user: some Swift.Sequence<UInt8>,
            emails: some Swift.Sequence<UInt8>
        ) throws(Authentication.Provider.Error) {
            let object = try Authentication.Provider.JSON.object(decoding: user)
            guard let value = object["id"], !value.isNull else { throw .missing("id") }
            guard let id = value.number?.int64 else { throw .invalid("id") }
            guard let list = try Authentication.Provider.JSON.value(decoding: emails).array else { throw .json }
            var verified: String?
            for element in list {
                guard let entry = element.object else { throw .json }
                let address = try Authentication.Provider.JSON.string(required: entry, "email")
                let primary = try Authentication.Provider.JSON.bool(required: entry, "primary")
                let confirmed = try Authentication.Provider.JSON.bool(required: entry, "verified")
                if primary, confirmed, verified == nil { verified = address }
            }
            self.init(
                provider: Authentication.Provider.github.name,
                subject: String(id),
                name: try Authentication.Provider.JSON.string(object, "name"),
                username: try Authentication.Provider.JSON.string(required: object, "login"),
                email: try Authentication.Provider.JSON.email(verified, "email"),
                picture: try Authentication.Provider.JSON.uri(object, "avatar_url")
            )
        }

        /// Google's OpenID Connect userinfo response.
        ///
        /// The subject is `sub`. The address counts only when `email_verified` is true, read as a JSON
        /// boolean or as the text `"true"` that Google's own examples show.
        public init(google userinfo: some Swift.Sequence<UInt8>) throws(Authentication.Provider.Error) {
            let object = try Authentication.Provider.JSON.object(decoding: userinfo)
            var verified = false
            if let value = object["email_verified"], !value.isNull {
                switch (value.bool, value.string) {
                case (let bool?, _): verified = bool
                case (nil, "true"): verified = true
                case (nil, "false"): verified = false
                default: throw .invalid("email_verified")
                }
            }
            let address = try Authentication.Provider.JSON.string(object, "email")
            self.init(
                provider: Authentication.Provider.google.name,
                subject: try Authentication.Provider.JSON.string(required: object, "sub"),
                name: try Authentication.Provider.JSON.string(object, "name"),
                username: nil,
                email: try Authentication.Provider.JSON.email(verified ? address : nil, "email"),
                picture: try Authentication.Provider.JSON.uri(object, "picture")
            )
        }

        /// X's `GET /2/users/me` response, whose fields are in its `data` object.
        ///
        /// The subject is `id`, the username `username`, and the picture `profile_image_url`. The address
        /// is `confirmed_email`, which X gives only once confirmed, with the `users.email` scope.
        public init(x user: some Swift.Sequence<UInt8>) throws(Authentication.Provider.Error) {
            guard let value = try Authentication.Provider.JSON.object(decoding: user)["data"], !value.isNull else {
                throw .missing("data")
            }
            guard let object = value.object else { throw .invalid("data") }
            self.init(
                provider: Authentication.Provider.x.name,
                subject: try Authentication.Provider.JSON.string(required: object, "id"),
                name: try Authentication.Provider.JSON.string(required: object, "name"),
                username: try Authentication.Provider.JSON.string(required: object, "username"),
                email: try Authentication.Provider.JSON.email(Authentication.Provider.JSON.string(object, "confirmed_email"), "confirmed_email"),
                picture: try Authentication.Provider.JSON.uri(object, "profile_image_url")
            )
        }
    }
#endif
