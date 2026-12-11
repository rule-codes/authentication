#if OAuth
    extension Authentication.Provider {

        public struct Profile: Sendable, Hashable {

            public let provider: String

            public let subject: String

            public let name: String?

            public let username: String?

            public let email: Email::Email.Address?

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
