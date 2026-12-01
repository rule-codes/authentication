#if OAuth
    extension Authentication.Provider {

        /// Why a profile response is refused.
        public enum Error: Swift.Error, Sendable, Equatable {

            /// The response is not JSON of the documented shape: an object, or for an email list an array.
            case json

            /// A field the provider documents as always present is absent or `null`.
            case missing(String)

            /// A field has another JSON type than the provider documents.
            case invalid(String)
        }
    }
#endif
