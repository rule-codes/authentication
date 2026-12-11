#if OAuth
    extension Authentication.Provider {

        public enum Error: Swift.Error, Sendable, Equatable {

            case json

            case missing(String)

            case invalid(String)
        }
    }
#endif
