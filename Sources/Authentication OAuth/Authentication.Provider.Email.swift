#if OAuth
    extension Authentication.Provider {

        public enum Email: Sendable, Hashable {

            case profile

            case list(IETF.RFC.`3986`.URI)
        }
    }
#endif
