#if OAuth
    extension Authentication.Provider {

        public enum Credentials: Sendable, Hashable {

            case basic

            case body
        }
    }
#endif
