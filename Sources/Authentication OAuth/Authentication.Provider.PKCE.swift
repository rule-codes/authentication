#if OAuth
    extension Authentication.Provider {

        public enum PKCE: Sendable, Hashable {

            case required

            case optional
        }
    }
#endif
