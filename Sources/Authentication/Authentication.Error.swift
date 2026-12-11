extension Authentication {

    public enum Error: Swift.Error, Sendable, Equatable {

        case expired

        case exhausted

        case token

        case binding

        case factor(Factor)
    }
}
