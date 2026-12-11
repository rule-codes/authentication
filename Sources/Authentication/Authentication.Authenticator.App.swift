internal import ASCII
internal import Byte
internal import IETF_RFC_3986
internal import IETF_RFC_4648

extension Authentication.Authenticator {

    public struct App: Sendable {

        public let secret: [UInt8]

        let totp: IETF.RFC.`6238`.TOTP

        public init(secret: [UInt8]) throws(IETF.RFC.`6238`.Error) {
            self.secret = secret
            self.totp = try IETF.RFC.`6238`.TOTP(secret: secret)
        }
    }
}

extension Authentication.Authenticator.App {

    public static func enroll(using generator: inout some RandomNumberGenerator) -> Self {
        var secret: [UInt8] = []
        for _ in 0..<20 {
            secret.append(UInt8.random(in: 0...255, using: &generator))
        }
        do throws(IETF.RFC.`6238`.Error) {
            return try Self(secret: secret)
        } catch {
            preconditionFailure("a 20-byte secret always makes a generator: \(error)")
        }
    }

    public var base32Secret: String {
        let letters = IETF.RFC.`4648`.Base32.encode(secret.map(Byte.init(_:)), padding: .omitted)
        return String(decoding: letters.map(\.underlying), as: UTF8.self)
    }

    public func uri(issuer: String, account: String) -> String {
        func encoded(_ text: String) -> String {
            String(decoding: IETF.RFC.`3986`.percentEncode(Array(text.utf8)), as: UTF8.self)
        }
        return "otpauth://totp/\(encoded(issuer)):\(encoded(account))"
            + "?secret=\(base32Secret)&issuer=\(encoded(issuer))&algorithm=SHA1&digits=6&period=30"
    }

    public func verify(_ code: String, at now: Time.Instant, after lastStep: UInt64?) -> UInt64? {
        let digits = code.filter { $0 != " " }
        let step: UInt64
        do throws(IETF.RFC.`6238`.Error) {
            guard let validated = try totp.validate(digits, at: now.seconds, window: 1) else {
                return nil
            }
            step = validated
        } catch {
            return nil
        }
        if let lastStep, step <= lastStep { return nil }
        return step
    }
}
