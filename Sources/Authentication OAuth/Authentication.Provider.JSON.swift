#if OAuth
    internal import Byte

    extension Authentication.Provider {

        enum JSON {}
    }

    extension Authentication.Provider.JSON {

        static func value(
            decoding bytes: some Swift.Sequence<UInt8>
        ) throws(Authentication.Provider.Error)
            -> IETF.RFC.`8259`.Value
        {
            do throws(IETF.RFC.`8259`.Error) {
                return try IETF.RFC.`8259`.Decode.parse(bytes.map { Byte(bitPattern: $0) })
            } catch {
                throw .json
            }
        }

        static func object(
            decoding bytes: some Swift.Sequence<UInt8>
        ) throws(Authentication.Provider.Error)
            -> IETF.RFC.`8259`.Object
        {
            guard let object = try value(decoding: bytes).object else { throw .json }
            return object
        }

        static func string(_ object: IETF.RFC.`8259`.Object, _ name: String) throws(Authentication.Provider.Error) -> String? {
            guard let value = object[name], !value.isNull else { return nil }
            guard let string = value.string else { throw .invalid(name) }
            return string
        }

        static func string(
            required object: IETF.RFC.`8259`.Object,
            _ name: String
        ) throws(Authentication.Provider.Error)
            -> String
        {
            guard let string = try string(object, name) else { throw .missing(name) }
            return string
        }

        static func bool(_ object: IETF.RFC.`8259`.Object, _ name: String) throws(Authentication.Provider.Error) -> Bool? {
            guard let value = object[name], !value.isNull else { return nil }
            guard let bool = value.bool else { throw .invalid(name) }
            return bool
        }

        static func uri(
            _ object: IETF.RFC.`8259`.Object,
            _ name: String
        )
            throws(Authentication.Provider.Error) -> IETF.RFC.`3986`.URI?
        {
            guard let text = try string(object, name) else { return nil }
            do throws(IETF.RFC.`3986`.Error) {
                return try IETF.RFC.`3986`.URI(text)
            } catch {
                throw .invalid(name)
            }
        }

        static func email(
            _ text: String?,
            _ name: String
        )
            throws(Authentication.Provider.Error) -> Email::Email.Address?
        {
            guard let text else { return nil }
            do {
                return try Email::Email.Address(text)
            } catch {
                throw .invalid(name)
            }
        }

        static func bool(required object: IETF.RFC.`8259`.Object, _ name: String) throws(Authentication.Provider.Error) -> Bool {
            guard let bool = try bool(object, name) else { throw .missing(name) }
            return bool
        }
    }
#endif
