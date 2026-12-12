#if OAuth
    import Authentication

    func quoted(_ value: String) -> String {
        let escaped = value.replacing("\\", with: "\\\\").replacing("\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    extension Authentication.OAuth {
        struct JSON {
            var text: String

            init(capacity: Int) {
                text = ""
                text.reserveCapacity(capacity)
                text += "{"
            }
        }
    }

    extension Authentication.OAuth.JSON {
        static func size(_ values: [String]) -> Int {
            values.reduce(2) { $0 + $1.utf8.count + 3 }
        }

        mutating func member(_ key: String) {
            if text.utf8.count > 1 { text += "," }
            text += "\""
            text += key
            text += "\":"
        }

        mutating func append(_ value: String) {
            text += "\""
            var start = value.startIndex
            while let found = value.utf8[start...].firstIndex(where: { $0 == UInt8(ascii: "\\") || $0 == UInt8(ascii: "\"") }) {
                text += value[start..<found]
                text += value.utf8[found] == UInt8(ascii: "\\") ? "\\\\" : "\\\""
                start = value.utf8.index(after: found)
            }
            text += value[start...]
            text += "\""
        }

        mutating func string(_ key: String, _ value: String) {
            member(key)
            append(value)
        }

        mutating func strings(_ key: String, _ values: [String]) {
            member(key)
            text += "["
            for (index, value) in values.enumerated() {
                if index > 0 { text += "," }
                append(value)
            }
            text += "]"
        }

        mutating func literal(_ key: String, _ value: String) {
            member(key)
            text += value
        }

        consuming func closed() -> String {
            text += "}"
            return text
        }
    }
#endif
