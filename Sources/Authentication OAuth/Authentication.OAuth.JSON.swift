#if OAuth
    func quoted(_ value: String) -> String {
        let escaped = value.replacing("\\", with: "\\\\").replacing("\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    func jsonString(_ value: String) -> String {
        quoted(value)
    }

    func jsonStringArray(_ values: [String]) -> String {
        "[\(values.map(jsonString).joined(separator: ","))]"
    }
#endif
