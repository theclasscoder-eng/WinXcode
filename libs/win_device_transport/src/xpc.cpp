#include "winx/xpc.hpp"

#include <algorithm>
#include <cstring>
#include <format>

namespace winx::device::xpc {

namespace {

enum ObjectType : std::uint32_t {
    kNull = 0x00001000,
    kBool = 0x00002000,
    kInt64 = 0x00003000,
    kUInt64 = 0x00004000,
    kDouble = 0x00005000,
    kDate = 0x00007000,
    kData = 0x00008000,
    kString = 0x00009000,
    kUuid = 0x0000A000,
    kArray = 0x0000E000,
    kDictionary = 0x0000F000,
};

// Containers nest; a hostile or corrupt message must not recurse without bound.
constexpr int kMaxDepth = 32;

void put32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift = 0; shift < 32; shift += 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

void put64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 0; shift < 64; shift += 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

// Pads so that what was written since `start` is a multiple of four bytes.
void pad_to_four(std::vector<std::uint8_t>& out, std::size_t start) {
    while ((out.size() - start) % 4 != 0) out.push_back(0);
}

void encode_object(std::vector<std::uint8_t>& out, const Value& value, int depth) {
    if (depth > kMaxDepth) throw XpcError("XPC object nested too deeply");
    switch (value.type()) {
        case Value::Type::Null:
            put32(out, kNull);
            break;
        case Value::Type::Bool:
            put32(out, kBool);
            put32(out, *value.as_bool() ? 1U : 0U);
            break;
        case Value::Type::Int64:
            put32(out, kInt64);
            put64(out, static_cast<std::uint64_t>(*value.as_int()));
            break;
        case Value::Type::UInt64:
            put32(out, kUInt64);
            put64(out, *value.as_uint());
            break;
        case Value::Type::Double: {
            put32(out, kDouble);
            std::uint64_t bits = 0;
            const double real = *value.as_double();
            std::memcpy(&bits, &real, sizeof bits);
            put64(out, bits);
            break;
        }
        case Value::Type::Date:
            put32(out, kDate);
            put64(out, static_cast<std::uint64_t>(*value.as_int()));
            break;
        case Value::Type::Data: {
            const auto& bytes = *value.as_data();
            put32(out, kData);
            put32(out, static_cast<std::uint32_t>(bytes.size()));
            const std::size_t start = out.size();
            out.insert(out.end(), bytes.begin(), bytes.end());
            pad_to_four(out, start);
            break;
        }
        case Value::Type::String: {
            const std::string& text = *value.as_string();
            put32(out, kString);
            put32(out, static_cast<std::uint32_t>(text.size() + 1));  // the length counts the NUL
            const std::size_t start = out.size();
            out.insert(out.end(), text.begin(), text.end());
            out.push_back(0);
            pad_to_four(out, start);
            break;
        }
        case Value::Type::Uuid: {
            put32(out, kUuid);
            const auto& bytes = *value.as_data();
            out.insert(out.end(), bytes.begin(), bytes.end());
            break;
        }
        case Value::Type::Array: {
            const auto& items = *value.as_array();
            put32(out, kArray);
            const std::size_t length_at = out.size();
            put32(out, 0);  // patched once the size is known
            put32(out, static_cast<std::uint32_t>(items.size()));
            for (const Value& item : items) encode_object(out, item, depth + 1);
            const std::uint32_t length = static_cast<std::uint32_t>(out.size() - length_at - 4);
            for (int i = 0; i < 4; ++i) out[length_at + i] = static_cast<std::uint8_t>(length >> (8 * i));
            break;
        }
        case Value::Type::Dictionary: {
            const auto& entries = *value.as_dictionary();
            put32(out, kDictionary);
            const std::size_t length_at = out.size();
            put32(out, 0);
            put32(out, static_cast<std::uint32_t>(entries.size()));
            for (const auto& [key, item] : entries) {
                const std::size_t start = out.size();
                out.insert(out.end(), key.begin(), key.end());
                out.push_back(0);
                pad_to_four(out, start);
                encode_object(out, item, depth + 1);
            }
            const std::uint32_t length = static_cast<std::uint32_t>(out.size() - length_at - 4);
            for (int i = 0; i < 4; ++i) out[length_at + i] = static_cast<std::uint8_t>(length >> (8 * i));
            break;
        }
    }
}

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> bytes) : bytes_(bytes) {}

    std::size_t position() const noexcept { return position_; }
    std::size_t remaining() const noexcept { return bytes_.size() - position_; }

    std::span<const std::uint8_t> take(std::size_t count) {
        if (count > remaining()) throw XpcError("XPC message is truncated");
        const auto result = bytes_.subspan(position_, count);
        position_ += count;
        return result;
    }
    std::uint32_t u32() {
        const auto raw = take(4);
        return static_cast<std::uint32_t>(raw[0]) | static_cast<std::uint32_t>(raw[1]) << 8 |
               static_cast<std::uint32_t>(raw[2]) << 16 | static_cast<std::uint32_t>(raw[3]) << 24;
    }
    std::uint64_t u64() {
        const auto raw = take(8);
        std::uint64_t value = 0;
        for (int i = 7; i >= 0; --i) value = value << 8 | raw[static_cast<std::size_t>(i)];
        return value;
    }
    // Skips the zero padding that follows a value which began at `start`.
    void align_four(std::size_t start) {
        while ((position_ - start) % 4 != 0) {
            if (remaining() == 0) throw XpcError("XPC message is truncated");
            ++position_;
        }
    }
    // A NUL-terminated string of at most `limit` bytes (the terminator included).
    std::string cstring(std::size_t limit) {
        const std::size_t start = position_;
        std::size_t end = start;
        while (true) {
            if (end >= bytes_.size() || end - start >= limit) throw XpcError("XPC string is not terminated");
            if (bytes_[end] == 0) break;
            ++end;
        }
        std::string text(reinterpret_cast<const char*>(bytes_.data() + start), end - start);
        position_ = end + 1;
        return text;
    }

private:
    std::span<const std::uint8_t> bytes_;
    std::size_t position_ = 0;
};

Value decode_object(Reader& reader, int depth) {
    if (depth > kMaxDepth) throw XpcError("XPC object nested too deeply");
    const std::uint32_t type = reader.u32();
    switch (type) {
        case kNull:
            return Value::null();
        case kBool:
            return Value::boolean(reader.u32() != 0);
        case kInt64:
            return Value::int64(static_cast<std::int64_t>(reader.u64()));
        case kUInt64:
            return Value::uint64(reader.u64());
        case kDouble: {
            const std::uint64_t bits = reader.u64();
            double real = 0.0;
            std::memcpy(&real, &bits, sizeof real);
            return Value::real(real);
        }
        case kDate:
            return Value::date(static_cast<std::int64_t>(reader.u64()));
        case kData: {
            const std::size_t length = reader.u32();
            const std::size_t start = reader.position();
            const auto raw = reader.take(length);
            reader.align_four(start);
            return Value::data({raw.begin(), raw.end()});
        }
        case kString: {
            const std::size_t length = reader.u32();
            const std::size_t start = reader.position();
            if (length == 0) throw XpcError("XPC string has no terminator");
            const auto raw = reader.take(length);
            reader.align_four(start);
            // The length counts the terminating NUL; keep whatever precedes it.
            const std::size_t text_length = raw.back() == 0 ? length - 1 : length;
            return Value::string(std::string(reinterpret_cast<const char*>(raw.data()), text_length));
        }
        case kUuid: {
            const auto raw = reader.take(16);
            std::array<std::uint8_t, 16> bytes{};
            std::copy(raw.begin(), raw.end(), bytes.begin());
            return Value::uuid(bytes);
        }
        case kArray: {
            const std::size_t length = reader.u32();
            const std::size_t body_start = reader.position();
            const std::uint32_t count = reader.u32();
            // Each element needs at least four bytes, which bounds a corrupt count.
            if (count > length / 4) throw XpcError("XPC array count exceeds its size");
            std::vector<Value> items;
            items.reserve(count);
            for (std::uint32_t i = 0; i < count; ++i) items.push_back(decode_object(reader, depth + 1));
            if (reader.position() - body_start > length) throw XpcError("XPC array overruns its size");
            return Value::array(std::move(items));
        }
        case kDictionary: {
            const std::size_t length = reader.u32();
            const std::size_t body_start = reader.position();
            const std::uint32_t count = reader.u32();
            if (count > length / 8) throw XpcError("XPC dictionary count exceeds its size");
            std::vector<Value::Entry> entries;
            entries.reserve(count);
            for (std::uint32_t i = 0; i < count; ++i) {
                const std::size_t key_start = reader.position();
                std::string key = reader.cstring(length);
                reader.align_four(key_start);
                entries.emplace_back(std::move(key), decode_object(reader, depth + 1));
            }
            if (reader.position() - body_start > length) throw XpcError("XPC dictionary overruns its size");
            return Value::dictionary(std::move(entries));
        }
        default:
            // A type this reader does not know has no layout it can skip over.
            throw XpcError(std::format("unsupported XPC object type 0x{:x}", type));
    }
}

std::uint32_t read_u32(std::span<const std::uint8_t> bytes, std::size_t at) {
    return static_cast<std::uint32_t>(bytes[at]) | static_cast<std::uint32_t>(bytes[at + 1]) << 8 |
           static_cast<std::uint32_t>(bytes[at + 2]) << 16 | static_cast<std::uint32_t>(bytes[at + 3]) << 24;
}

std::uint64_t read_u64(std::span<const std::uint8_t> bytes, std::size_t at) {
    std::uint64_t value = 0;
    for (int i = 7; i >= 0; --i) value = value << 8 | bytes[at + static_cast<std::size_t>(i)];
    return value;
}

}  // namespace

// ---- Value ------------------------------------------------------------------

Value Value::boolean(bool value) {
    Value result;
    result.type_ = Type::Bool;
    result.integer_ = value ? 1 : 0;
    return result;
}
Value Value::int64(std::int64_t value) {
    Value result;
    result.type_ = Type::Int64;
    result.integer_ = static_cast<std::uint64_t>(value);
    return result;
}
Value Value::uint64(std::uint64_t value) {
    Value result;
    result.type_ = Type::UInt64;
    result.integer_ = value;
    return result;
}
Value Value::real(double value) {
    Value result;
    result.type_ = Type::Double;
    result.real_ = value;
    return result;
}
Value Value::date(std::int64_t nanoseconds) {
    Value result;
    result.type_ = Type::Date;
    result.integer_ = static_cast<std::uint64_t>(nanoseconds);
    return result;
}
Value Value::data(std::vector<std::uint8_t> bytes) {
    Value result;
    result.type_ = Type::Data;
    result.bytes_ = std::move(bytes);
    return result;
}
Value Value::string(std::string value) {
    Value result;
    result.type_ = Type::String;
    result.text_ = std::move(value);
    return result;
}
Value Value::uuid(const std::array<std::uint8_t, 16>& bytes) {
    Value result;
    result.type_ = Type::Uuid;
    result.bytes_.assign(bytes.begin(), bytes.end());
    return result;
}
Value Value::array(std::vector<Value> items) {
    Value result;
    result.type_ = Type::Array;
    result.items_ = std::move(items);
    return result;
}
Value Value::dictionary(std::vector<Entry> entries) {
    Value result;
    result.type_ = Type::Dictionary;
    result.entries_ = std::move(entries);
    return result;
}

std::optional<bool> Value::as_bool() const noexcept {
    if (type_ != Type::Bool) return std::nullopt;
    return integer_ != 0;
}
std::optional<std::int64_t> Value::as_int() const noexcept {
    switch (type_) {
        case Type::Bool:
        case Type::Int64:
        case Type::Date:
            return static_cast<std::int64_t>(integer_);
        case Type::UInt64:
            if (integer_ > static_cast<std::uint64_t>(INT64_MAX)) return std::nullopt;
            return static_cast<std::int64_t>(integer_);
        default:
            return std::nullopt;
    }
}
std::optional<std::uint64_t> Value::as_uint() const noexcept {
    switch (type_) {
        case Type::UInt64:
            return integer_;
        case Type::Bool:
            return integer_;
        case Type::Int64:
            if (static_cast<std::int64_t>(integer_) < 0) return std::nullopt;
            return integer_;
        default:
            return std::nullopt;
    }
}
std::optional<double> Value::as_double() const noexcept {
    if (type_ != Type::Double) return std::nullopt;
    return real_;
}
const std::string* Value::as_string() const noexcept { return type_ == Type::String ? &text_ : nullptr; }
const std::vector<std::uint8_t>* Value::as_data() const noexcept {
    return type_ == Type::Data || type_ == Type::Uuid ? &bytes_ : nullptr;
}
const std::vector<Value>* Value::as_array() const noexcept {
    return type_ == Type::Array ? &items_ : nullptr;
}
const std::vector<Value::Entry>* Value::as_dictionary() const noexcept {
    return type_ == Type::Dictionary ? &entries_ : nullptr;
}

const Value* Value::find(std::string_view key) const noexcept {
    if (type_ != Type::Dictionary) return nullptr;
    for (const Entry& entry : entries_) {
        if (entry.first == key) return &entry.second;
    }
    return nullptr;
}
Value* Value::find(std::string_view key) noexcept {
    return const_cast<Value*>(static_cast<const Value*>(this)->find(key));
}

void Value::set(std::string key, Value value) {
    if (type_ != Type::Dictionary) throw XpcError("set() needs a dictionary");
    if (Value* existing = find(key)) {
        *existing = std::move(value);
        return;
    }
    entries_.emplace_back(std::move(key), std::move(value));
}

std::string Value::describe(int depth) const {
    const std::string indent(static_cast<std::size_t>(depth) * 2, ' ');
    switch (type_) {
        case Type::Null:
            return "null";
        case Type::Bool:
            return integer_ != 0 ? "true" : "false";
        case Type::Int64:
            return std::to_string(static_cast<std::int64_t>(integer_));
        case Type::UInt64:
            return std::to_string(integer_);
        case Type::Double:
            return std::to_string(real_);
        case Type::Date:
            return std::format("date({} ns)", static_cast<std::int64_t>(integer_));
        case Type::Data:
            return std::format("data({} bytes)", bytes_.size());
        case Type::String:
            return '"' + text_ + '"';
        case Type::Uuid: {
            std::string text;
            for (std::size_t i = 0; i < bytes_.size(); ++i) {
                if (i == 4 || i == 6 || i == 8 || i == 10) text += '-';
                text += std::format("{:02x}", bytes_[i]);
            }
            return text;
        }
        case Type::Array: {
            if (items_.empty()) return "[]";
            std::string text = "[\n";
            for (const Value& item : items_) text += indent + "  " + item.describe(depth + 1) + ",\n";
            return text + indent + "]";
        }
        case Type::Dictionary: {
            if (entries_.empty()) return "{}";
            std::string text = "{\n";
            for (const auto& [key, item] : entries_) {
                text += indent + "  " + key + ": " + item.describe(depth + 1) + "\n";
            }
            return text + indent + "}";
        }
    }
    return {};
}

// ---- messages -----------------------------------------------------------------

std::vector<std::uint8_t> encode_message(const Message& message) {
    std::vector<std::uint8_t> body;
    if (message.payload) {
        put32(body, kPayloadMagic);
        put32(body, kPayloadVersion);
        encode_object(body, *message.payload, 0);
    }
    std::vector<std::uint8_t> out;
    out.reserve(kWrapperHeaderSize + body.size());
    put32(out, kWrapperMagic);
    put32(out, message.flags);
    put64(out, body.size());
    put64(out, message.message_id);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::optional<std::size_t> message_size(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < 4) {
        // Even a partial magic must be the start of ours.
        static constexpr std::uint8_t kMagic[4] = {0x92, 0x0B, 0xB0, 0x29};
        if (!std::equal(bytes.begin(), bytes.end(), std::begin(kMagic))) {
            throw XpcError("data is not an XPC message");
        }
        return std::nullopt;
    }
    if (read_u32(bytes, 0) != kWrapperMagic) throw XpcError("data is not an XPC message");
    if (bytes.size() < kWrapperHeaderSize) return std::nullopt;
    const std::uint64_t body = read_u64(bytes, 8);
    // Nothing the device sends comes near this; a larger claim is corruption.
    constexpr std::uint64_t kMaxBody = 64ULL * 1024 * 1024;
    if (body > kMaxBody) throw XpcError("XPC message claims an implausible size");
    return kWrapperHeaderSize + static_cast<std::size_t>(body);
}

Message decode_message(std::span<const std::uint8_t> bytes) {
    const auto size = message_size(bytes);
    if (!size || bytes.size() < *size) throw XpcError("XPC message is truncated");
    Message message;
    message.flags = read_u32(bytes, 4);
    message.message_id = read_u64(bytes, 16);
    const auto body = bytes.subspan(kWrapperHeaderSize, *size - kWrapperHeaderSize);
    if (body.size() >= 8 && read_u32(body, 0) == kPayloadMagic && read_u32(body, 4) == kPayloadVersion) {
        try {
            Reader reader(body.subspan(8));
            message.payload = decode_object(reader, 0);
        } catch (const XpcError&) {
            message.payload.reset();
        }
    }
    return message;
}

}  // namespace winx::device::xpc
