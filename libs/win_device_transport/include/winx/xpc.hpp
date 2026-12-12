#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The XPC object serialization RemoteXPC carries inside HTTP/2 DATA frames.
// iOS 17 and later publish their developer services through it: a device
// answers a handshake with a dictionary that says which TCP port each service
// listens on.
//
// A message is a 24-byte wrapper (magic, flags, body length, message id), then
// optionally the body: a payload header (magic, version) and one object. All
// integers are little-endian, and strings, byte strings and dictionary keys
// are padded with zeros to a multiple of four bytes.
namespace winx::device::xpc {

class XpcError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

namespace flags {
inline constexpr std::uint32_t kAlwaysSet = 0x00000001;
inline constexpr std::uint32_t kPing = 0x00000002;
inline constexpr std::uint32_t kDataPresent = 0x00000100;
inline constexpr std::uint32_t kWantingReply = 0x00010000;
inline constexpr std::uint32_t kReply = 0x00020000;
inline constexpr std::uint32_t kFileTxStreamRequest = 0x00100000;
inline constexpr std::uint32_t kFileTxStreamResponse = 0x00200000;
inline constexpr std::uint32_t kInitHandshake = 0x00400000;
}  // namespace flags

inline constexpr std::uint32_t kWrapperMagic = 0x29B00B92;
inline constexpr std::uint32_t kPayloadMagic = 0x42133742;
inline constexpr std::uint32_t kPayloadVersion = 5;
inline constexpr std::size_t kWrapperHeaderSize = 24;

class Value {
public:
    enum class Type {
        Null,
        Bool,
        Int64,
        UInt64,
        Double,
        Date,  // signed nanoseconds since 1970-01-01
        Data,
        String,
        Uuid,
        Array,
        Dictionary,
    };
    using Entry = std::pair<std::string, Value>;

    Value() = default;

    static Value null() { return Value(); }
    static Value boolean(bool value);
    static Value int64(std::int64_t value);
    static Value uint64(std::uint64_t value);
    static Value real(double value);
    static Value date(std::int64_t nanoseconds);
    static Value data(std::vector<std::uint8_t> bytes);
    static Value string(std::string value);
    static Value uuid(const std::array<std::uint8_t, 16>& bytes);
    static Value array(std::vector<Value> items = {});
    static Value dictionary(std::vector<Entry> entries = {});

    Type type() const noexcept { return type_; }
    bool is_dictionary() const noexcept { return type_ == Type::Dictionary; }
    bool is_array() const noexcept { return type_ == Type::Array; }
    bool is_string() const noexcept { return type_ == Type::String; }

    // Typed reads. Each returns nullopt when the value has another type.
    std::optional<bool> as_bool() const noexcept;
    // Both integer types, and booleans, convert; unsigned values above INT64_MAX do not.
    std::optional<std::int64_t> as_int() const noexcept;
    std::optional<std::uint64_t> as_uint() const noexcept;
    std::optional<double> as_double() const noexcept;
    const std::string* as_string() const noexcept;
    const std::vector<std::uint8_t>* as_data() const noexcept;
    const std::vector<Value>* as_array() const noexcept;
    const std::vector<Entry>* as_dictionary() const noexcept;

    // Dictionary lookup; nullptr when this is not a dictionary or has no such key.
    const Value* find(std::string_view key) const noexcept;
    Value* find(std::string_view key) noexcept;
    // Appends (or replaces) an entry of a dictionary.
    void set(std::string key, Value value);

    // Human-readable, for diagnostics. Never put secrets through it.
    std::string describe(int depth = 0) const;

    bool operator==(const Value& other) const = default;

private:
    Type type_ = Type::Null;
    std::uint64_t integer_ = 0;  // Bool, Int64, UInt64, Date
    double real_ = 0.0;
    std::string text_;                  // String
    std::vector<std::uint8_t> bytes_;   // Data, Uuid
    std::vector<Value> items_;          // Array
    std::vector<Entry> entries_;        // Dictionary
};

struct Message {
    std::uint32_t flags = flags::kAlwaysSet;
    std::uint64_t message_id = 0;
    // Absent for the bare control messages that open a channel.
    std::optional<Value> payload;
};

// One wrapper, with the payload encoded when there is one.
std::vector<std::uint8_t> encode_message(const Message& message);

// The number of bytes the first message in `bytes` occupies, or nullopt while
// even its header has not fully arrived. Throws XpcError when the bytes are
// not an XPC message at all.
std::optional<std::size_t> message_size(std::span<const std::uint8_t> bytes);

// Parses exactly one complete message (`message_size` bytes). A body that is
// not a well-formed payload yields a message without a payload, the way the
// device's own control messages look.
Message decode_message(std::span<const std::uint8_t> bytes);

}  // namespace winx::device::xpc
