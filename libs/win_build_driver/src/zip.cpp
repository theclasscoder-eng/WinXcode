#include "winx/zip.hpp"

#include <miniz.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <format>
#include <limits>

#include "winx/files.hpp"
#include "winx/text.hpp"

namespace winx::build {
namespace {

namespace fs = std::filesystem;

constexpr std::uint32_t kLocalSignature = 0x04034b50;
constexpr std::uint32_t kCentralSignature = 0x02014b50;
constexpr std::uint32_t kEndSignature = 0x06054b50;
constexpr std::uint16_t kUtf8Names = 1u << 11;
constexpr std::uint16_t kVersionMadeByUnix = 3u << 8 | 20;
constexpr std::uint64_t kMax32 = std::numeric_limits<std::uint32_t>::max();

void put16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value));
    out.push_back(static_cast<std::uint8_t>(value >> 8));
}
void put32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift = 0; shift < 32; shift += 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}
std::uint16_t get16(const std::uint8_t* p) { return static_cast<std::uint16_t>(p[0] | p[1] << 8); }
std::uint32_t get32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | static_cast<std::uint32_t>(p[1]) << 8 |
           static_cast<std::uint32_t>(p[2]) << 16 | static_cast<std::uint32_t>(p[3]) << 24;
}

// MS-DOS date and time, local time, two-second resolution, from 1980.
void dos_now(std::uint16_t& time, std::uint16_t& date) {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    const int year = std::max(local.tm_year + 1900, 1980);
    time = static_cast<std::uint16_t>(local.tm_hour << 11 | local.tm_min << 5 | local.tm_sec / 2);
    date = static_cast<std::uint16_t>((year - 1980) << 9 | (local.tm_mon + 1) << 5 | local.tm_mday);
}

}  // namespace

bool is_safe_zip_name(std::string_view name) {
    if (name.empty() || name.front() == '/' || name.front() == '\\') return false;
    if (name.find('\0') != std::string_view::npos || name.find('\\') != std::string_view::npos) {
        return false;
    }
    // "C:" and the like.
    if (name.size() >= 2 && name[1] == ':') return false;
    std::size_t start = 0;
    while (start <= name.size()) {
        const std::size_t end = std::min(name.find('/', start), name.size());
        if (name.substr(start, end - start) == "..") return false;
        start = end + 1;
    }
    return true;
}

// ---- writer ---------------------------------------------------------------

struct ZipWriter::Entry {
    std::string name;
    std::uint16_t method = 0;
    std::uint16_t time = 0;
    std::uint16_t date = 0;
    std::uint32_t crc = 0;
    std::uint32_t compressed = 0;
    std::uint32_t size = 0;
    std::uint32_t external = 0;
    std::uint32_t offset = 0;
};

ZipWriter::ZipWriter(const fs::path& output) : path_(output) {
    file_.open(output, std::ios::binary | std::ios::trunc);
    if (!file_) throw ZipError("cannot create " + to_utf8(output.wstring()));
}

ZipWriter::~ZipWriter() {
    if (finished_) return;
    file_.close();
    std::error_code ignored;
    fs::remove(path_, ignored);
}

void ZipWriter::write(const void* data, std::size_t size) {
    file_.write(static_cast<const char*>(data), static_cast<std::streamsize>(size));
    if (!file_) throw ZipError("cannot write " + to_utf8(path_.wstring()));
    offset_ += size;
}

void ZipWriter::add(std::string_view name, std::span<const std::uint8_t> data,
                    std::uint32_t unix_mode, bool compress) {
    if (finished_) throw ZipError("the archive is already finished");
    if (!is_safe_zip_name(name)) throw ZipError("unsafe name in archive: " + std::string(name));
    if (name.size() > 0xFFFF) throw ZipError("name too long: " + std::string(name));
    if (data.size() > kMax32 || offset_ > kMax32 || entries_.size() >= 0xFFFF) {
        throw ZipError("the archive is too large for the zip format used here (4 GB, 65535 files)");
    }

    Entry entry;
    entry.name = std::string(name);
    dos_now(entry.time, entry.date);
    entry.crc = static_cast<std::uint32_t>(mz_crc32(MZ_CRC32_INIT, data.data(), data.size()));
    entry.size = static_cast<std::uint32_t>(data.size());
    entry.external = unix_mode << 16;
    entry.offset = static_cast<std::uint32_t>(offset_);

    std::span<const std::uint8_t> body = data;
    std::unique_ptr<void, decltype(&mz_free)> deflated(nullptr, &mz_free);
    if (compress && !data.empty()) {
        std::size_t packed_size = 0;
        const int flags = static_cast<int>(
            tdefl_create_comp_flags_from_zip_params(6, -MZ_DEFAULT_WINDOW_BITS, MZ_DEFAULT_STRATEGY));
        void* packed = tdefl_compress_mem_to_heap(data.data(), data.size(), &packed_size, flags);
        deflated.reset(packed);
        // Keep the deflated form only when it is smaller.
        if (packed && packed_size < data.size()) {
            body = {static_cast<const std::uint8_t*>(packed), packed_size};
            entry.method = 8;
        }
    }
    entry.compressed = static_cast<std::uint32_t>(body.size());

    std::vector<std::uint8_t> header;
    put32(header, kLocalSignature);
    put16(header, 20);
    put16(header, kUtf8Names);
    put16(header, entry.method);
    put16(header, entry.time);
    put16(header, entry.date);
    put32(header, entry.crc);
    put32(header, entry.compressed);
    put32(header, entry.size);
    put16(header, static_cast<std::uint16_t>(name.size()));
    put16(header, 0);
    write(header.data(), header.size());
    write(name.data(), name.size());
    if (!body.empty()) write(body.data(), body.size());
    entries_.push_back(std::move(entry));
}

void ZipWriter::add_directory(std::string_view name, std::uint32_t mode) {
    std::string with_slash(name);
    if (with_slash.empty() || with_slash.back() != '/') with_slash += '/';
    add(with_slash, {}, 040000 | (mode & 07777), false);
}

void ZipWriter::add_file(std::string_view name, std::span<const std::uint8_t> data,
                         std::uint32_t mode) {
    add(name, data, 0100000 | (mode & 07777), true);
}

void ZipWriter::add_symlink(std::string_view name, std::string_view target) {
    add(name, {reinterpret_cast<const std::uint8_t*>(target.data()), target.size()}, 0120755, false);
}

void ZipWriter::finish() {
    if (finished_) return;
    const std::uint64_t directory_start = offset_;
    std::vector<std::uint8_t> central;
    for (const Entry& entry : entries_) {
        put32(central, kCentralSignature);
        put16(central, kVersionMadeByUnix);
        put16(central, 20);
        put16(central, kUtf8Names);
        put16(central, entry.method);
        put16(central, entry.time);
        put16(central, entry.date);
        put32(central, entry.crc);
        put32(central, entry.compressed);
        put32(central, entry.size);
        put16(central, static_cast<std::uint16_t>(entry.name.size()));
        put16(central, 0);  // extra
        put16(central, 0);  // comment
        put16(central, 0);  // disk
        put16(central, 0);  // internal attributes
        put32(central, entry.external);
        put32(central, entry.offset);
        central.insert(central.end(), entry.name.begin(), entry.name.end());
    }
    if (directory_start + central.size() > kMax32) {
        throw ZipError("the archive is too large for the zip format used here");
    }
    write(central.data(), central.size());

    std::vector<std::uint8_t> end;
    put32(end, kEndSignature);
    put16(end, 0);
    put16(end, 0);
    put16(end, static_cast<std::uint16_t>(entries_.size()));
    put16(end, static_cast<std::uint16_t>(entries_.size()));
    put32(end, static_cast<std::uint32_t>(central.size()));
    put32(end, static_cast<std::uint32_t>(directory_start));
    put16(end, 0);
    write(end.data(), end.size());
    file_.flush();
    if (!file_) throw ZipError("cannot write " + to_utf8(path_.wstring()));
    file_.close();
    finished_ = true;
}

// ---- reader ---------------------------------------------------------------

ZipReader::ZipReader(const fs::path& path) : path_(path) {
    file_.open(path, std::ios::binary);
    if (!file_) throw ZipError("cannot open " + to_utf8(path.wstring()));
    file_.seekg(0, std::ios::end);
    const std::uint64_t length = static_cast<std::uint64_t>(file_.tellg());
    if (length < 22) throw ZipError("not a zip file");

    // The end record is in the last 64 KB (it can carry a comment).
    const std::uint64_t tail_size = std::min<std::uint64_t>(length, 22 + 0xFFFF);
    std::vector<std::uint8_t> tail(static_cast<std::size_t>(tail_size));
    file_.seekg(static_cast<std::streamoff>(length - tail_size));
    file_.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tail.size()));
    if (!file_) throw ZipError("cannot read the zip file");
    std::size_t end_at = std::string::npos;
    for (std::size_t i = tail.size() - 22 + 1; i-- > 0;) {
        if (get32(tail.data() + i) == kEndSignature) {
            end_at = i;
            break;
        }
    }
    if (end_at == std::string::npos) throw ZipError("not a zip file (no end record)");
    const std::uint8_t* end = tail.data() + end_at;
    const std::uint32_t count = get16(end + 10);
    const std::uint32_t directory_size = get32(end + 12);
    const std::uint32_t directory_offset = get32(end + 16);
    if (count == 0xFFFF || directory_size == 0xFFFFFFFF || directory_offset == 0xFFFFFFFF) {
        throw ZipError("Zip64 archives are not supported");
    }
    if (std::uint64_t{directory_offset} + directory_size > length) {
        throw ZipError("the zip directory is outside the file");
    }

    std::vector<std::uint8_t> directory(directory_size);
    file_.seekg(directory_offset);
    file_.read(reinterpret_cast<char*>(directory.data()), static_cast<std::streamsize>(directory.size()));
    if (!file_) throw ZipError("cannot read the zip directory");

    std::size_t at = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        if (at + 46 > directory.size() || get32(directory.data() + at) != kCentralSignature) {
            throw ZipError("the zip directory is damaged");
        }
        const std::uint8_t* p = directory.data() + at;
        const std::size_t name_size = get16(p + 28);
        const std::size_t extra_size = get16(p + 30);
        const std::size_t comment_size = get16(p + 32);
        if (at + 46 + name_size + extra_size + comment_size > directory.size()) {
            throw ZipError("the zip directory is damaged");
        }
        Entry entry;
        entry.name.assign(reinterpret_cast<const char*>(p + 46), name_size);
        entry.method = get16(p + 10);
        entry.crc = get32(p + 16);
        entry.compressed_size = get32(p + 20);
        entry.size = get32(p + 24);
        entry.local_offset = get32(p + 42);
        if ((get16(p + 4) >> 8) == 3) entry.unix_mode = get32(p + 38) >> 16;
        if (entry.method != 0 && entry.method != 8) {
            throw ZipError(std::format("'{}' uses unsupported compression method {}", entry.name,
                                       entry.method));
        }
        entries_.push_back(std::move(entry));
        at += 46 + name_size + extra_size + comment_size;
    }
}

const ZipReader::Entry* ZipReader::find(std::string_view name) const {
    const auto it = std::find_if(entries_.begin(), entries_.end(),
                                 [&](const Entry& entry) { return entry.name == name; });
    return it == entries_.end() ? nullptr : &*it;
}

std::vector<std::uint8_t> ZipReader::read(const Entry& entry) {
    std::uint8_t header[30];
    file_.clear();
    file_.seekg(static_cast<std::streamoff>(entry.local_offset));
    file_.read(reinterpret_cast<char*>(header), sizeof header);
    if (!file_ || get32(header) != kLocalSignature) {
        throw ZipError("'" + entry.name + "' has a damaged header");
    }
    const std::uint64_t data_at = entry.local_offset + 30 + get16(header + 26) + get16(header + 28);
    std::vector<std::uint8_t> packed(static_cast<std::size_t>(entry.compressed_size));
    file_.seekg(static_cast<std::streamoff>(data_at));
    file_.read(reinterpret_cast<char*>(packed.data()), static_cast<std::streamsize>(packed.size()));
    if (!file_) throw ZipError("'" + entry.name + "' is truncated");

    std::vector<std::uint8_t> data;
    if (entry.method == 0) {
        data = std::move(packed);
    } else {
        data.resize(static_cast<std::size_t>(entry.size));
        const std::size_t produced =
            data.empty() ? 0
                         : tinfl_decompress_mem_to_mem(data.data(), data.size(), packed.data(),
                                                       packed.size(), 0);
        if (produced != data.size()) throw ZipError("'" + entry.name + "' cannot be decompressed");
    }
    if (data.size() != entry.size ||
        static_cast<std::uint32_t>(mz_crc32(MZ_CRC32_INIT, data.data(), data.size())) != entry.crc) {
        throw ZipError("'" + entry.name + "' fails its checksum");
    }
    return data;
}

void ZipReader::extract_all(const fs::path& directory) {
    for (const Entry& entry : entries_) {
        if (!is_safe_zip_name(entry.name)) {
            throw ZipError("refusing to extract '" + entry.name + "': it points outside the folder");
        }
    }
    fs::create_directories(directory);
    for (const Entry& entry : entries_) {
        const fs::path target = directory / to_wide(entry.name);
        if (entry.is_directory()) {
            fs::create_directories(target);
            continue;
        }
        fs::create_directories(target.parent_path());
        // Symlinks become small files holding their target; Windows cannot be
        // trusted to create links, and nothing here follows them.
        write_file(target, read(entry));
    }
}

}  // namespace winx::build
