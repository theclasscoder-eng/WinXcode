#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// Zip files as iOS wants them: Unix permission bits and symlinks survive, names
// are UTF-8, and nothing needs Zip64 (an .ipa over 4 GB is refused).
namespace winx::build {

class ZipError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class ZipWriter {
public:
    // Creates (or replaces) the file. If finish() is never reached the partial
    // file is deleted again.
    explicit ZipWriter(const std::filesystem::path& output);
    ~ZipWriter();
    ZipWriter(const ZipWriter&) = delete;
    ZipWriter& operator=(const ZipWriter&) = delete;

    // `name` uses forward slashes and no leading slash.
    void add_directory(std::string_view name, std::uint32_t mode = 0755);
    void add_file(std::string_view name, std::span<const std::uint8_t> data,
                  std::uint32_t mode = 0644);
    void add_symlink(std::string_view name, std::string_view target);
    // Writes the central directory and closes the file.
    void finish();

private:
    struct Entry;
    void add(std::string_view name, std::span<const std::uint8_t> data, std::uint32_t unix_mode,
             bool compress);
    void write(const void* data, std::size_t size);

    std::filesystem::path path_;
    std::ofstream file_;
    std::vector<Entry> entries_;
    std::uint64_t offset_ = 0;
    bool finished_ = false;
};

class ZipReader {
public:
    struct Entry {
        std::string name;
        std::uint64_t size = 0;
        std::uint64_t compressed_size = 0;
        std::uint32_t crc = 0;
        std::uint32_t unix_mode = 0;  // 0 when the archive was not made on Unix
        std::uint16_t method = 0;     // 0 stored, 8 deflated
        std::uint64_t local_offset = 0;
        bool is_directory() const { return !name.empty() && name.back() == '/'; }
        bool is_symlink() const { return (unix_mode & 0170000) == 0120000; }
    };

    explicit ZipReader(const std::filesystem::path& path);
    const std::vector<Entry>& entries() const noexcept { return entries_; }
    const Entry* find(std::string_view name) const;
    // The entry's bytes, checked against its CRC.
    std::vector<std::uint8_t> read(const Entry& entry);
    // Writes every entry under `directory`. Names that would land outside it
    // ("../x", absolute paths, drive letters) are refused before anything is
    // written.
    void extract_all(const std::filesystem::path& directory);

private:
    std::filesystem::path path_;
    std::ifstream file_;
    std::vector<Entry> entries_;
};

// Whether a zip entry name stays inside the directory it is extracted to.
bool is_safe_zip_name(std::string_view name);

}  // namespace winx::build
