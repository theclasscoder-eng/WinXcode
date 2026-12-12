#pragma once

#include <filesystem>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "winx/socket.hpp"

// Running child processes with captured output.
namespace winx::process {

class ProcessError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct Options {
    std::filesystem::path working_directory;
    // Added to, or replacing entries of, the parent's environment.
    std::vector<std::pair<std::string, std::string>> environment;
    // Called for every line of combined stdout and stderr, without the line ending.
    std::function<void(std::string_view line)> on_line;
    // Requesting stop terminates the child and everything it started.
    std::stop_token stop;
};

struct Result {
    int exit_code = 0;
    bool cancelled = false;
    std::string output;  // everything the child wrote

    bool ok() const noexcept { return !cancelled && exit_code == 0; }
};

// Runs `executable` with `arguments` and waits for it to finish. Throws
// ProcessError if the process cannot be started.
Result run(const std::filesystem::path& executable, const std::vector<std::string>& arguments,
           const Options& options = {});

// A long-running child that is talked to over its standard streams, such as a
// language server or a debug adapter. Writing goes to its stdin and reading
// comes from its stdout, so it can be used wherever a net::Stream is expected.
// Its stderr is delivered line by line to `on_stderr` from a helper thread.
class Child : public net::Stream {
public:
    struct Spawn {
        std::filesystem::path working_directory;
        std::vector<std::pair<std::string, std::string>> environment;
        std::function<void(std::string_view line)> on_stderr;
    };

    // Throws ProcessError if the process cannot be started.
    static std::unique_ptr<Child> start(const std::filesystem::path& executable,
                                        const std::vector<std::string>& arguments,
                                        const Spawn& spawn = {});
    ~Child() override;
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;

    void send_all(std::span<const std::uint8_t> data) override;
    // Returns 0 once the child has closed its stdout.
    std::size_t recv_some(std::span<std::uint8_t> out) override;
    bool wait_readable(std::chrono::milliseconds timeout) override;

    // Closes the child's stdin, which most servers take as a request to exit.
    void close_input();
    bool running() const;
    // Waits up to `timeout` for the child to exit; true if it did.
    bool wait_for_exit(std::chrono::milliseconds timeout);
    // Ends the child and everything it started.
    void terminate();
    // Exit code once it has exited, otherwise nullopt.
    std::optional<int> exit_code() const;

private:
    struct Impl;
    explicit Child(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

// Quotes one argument the way CommandLineToArgvW and the MSVC runtime parse it.
std::string quote_argument(std::string_view argument);

// First match for `name` in the directories of %PATH%.
std::optional<std::filesystem::path> find_on_path(std::wstring_view name);

}  // namespace winx::process
