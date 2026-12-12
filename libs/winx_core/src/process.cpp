#include "winx/process.hpp"

#include <windows.h>

#include <algorithm>
#include <map>
#include <thread>

#include "winx/text.hpp"

namespace winx::process {
namespace {

struct HandleCloser {
    HANDLE handle = nullptr;
    ~HandleCloser() {
        if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    }
};

// A Unicode environment block: the parent's variables with overrides applied.
std::wstring environment_block(const std::vector<std::pair<std::string, std::string>>& overrides) {
    // Windows treats variable names case-insensitively.
    const auto less = [](const std::wstring& a, const std::wstring& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    };
    std::map<std::wstring, std::wstring, decltype(less)> variables(less);
    if (wchar_t* block = GetEnvironmentStringsW()) {
        for (const wchar_t* entry = block; *entry; entry += wcslen(entry) + 1) {
            const std::wstring_view text(entry);
            // Entries such as "=C:=C:\dir" start with '=' and are kept verbatim.
            const auto equals = text.find(L'=', 1);
            if (equals == std::wstring_view::npos) continue;
            variables[std::wstring(text.substr(0, equals))] = std::wstring(text.substr(equals + 1));
        }
        FreeEnvironmentStringsW(block);
    }
    for (const auto& [name, value] : overrides) variables[to_wide(name)] = to_wide(value);

    std::wstring out;
    for (const auto& [name, value] : variables) {
        out += name;
        out += L'=';
        out += value;
        out += L'\0';
    }
    out += L'\0';
    return out;
}

}  // namespace

std::string quote_argument(std::string_view argument) {
    if (!argument.empty() && argument.find_first_of(" \t\n\v\"") == std::string_view::npos) {
        return std::string(argument);
    }
    std::string out = "\"";
    std::size_t backslashes = 0;
    for (const char c : argument) {
        if (c == '\\') {
            ++backslashes;
            continue;
        }
        if (c == '"') {
            // Backslashes before a quote must be doubled, and the quote escaped.
            out.append(backslashes * 2 + 1, '\\');
        } else {
            out.append(backslashes, '\\');
        }
        backslashes = 0;
        out += c;
    }
    out.append(backslashes * 2, '\\');  // those before the closing quote
    out += '"';
    return out;
}

std::optional<std::filesystem::path> find_on_path(std::wstring_view name) {
    const std::wstring file(name);
    wchar_t buffer[MAX_PATH * 4];
    const DWORD length = SearchPathW(nullptr, file.c_str(), nullptr,
                                     static_cast<DWORD>(std::size(buffer)), buffer, nullptr);
    if (length == 0 || length >= std::size(buffer)) return std::nullopt;
    return std::filesystem::path(std::wstring(buffer, length));
}

Result run(const std::filesystem::path& executable, const std::vector<std::string>& arguments,
           const Options& options) {
    std::string command = quote_argument(to_utf8(executable.wstring()));
    for (const std::string& argument : arguments) command += " " + quote_argument(argument);
    std::wstring command_line = to_wide(command);

    SECURITY_ATTRIBUTES inheritable{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HandleCloser read_end;
    HandleCloser write_end;
    if (!CreatePipe(&read_end.handle, &write_end.handle, &inheritable, 0)) {
        throw ProcessError("cannot create a pipe: " + win32_error_message(GetLastError()));
    }
    SetHandleInformation(read_end.handle, HANDLE_FLAG_INHERIT, 0);
    HandleCloser null_input{CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        &inheritable, OPEN_EXISTING, 0, nullptr)};

    // The job makes sure grandchildren (swift-build starts many) die with us.
    HandleCloser job{CreateJobObjectW(nullptr, nullptr)};
    if (job.handle) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job.handle, JobObjectExtendedLimitInformation, &limits,
                                sizeof(limits));
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = null_input.handle;
    startup.hStdOutput = write_end.handle;
    startup.hStdError = write_end.handle;

    std::wstring environment = environment_block(options.environment);
    const std::wstring directory = options.working_directory.wstring();
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                        environment.data(), directory.empty() ? nullptr : directory.c_str(),
                        &startup, &info)) {
        throw ProcessError("cannot start " + to_utf8(executable.wstring()) + ": " +
                           win32_error_message(GetLastError()));
    }
    HandleCloser process{info.hProcess};
    HandleCloser thread{info.hThread};
    if (job.handle) AssignProcessToJobObject(job.handle, info.hProcess);
    ResumeThread(info.hThread);
    // Close our copy so the pipe reports EOF once the child side is gone.
    CloseHandle(write_end.handle);
    write_end.handle = nullptr;

    Result result;
    std::string pending;
    const auto flush_lines = [&](bool final) {
        std::size_t start = 0;
        for (;;) {
            const auto end = pending.find('\n', start);
            if (end == std::string::npos) break;
            std::string_view line(pending.data() + start, end - start);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (options.on_line) options.on_line(line);
            start = end + 1;
        }
        pending.erase(0, start);
        if (final && !pending.empty()) {
            if (options.on_line) options.on_line(pending);
            pending.clear();
        }
    };

    char buffer[8192];
    for (;;) {
        if (options.stop.stop_requested()) {
            result.cancelled = true;
            if (job.handle) {
                TerminateJobObject(job.handle, 1);
            } else {
                TerminateProcess(info.hProcess, 1);
            }
            break;
        }
        DWORD available = 0;
        if (!PeekNamedPipe(read_end.handle, nullptr, 0, nullptr, &available, nullptr)) break;  // EOF
        if (available == 0) {
            if (WaitForSingleObject(info.hProcess, 25) == WAIT_OBJECT_0) {
                // The child exited; drain whatever it wrote last.
                if (!PeekNamedPipe(read_end.handle, nullptr, 0, nullptr, &available, nullptr) ||
                    available == 0) {
                    break;
                }
            }
            continue;
        }
        DWORD read = 0;
        if (!ReadFile(read_end.handle, buffer, std::min<DWORD>(available, sizeof(buffer)), &read,
                      nullptr) ||
            read == 0) {
            break;
        }
        result.output.append(buffer, read);
        pending.append(buffer, read);
        flush_lines(false);
    }
    flush_lines(true);

    WaitForSingleObject(info.hProcess, result.cancelled ? 5000 : INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(info.hProcess, &exit_code);
    result.exit_code = static_cast<int>(exit_code);
    return result;
}

struct Child::Impl {
    HANDLE process = nullptr;
    HANDLE job = nullptr;
    HANDLE input = nullptr;   // our write end of the child's stdin
    HANDLE output = nullptr;  // our read end of the child's stdout
    HANDLE errors = nullptr;  // our read end of the child's stderr
    std::jthread stderr_thread;

    ~Impl() {
        // Dropping the job takes the whole process tree with it.
        if (job) {
            TerminateJobObject(job, 1);
            CloseHandle(job);
        } else if (process) {
            TerminateProcess(process, 1);
        }
        // The reader ends when the child's side of the pipe closes; join it
        // before its handle goes away.
        stderr_thread = std::jthread();
        if (input) CloseHandle(input);
        if (output) CloseHandle(output);
        if (errors) CloseHandle(errors);
        if (process) CloseHandle(process);
    }
};

Child::Child(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Child::~Child() = default;

std::unique_ptr<Child> Child::start(const std::filesystem::path& executable,
                                    const std::vector<std::string>& arguments,
                                    const Spawn& spawn) {
    std::string command = quote_argument(to_utf8(executable.wstring()));
    for (const std::string& argument : arguments) command += " " + quote_argument(argument);
    std::wstring command_line = to_wide(command);

    SECURITY_ATTRIBUTES inheritable{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HandleCloser in_read, in_write, out_read, out_write, err_read, err_write;
    if (!CreatePipe(&in_read.handle, &in_write.handle, &inheritable, 0) ||
        !CreatePipe(&out_read.handle, &out_write.handle, &inheritable, 0) ||
        !CreatePipe(&err_read.handle, &err_write.handle, &inheritable, 0)) {
        throw ProcessError("cannot create a pipe: " + win32_error_message(GetLastError()));
    }
    // The child must not inherit our ends.
    SetHandleInformation(in_write.handle, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_read.handle, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_read.handle, HANDLE_FLAG_INHERIT, 0);

    auto impl = std::make_unique<Impl>();
    impl->job = CreateJobObjectW(nullptr, nullptr);
    if (impl->job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(impl->job, JobObjectExtendedLimitInformation, &limits,
                                sizeof(limits));
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = in_read.handle;
    startup.hStdOutput = out_write.handle;
    startup.hStdError = err_write.handle;

    std::wstring environment = environment_block(spawn.environment);
    const std::wstring directory = spawn.working_directory.wstring();
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                        environment.data(), directory.empty() ? nullptr : directory.c_str(),
                        &startup, &info)) {
        throw ProcessError("cannot start " + to_utf8(executable.wstring()) + ": " +
                           win32_error_message(GetLastError()));
    }
    impl->process = info.hProcess;
    if (impl->job) AssignProcessToJobObject(impl->job, info.hProcess);
    ResumeThread(info.hThread);
    CloseHandle(info.hThread);

    impl->input = std::exchange(in_write.handle, nullptr);
    impl->output = std::exchange(out_read.handle, nullptr);
    impl->errors = std::exchange(err_read.handle, nullptr);
    // HandleCloser releases the child's ends when this function returns.

    if (spawn.on_stderr) {
        impl->stderr_thread = std::jthread([handle = impl->errors, sink = spawn.on_stderr] {
            std::string pending;
            char buffer[4096];
            DWORD read = 0;
            while (ReadFile(handle, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
                pending.append(buffer, read);
                std::size_t start = 0;
                for (auto end = pending.find('\n'); end != std::string::npos;
                     end = pending.find('\n', start)) {
                    std::string_view line(pending.data() + start, end - start);
                    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
                    sink(line);
                    start = end + 1;
                }
                pending.erase(0, start);
            }
            if (!pending.empty()) sink(pending);
        });
    }
    return std::unique_ptr<Child>(new Child(std::move(impl)));
}

void Child::send_all(std::span<const std::uint8_t> data) {
    if (!impl_->input) throw ProcessError("the child's input is closed");
    while (!data.empty()) {
        DWORD written = 0;
        if (!WriteFile(impl_->input, data.data(), static_cast<DWORD>(data.size()), &written,
                       nullptr)) {
            throw ProcessError("cannot write to the child: " + win32_error_message(GetLastError()));
        }
        data = data.subspan(written);
    }
}

std::size_t Child::recv_some(std::span<std::uint8_t> out) {
    DWORD read = 0;
    if (!ReadFile(impl_->output, out.data(), static_cast<DWORD>(out.size()), &read, nullptr)) {
        return 0;  // broken pipe: the child closed its stdout
    }
    return read;
}

bool Child::wait_readable(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        DWORD available = 0;
        // A closed pipe counts as readable: the next read reports end of stream.
        if (!PeekNamedPipe(impl_->output, nullptr, 0, nullptr, &available, nullptr)) return true;
        if (available > 0) return true;
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

void Child::close_input() {
    if (impl_->input) {
        CloseHandle(impl_->input);
        impl_->input = nullptr;
    }
}

bool Child::running() const { return WaitForSingleObject(impl_->process, 0) == WAIT_TIMEOUT; }

bool Child::wait_for_exit(std::chrono::milliseconds timeout) {
    return WaitForSingleObject(impl_->process, static_cast<DWORD>(timeout.count())) ==
           WAIT_OBJECT_0;
}

void Child::terminate() {
    if (impl_->job) {
        TerminateJobObject(impl_->job, 1);
    } else {
        TerminateProcess(impl_->process, 1);
    }
}

std::optional<int> Child::exit_code() const {
    DWORD code = 0;
    if (running() || !GetExitCodeProcess(impl_->process, &code)) return std::nullopt;
    return static_cast<int>(code);
}

}  // namespace winx::process
