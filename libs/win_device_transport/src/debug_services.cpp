#include <cstdlib>
#include <memory>
#include "winx/debug_services.hpp"

#include <array>
#include <mutex>
#include <optional>

#include "winx/plist.hpp"

namespace winx::device {

bool developer_image_mounted(DeviceConnection& device) {
    const std::unique_ptr<net::Stream> stream = device.start_service(kImageMounterService);
    for (const char* type : {"Developer", "Personalized"}) {
        lockdown_wire::write_message(
            *stream, plist::Dict{{"Command", "LookupImage"}, {"ImageType", std::string(type)}});
        const plist::Value reply = lockdown_wire::read_message(*stream);
        if (const plist::Value* signature = reply.find("ImageSignature")) {
            if (signature->is<plist::Array>() && !signature->as_array().empty()) return true;
        }
    }
    return false;
}

int ios_major_version(DeviceConnection& device) {
    try {
        const plist::Value value = device.get_value("ProductVersion");
        if (const auto* text = value.get_if<std::string>()) return std::atoi(text->c_str());
    } catch (const std::exception&) {
    }
    return 0;
}

std::unique_ptr<net::Stream> open_debugserver(DeviceConnection& device) {
    try {
        return device.start_service(kDebugServerService);
    } catch (const std::exception& error) {
        const int major = ios_major_version(device);
        if (major >= 17) {
            throw DebugError(
                "iOS 17 and later start debugserver only through a CoreDevice tunnel, which this "
                "tool does not set up yet; debugging works on devices running iOS 16 or earlier "
                "(the device said: " +
                std::string(error.what()) + ")");
        }
        bool mounted = true;
        try {
            mounted = developer_image_mounted(device);
        } catch (const std::exception&) {
        }
        if (!mounted) {
            throw DebugError(
                "debugserver is not available because no developer disk image is mounted on the "
                "device. Mount one (for example with `ideviceimagemounter` or from Xcode) and try "
                "again (the device said: " +
                std::string(error.what()) + ")");
        }
        throw DebugError(std::string("cannot start debugserver: ") + error.what() +
                         ". Check that Developer Mode is on (`winx device devmode`).");
    }
}

DebugRelay::DebugRelay(std::unique_ptr<net::Stream> device, Trace trace,
                       std::chrono::milliseconds connect_timeout)
    : device_(std::move(device)), trace_(std::move(trace)), connect_timeout_(connect_timeout) {
    listener_.emplace(net::TcpListener::bind_loopback());
    port_ = listener_->port();
    thread_ = std::jthread([this](std::stop_token stop) { run(stop); });
}

DebugRelay::~DebugRelay() { stop(); }

void DebugRelay::stop() {
    if (thread_.joinable()) {
        thread_.request_stop();
        thread_.join();
    }
}

std::string DebugRelay::failure() const {
    const std::lock_guard lock(mutex_);
    return failure_;
}

void DebugRelay::run(std::stop_token stop) {
    std::optional<net::Socket> client;
    try {
        // Wait for the debugger in short slices so stop() is prompt.
        const auto deadline = std::chrono::steady_clock::now() + connect_timeout_;
        while (!client && !stop.stop_requested()) {
            if (std::chrono::steady_clock::now() >= deadline) {
                throw DebugError("the debugger did not connect to the relay");
            }
            try {
                client.emplace(listener_->accept(std::chrono::milliseconds(200)));
            } catch (const net::SocketError& error) {
                if (error.code() != 10060) throw;  // WSAETIMEDOUT: keep waiting
            }
        }
        if (!client) {
            finished_ = true;
            return;
        }
        listener_.reset();  // one debugger per session
        connected_ = true;

        // One thread serves both directions: a TLS stream to the device must
        // not be read and written at the same time.
        std::array<std::uint8_t, 16384> buffer;
        const auto pump = [&](net::Stream& from, net::Stream& to, bool from_device) {
            if (!from.wait_readable(std::chrono::milliseconds(from_device ? 5 : 10))) return true;
            const std::size_t count = from.recv_some(buffer);
            if (count == 0) return false;
            if (trace_) {
                trace_(from_device, std::string_view(reinterpret_cast<const char*>(buffer.data()), count));
            }
            to.send_all(std::span<const std::uint8_t>(buffer.data(), count));
            return true;
        };
        while (!stop.stop_requested()) {
            if (!pump(*client, *device_, false)) break;
            if (!pump(*device_, *client, true)) break;
        }
    } catch (const net::ConnectionClosed&) {
        // Either end hung up in the middle of a message: the session is over.
    } catch (const std::exception& error) {
        const std::lock_guard lock(mutex_);
        failure_ = error.what();
    }
    finished_ = true;
}

}  // namespace winx::device
