#include <cstdlib>
#include <memory>
#include "winx/debug_services.hpp"

#include <algorithm>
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

namespace {

// A debugserver stream that keeps the tunnel (and the discovery connection that
// went with it) alive: destroyed in the opposite order they were opened.
class TunnelledDebugServer final : public net::Stream {
public:
    TunnelledDebugServer(RemoteDeviceSession session, std::unique_ptr<net::Stream> stream)
        : session_(std::move(session)), stream_(std::move(stream)) {}
    ~TunnelledDebugServer() override {
        stream_.reset();
        session_.discovery.reset();
        session_.tunnel.reset();
    }

    void send_all(std::span<const std::uint8_t> data) override { stream_->send_all(data); }
    std::size_t recv_some(std::span<std::uint8_t> out) override { return stream_->recv_some(out); }
    bool wait_readable(std::chrono::milliseconds timeout) override {
        return stream_->wait_readable(timeout);
    }

private:
    RemoteDeviceSession session_;
    std::unique_ptr<net::Stream> stream_;
};

}  // namespace

RemoteDeviceSession open_remote_session(DeviceConnection& device) {
    const int major = ios_major_version(device);
    const std::string version = major > 0 ? "iOS " + std::to_string(major) : "this device";

    std::unique_ptr<net::Stream> link;
    try {
        link = device.start_service(kCoreDeviceProxyService);
    } catch (const std::exception& error) {
        throw DebugError(
            "cannot open the CoreDevice tunnel that " + version +
            " needs for debugging (the device said: " + error.what() +
            "). Connect the device with a USB cable, unlock it, and check that Developer Mode is "
            "on (`winx device devmode`); the tunnel is not available over Wi-Fi on every device.");
    }

    RemoteDeviceSession session;
    try {
        session.tunnel = CoreDeviceTunnel::start(std::move(link));
        session.discovery = std::make_unique<RemoteXpcConnection>(
            session.tunnel->connect(session.tunnel->parameters().rsd_port));
        session.info = discover_services(*session.discovery,
                                         discovery_host_uuid(device.pair_record().host_id));
    } catch (const DebugError&) {
        throw;
    } catch (const std::exception& error) {
        throw DebugError(std::string("the CoreDevice tunnel to the device failed: ") + error.what());
    }
    return session;
}

std::unique_ptr<net::Stream> open_debugserver(DeviceConnection& device) {
    const int major = ios_major_version(device);
    if (major >= 17) {
        RemoteDeviceSession session = open_remote_session(device);
        const RsdService* proxy = session.info.find(kDebugProxyService);
        if (!proxy) {
            bool mounted = true;
            try {
                mounted = developer_image_mounted(device);
            } catch (const std::exception&) {
            }
            if (!mounted) {
                throw DebugError(
                    "the device does not offer a debugging service because no developer disk image "
                    "is mounted. iOS 17 and later use a personalized image; mount it (for example "
                    "with `ideviceimagemounter` or from Xcode) and try again.");
            }
            throw DebugError(
                "the device does not offer a debugging service (" +
                std::to_string(session.info.services.size()) +
                " other services were listed). Check that Developer Mode is on (`winx device "
                "devmode`) and that the developer disk image is mounted, then try again.");
        }
        try {
            std::unique_ptr<net::Stream> stream = session.tunnel->connect(proxy->port);
            return std::make_unique<TunnelledDebugServer>(std::move(session), std::move(stream));
        } catch (const std::exception& error) {
            throw DebugError(std::string("cannot reach the device's debugging service: ") + error.what());
        }
    }

    try {
        return device.start_service(kDebugServerService);
    } catch (const std::exception& error) {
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
