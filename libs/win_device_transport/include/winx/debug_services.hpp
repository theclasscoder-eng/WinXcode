#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>

#include "winx/core_device_tunnel.hpp"
#include "winx/lockdown.hpp"
#include "winx/remote_xpc.hpp"
#include "winx/socket.hpp"

// Debugging an app on the device: reaching debugserver, and a loopback
// listener that hands its conversation to LLDB.
namespace winx::device {

class DebugError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr const char* kDebugServerService = "com.apple.debugserver";
inline constexpr const char* kImageMounterService = "com.apple.mobile.mobile_image_mounter";
// iOS 17 and later: debugserver sits behind this service of the CoreDevice tunnel.
inline constexpr const char* kDebugProxyService = "com.apple.internal.dt.remote.debugproxy";

// Whether a developer disk image (or, on newer iOS, the personalized one) is
// mounted. debugserver lives on that image, so it is the first thing to check
// when the service will not start.
bool developer_image_mounted(DeviceConnection& device);

// First part of the device's ProductVersion, 0 if unknown.
int ios_major_version(DeviceConnection& device);

// An open CoreDevice tunnel (iOS 17 and later) and what the device's
// service-discovery port said was reachable through it.
struct RemoteDeviceSession {
    std::shared_ptr<CoreDeviceTunnel> tunnel;
    // The discovery connection stays open for as long as the session is used:
    // a device may close its service ports when it goes away.
    std::unique_ptr<RemoteXpcConnection> discovery;
    RsdInfo info;
};

// Opens the CoreDevice tunnel and runs service discovery. Throws DebugError
// with something to act on.
RemoteDeviceSession open_remote_session(DeviceConnection& device);

// Starts debugserver and returns the raw conversation. Throws DebugError with
// something to act on: mount the image, turn on Developer Mode, or that the
// device cannot be reached. iOS 16 and earlier start debugserver as a
// lockdown service; iOS 17 and later reach it through the CoreDevice tunnel,
// and the returned stream keeps that tunnel open until it is destroyed.
std::unique_ptr<net::Stream> open_debugserver(DeviceConnection& device);

// Listens on 127.0.0.1, waits for one debugger to connect, and copies bytes
// both ways between it and the device until either side closes.
class DebugRelay {
public:
    // Called with every chunk crossing the relay, for diagnosing a session.
    using Trace = std::function<void(bool from_device, std::string_view bytes)>;

    explicit DebugRelay(std::unique_ptr<net::Stream> device, Trace trace = {},
                        std::chrono::milliseconds connect_timeout = std::chrono::seconds(60));
    ~DebugRelay();
    DebugRelay(const DebugRelay&) = delete;
    DebugRelay& operator=(const DebugRelay&) = delete;

    std::uint16_t port() const noexcept { return port_; }
    bool client_connected() const noexcept { return connected_; }
    // True once the debugger or the device closed, or nobody connected in time.
    bool finished() const noexcept { return finished_; }
    // Why it finished, empty while running or after a normal close.
    std::string failure() const;
    void stop();

private:
    void run(std::stop_token stop);

    std::unique_ptr<net::Stream> device_;
    Trace trace_;
    std::chrono::milliseconds connect_timeout_;
    std::uint16_t port_ = 0;
    std::atomic<bool> connected_{false};
    std::atomic<bool> finished_{false};
    mutable std::mutex mutex_;
    std::string failure_;
    std::optional<net::TcpListener> listener_;
    std::jthread thread_;
};

}  // namespace winx::device
