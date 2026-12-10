#include "commands.hpp"

#include <windows.h>

#include <chrono>
#include <format>
#include <iostream>

#include "winx/codesign.hpp"
#include "winx/device_services.hpp"
#include "winx/ipa.hpp"
#include "winx/lockdown.hpp"
#include "winx/text.hpp"

namespace winx::cli {
namespace {

HANDLE g_stop = nullptr;

BOOL WINAPI on_control(DWORD) {
    SetEvent(g_stop);
    return TRUE;
}

void warn_about_developer_mode(device::DeviceConnection& connection) {
    const auto enabled = device::developer_mode_enabled(connection);
    if (enabled && !*enabled) {
        std::cout << "Note: Developer Mode is off on this device, so the app will install but "
                     "not launch.\n"
                     "      Run `winx device devmode --reveal`, then turn it on under Settings > "
                     "Privacy & Security.\n";
    }
}

template <class Action>
int with_device(const DeviceOptions& options, Action action) {
    try {
        const auto preference = device::parse_connection_preference(options.connection);
        if (!preference) {
            std::cerr << "error: --connection must be auto, usb or wifi\n";
            return 1;
        }
        device::DeviceConnection connection = device::DeviceConnection::open(
            device::UsbmuxEndpoint{options.host, options.port}, options.udid, *preference);
        return action(connection);
    } catch (const net::SocketError& error) {
        std::cerr << "error: " << error.what() << '\n';
    } catch (const device::LockdownError& error) {
        std::cerr << "error: " << error.what() << '\n';
    } catch (const device::InstallError& error) {
        std::cerr << "error: " << error.what() << '\n';
    } catch (const device::AfcError& error) {
        std::cerr << "error: " << error.what() << '\n';
    }
    return 1;
}

}  // namespace

namespace {

int install_ipa_file(const DeviceOptions& options, const std::filesystem::path& ipa) {
    try {
        const engine::IpaInfo info = engine::inspect_ipa(ipa);
        if (!info.problems.empty()) {
            std::cerr << "error: the .ipa is not installable:\n";
            for (const std::string& problem : info.problems) std::cerr << "  " << problem << '\n';
            return 1;
        }
        if (info.profile_kind == "app-store") {
            std::cerr << "error: this .ipa is signed for the App Store and cannot be installed on a "
                         "device directly; upload it to App Store Connect and use TestFlight, or "
                         "export it ad-hoc\n";
            return 1;
        }
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
    return with_device(options, [&](device::DeviceConnection& connection) {
        std::cout << "Installing on " << connection.device().udid << '\n';
        std::string last_stage;
        device::install_ipa(connection, ipa, [&](const std::string& stage, int percent) {
            if (stage == "Uploading") {
                std::cout << std::format("\rUploading {:3}%", percent) << std::flush;
                if (percent == 100) std::cout << '\n';
            } else if (stage != last_stage) {
                std::cout << stage << (percent >= 0 ? std::format(" ({}%)", percent) : "") << '\n';
            }
            last_stage = stage;
        });
        std::cout << "Installed.\n";
        warn_about_developer_mode(connection);
        return 0;
    });
}

}  // namespace

int run_install(const DeviceOptions& options) {
    const std::filesystem::path bundle = to_wide(options.target);
    if (std::filesystem::is_regular_file(bundle)) return install_ipa_file(options, bundle);
    if (!std::filesystem::is_directory(bundle)) {
        std::cerr << "error: " << options.target << " is neither an .app bundle directory nor an .ipa\n";
        return 1;
    }
    // Catch an unsigned or stale bundle here rather than as a terse device error.
    const auto problems = codesign::verify_bundle(bundle);
    if (!problems.empty()) {
        std::cerr << "error: the bundle's signature is not consistent; sign it again with "
                     "`winx sign`:\n";
        for (const std::string& problem : problems) std::cerr << "  " << problem << '\n';
        return 1;
    }

    return with_device(options, [&](device::DeviceConnection& connection) {
        std::cout << "Installing on " << connection.device().udid << '\n';
        std::string last_stage;
        device::install_app(connection, bundle, [&](const std::string& stage, int percent) {
            if (stage == "Uploading") {
                std::cout << std::format("\rUploading {:3}%", percent) << std::flush;
                if (percent == 100) std::cout << '\n';
            } else if (stage != last_stage) {
                std::cout << stage << (percent >= 0 ? std::format(" ({}%)", percent) : "") << '\n';
            }
            last_stage = stage;
        });
        std::cout << "Installed.\n";
        warn_about_developer_mode(connection);
        return 0;
    });
}

int run_uninstall(const DeviceOptions& options) {
    return with_device(options, [&](device::DeviceConnection& connection) {
        device::uninstall_app(connection, options.target);
        std::cout << "Removed " << options.target << '\n';
        return 0;
    });
}

int run_apps(const DeviceOptions& options) {
    return with_device(options, [&](device::DeviceConnection& connection) {
        for (const device::InstalledApp& app : device::list_apps(connection)) {
            std::cout << std::format("{}  {}  {}\n", app.bundle_id, app.version, app.name);
        }
        return 0;
    });
}

int run_devmode(const DeviceOptions& options) {
    return with_device(options, [&](device::DeviceConnection& connection) {
        const auto enabled = device::developer_mode_enabled(connection);
        if (!enabled) {
            std::cout << "This device does not have a Developer Mode setting (iOS 15 or earlier).\n";
            return 0;
        }
        std::cout << "Developer Mode is " << (*enabled ? "on" : "off") << ".\n";
        if (!*enabled && options.reveal) {
            device::reveal_developer_mode(connection);
            std::cout << "The switch is now visible under Settings > Privacy & Security > "
                         "Developer Mode. Turning it on restarts the device.\n";
        }
        return 0;
    });
}

int run_wifi(const DeviceOptions& options) {
    return with_device(options, [&](device::DeviceConnection& connection) {
        const bool before = device::wifi_connections_enabled(connection);
        if (options.wifi_state == "on" || options.wifi_state == "off") {
            const bool want = options.wifi_state == "on";
            if (before != want) device::set_wifi_connections(connection, want);
            // Read it back: the device is the authority on whether it took.
            const bool after = device::wifi_connections_enabled(connection);
            std::cout << "Wi-Fi connections are " << (after ? "on" : "off") << " for "
                      << connection.device().udid << ".\n";
            if (after != want) {
                std::cerr << "error: the device did not accept the change\n";
                return 1;
            }
            if (want) {
                std::cout << "Keep the phone unlocked and on the same network as this PC. Apple "
                             "Devices or iTunes must also have \"Show this iPhone when on "
                             "Wi-Fi\" ticked, and Bonjour must be installed.\n"
                             "Then `winx devices` lists it as Wi-Fi, and `--connection wifi` "
                             "selects it.\n";
            }
            return 0;
        }
        std::cout << "Wi-Fi connections are " << (before ? "on" : "off") << " for "
                  << connection.device().udid << ".\n";
        return 0;
    });
}

int run_log(const DeviceOptions& options) {
    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(on_control, TRUE);
    const int result = with_device(options, [&](device::DeviceConnection& connection) {
        device::SyslogStream log = device::SyslogStream::open(connection);
        while (WaitForSingleObject(g_stop, 0) != WAIT_OBJECT_0) {
            if (const auto line = log.read_line(std::chrono::milliseconds(250))) {
                std::cout << *line << '\n';
            }
        }
        return 0;
    });
    SetConsoleCtrlHandler(on_control, FALSE);
    CloseHandle(g_stop);
    return result;
}

}  // namespace winx::cli
