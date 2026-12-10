<div align="center">

<!-- Logo: replace with docs/assets/logo.png (256x256) once available -->
<img src="docs/assets/logo.png" alt="WinXcode logo" width="128" height="128">

# WinXcode

**Build, sign and install iOS apps natively on Windows. No Mac, no WSL, no VM.**

[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows&logoColor=white)](#requirements)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)](CMakeLists.txt)
[![CMake](https://img.shields.io/badge/CMake-3.25%2B-064F8C?logo=cmake&logoColor=white)](CMakePresets.json)
[![Swift](https://img.shields.io/badge/Swift-6.4%2B-F05138?logo=swift&logoColor=white)](https://www.swift.org/install/windows/)
[![Version](https://img.shields.io/badge/version-0.2.0-blue)](CMakeLists.txt)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)

[Quick start](#quick-start) · [Commands](#commands) · [Sign-in modes](#two-ways-to-sign-in) · [Roadmap](#roadmap) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why WinXcode?

Shipping an iPhone app has always meant owning a Mac. **WinXcode** is a native Windows toolchain and
IDE, modelled on [xtool](https://github.com/xtool-org/xtool), that takes a SwiftUI project from
`winx new` to running on your iPhone over USB. It builds with Swift for Windows, signs with a C++20 code-signing
engine and installs through Apple Mobile Device Service. It runs on plain Windows, with no WSL,
virtual machine or POSIX layer.

## Key features

- **100% native Windows.** Written in C++20 with MSVC. It runs without WSL, Cygwin or a VM.
- **One-command dev loop.** `winx dev` builds, signs and installs on the attached iPhone.
- **Built-in code signing.** It signs `.app` bundles and Mach-O binaries, verifies signatures and supports ad-hoc signing.
- **Two sign-in modes.** Use an official App Store Connect API key, or an Apple ID with a free account.
- **Automatic provisioning.** `winx ds provision` registers the device and creates the bundle ID, certificate and profile.
- **iOS SDK from your own Xcode.** `winx sdk install Xcode.xip` builds the SDK bundle from your copy of Xcode.
- **Direct device access.** It handles usbmux, lockdown and pairing records, and can list apps, stream the live device log and toggle Developer Mode.
- **Lightweight IDE.** `winxcode.exe` is a Dear ImGui editor with Swift syntax highlighting and a Run button.
- **Secure key storage.** `.p8` keys go into the Windows key store as non-exportable, and passwords are never saved.

## Requirements

- Windows 10/11 x64
- Visual Studio 2022 with **Desktop development with C++** (MSVC, CMake, Windows SDK)
- Git (CMake fetches the pinned dependencies at configure time)
- Apple Devices or iTunes, which installs **Apple Mobile Device Service**
- To build apps: [Swift for Windows](https://www.swift.org/install/windows/) 6.4 or newer, and your own `Xcode.xip` from [developer.apple.com](https://developer.apple.com/download/)
- To sign and install: an Apple Developer account and an iPhone with **Developer Mode** turned on

## Installation

### Prebuilt (Windows x64)

Each tagged release on the [releases page](https://github.com/theclasscoder-eng/WinXcode/releases)
carries an installer, a portable zip and SHA-256 checksums. The binaries are **not code-signed**, so
Windows SmartScreen may ask you to confirm the first run.

| Route | Command |
|---|---|
| Installer | Run `WinXcode-<version>-setup.exe` (per user; tick "Add the winx command to PATH") |
| Scoop | `scoop bucket add winxcode https://github.com/theclasscoder-eng/WinXcode` then `scoop install winxcode` (works once a release exists and `bucket/winxcode.json` carries its hash; see [packaging/README.md](packaging/README.md)) |
| winget | `winget install WinXcode.WinXcode`, once the release's manifests have been submitted to winget-pkgs and accepted (see [packaging/README.md](packaging/README.md)) |
| Portable | Unzip `WinXcode-<version>-win64.zip` anywhere and run `bin\winx.exe` |

You still need Swift for Windows, an iOS SDK built from your own `Xcode.xip`, and Apple Mobile
Device Service; see [Requirements](#requirements).

### Build from source

From a **Developer PowerShell for VS 2022** prompt:

```powershell
git clone https://github.com/theclasscoder-eng/WinXcode.git
cd WinXcode
cmake --preset vs2022-x64
cmake --build build --config Release
ctest --test-dir build -C Release
```

The build writes these files to `build\bin\Release`:

| Binary | What it is |
|---|---|
| `winx.exe` | Command-line toolchain |
| `winxcode.exe` | IDE |
| `winx-ld64-shim.exe` | Linker shim, copied into the SDK bundle |

## Quick start

```powershell
winx setup                                  # what is installed and what is missing
winx auth login --mode key --key-id <ID> --issuer-id <ISSUER> --key AuthKey_<ID>.p8
winx sdk install C:\Downloads\Xcode.xip     # builds the iOS SDK bundle from your Xcode
winx new Hello
cd Hello
winx dev                                    # build, sign, install on the attached iPhone
```

You can also open the folder in the IDE with `winxcode.exe Hello` and press **Run**.

Over Wi-Fi, once the phone has been told to allow it (`winx device wifi on`, a one-time step over
USB), the same commands work without the cable. Add `--connection wifi` to insist on it.

## Commands

| Command | Purpose |
|---|---|
| `winx setup` | Check toolchain, SDK, sign-in, Apple Mobile Device Service and device |
| `winx devices [--watch] [-v] [--paired]` | Attached devices; live attach/detach; pairing records |
| `winx auth login --mode key\|password` | Sign in with an API key (official) or an Apple ID (unofficial) |
| `winx auth status`, `winx auth logout` | Show or remove the stored sign-in |
| `winx ds devices\|identifiers\|certificates\|profiles\|teams` | List developer account resources |
| `winx ds provision --bundle-id <id>` | Ensure device, bundle ID, certificate and profile exist |
| `winx sdk install <Xcode.xip>`, `winx sdk status` | Manage the iOS SDK bundle |
| `winx new <Name>` | Create a SwiftUI project (SwiftPM package + `xtool.yml`) |
| `winx build`, `winx dev` | Build only; or build, sign and install |
| `winx debug [--relay-only] [--lldb <path>]` | Build, install, start the app held at its first instruction and attach `lldb.exe` (iOS 16 and earlier) |
| `winx export [-m development\|ad-hoc\|app-store] [-o file.ipa]` | Build release, sign for distribution and write an `.ipa` |
| `winx ipa info <file.ipa>` | What an `.ipa` contains, who it is signed for, and whether its signature is consistent |
| `winx extension add <Name> [-k widget\|notification-service\|custom]` | Add an app extension target to the project |
| `winx sign <App.app> [--verify] [--adhoc]` | Code-sign a bundle or Mach-O, or check a signature |
| `winx install <App.app\|file.ipa>`, `winx uninstall <bundle-id>` | Install or remove an app (App Store `.ipa` files are refused: they cannot run on a device directly) |
| `winx device apps\|log\|devmode [--reveal]\|wifi [on\|off]` | Installed apps, live device log, Developer Mode, Wi-Fi connections |
| `winx --version` | The installed version |

## IDE features

`winxcode.exe` opens a Swift package and gives you:

- **Run** (Ctrl+R) and **Build** (Ctrl+B) with an Issues list that jumps to the offending line.
- **Code completion and diagnostics** from `sourcekit-lsp`, which ships with the Swift toolchain:
  completions in the editor (they appear as you type, or on Ctrl+Space) and error/warning squiggles.
  Completion for iOS-only APIs (UIKit, SwiftUI on iOS) needs sourcekit-lsp to be told about the iOS
  SDK; **Inspector > Code completion > Configure for iOS** writes `.sourcekit-lsp/config.json` for
  that (it never overwrites an existing file). The key names in that file were written from
  sourcekit-lsp's documentation without a Swift toolchain at hand; if completion does not see iOS
  APIs, check them against `sourcekit-lsp`'s configuration reference.
- **Debugging** (Debug menu, F5 start/continue, F9 breakpoint, F10/F11 step): builds, installs and
  launches the app under `lldb-dap`, stops at breakpoints and shows the call stack, variables and
  the app's output in the console's Debug tab. See [Debugging](#debugging) for what it needs.
- **App extensions**: Inspector > Extensions > Add Extension scaffolds a widget, notification
  service or custom extension and wires it into `xtool.yml` and `Package.swift`.
- **Export IPA** (Product menu): Ad Hoc, App Store or Development.
- **Wi-Fi**: a toggle in the Inspector's Device section; devices reachable both ways are listed once.

## App extensions and multi-target projects

`winx extension add HelloWidget` adds a library target to `Package.swift`, an `extensions:` entry to
`xtool.yml`, and starter sources and an `Info.plist` under `Sources/HelloWidget`. Each extension is
built, given its own bundle ID (`<app id>.HelloWidget`), its own provisioning profile, and signed
into `PlugIns/HelloWidget.appex` before the app itself. Extension kinds: `widget`,
`notification-service`, or `custom` with an explicit `--point` (an `NSExtensionPointIdentifier`).
Entitlements that need an App Group or similar must be set up in your developer account.

## Exporting an `.ipa`

```powershell
winx export --method ad-hoc          # for devices registered in your developer account
winx export --method app-store       # for App Store Connect / TestFlight
winx export --method development     # signed for the attached device, debuggable
winx ipa info .build\winx\export\Hello.ipa
```

Exports build the release configuration and sign with a distribution certificate and the matching
profile (`get-task-allow` is forced off, whatever your entitlements file says). The finished archive is
re-opened and its signature checked before the command reports success.

> [!IMPORTANT]
> Apple's Apple-ID developer service only issues **development** certificates. Ad-hoc and App Store
> exports therefore need an **App Store Connect API key** (`winx auth login --mode key`) on a paid
> developer account; with an Apple-ID sign-in the command stops and says so. WinXcode does not upload
> to App Store Connect: use Apple's Transporter (or `altool` / the App Store Connect API) with the
> `.ipa`. The `.ipa` writer has no Zip64 support, so archives are limited to 4 GB and 65,535 files.

## Debugging

`winx debug` (and Debug > Start Debugging in the IDE) builds and installs the app, starts it under the
device's `debugserver` held at its first instruction, and hands the conversation to LLDB through a
loopback relay: `lldb.exe` from the command line, or `lldb-dap.exe` from the IDE. Both come with the
Swift toolchain for Windows.

What it needs:

- an app signed with **`get-task-allow`**: the development profile `winx dev` uses; exports for
  distribution are not debuggable (the command checks and says so);
- **Developer Mode** on, and a **developer disk image mounted** on the device (mount one with
  Xcode-independent tools such as `ideviceimagemounter`);
- a device running **iOS 16 or earlier**. iOS 17 and later start `debugserver` only through a
  CoreDevice tunnel (RemoteXPC over a virtual network interface), which WinXcode does not implement
  yet; on those devices the command stops with an explanation instead of failing obscurely.

> [!NOTE]
> The debugging path is covered by automated tests against scripted fakes (the GDB remote protocol
> handshake, the relay, the Debug Adapter Protocol session) but has **not been run against a real
> device, `lldb` or `lldb-dap`**. Details that only a device settles (whether `lldb-dap` needs extra
> `platform` settings to find system libraries without an Xcode DeviceSupport folder, for instance)
> may need adjusting. `winx debug --relay-only` starts the app and the relay and prints the lldb
> commands, which helps when working out what a particular lldb build wants. Breakpoints are kept
> by line number and do not move when you edit lines above them.

## Two ways to sign in

| Mode | Flag | Account | Status |
|---|---|---|---|
| **App Store Connect API key** | `--mode key` | Paid Apple Developer Program | Apple's documented API. The `.p8` key is stored as non-exportable in the Windows key store. |
| **Apple ID and password** | `--mode password` | Free or paid | Unofficial. It uses the protocol Xcode uses, reconstructed by third parties as in xtool. |

> [!WARNING]
> Apple does not sanction **Apple ID sign-in**. It depends on a third-party "anisette" server for
> machine-identity headers, and Apple may lock the account. **Use a burner account.** WinXcode uses
> the password once and never stores it. The source is open, so you can check this yourself.

## Project layout

```
apps/win_ide/            winxcode.exe: Dear ImGui IDE
tools/winx/              winx.exe: command-line front end
tools/ld64_shim/         linker shim used inside the SDK bundle
libs/winx_core/          plist, DER, crypto, HTTP, sockets, files
libs/win_device_transport/  usbmux, lockdown, TLS, pairing, device services
libs/win_dev_auth/       API keys, Apple ID (GrandSlam/SRP), anisette, provisioning
libs/win_codesign/       Mach-O and bundle code signing
libs/win_build_driver/   Swift build orchestration
libs/winx_lsp/           Language Server Protocol client for sourcekit-lsp
libs/winx_debug/         Debug Adapter Protocol client and the debugging session
libs/winx_engine/        end-to-end pipeline used by the CLI and IDE
packaging/               Inno Setup script and winget manifest templates (Scoop: bucket/)
tests/                   Catch2 tests with fake device and fake Swift toolchain
```

## Roadmap

- [x] Native usbmux / lockdown device transport and pairing records
- [x] App Store Connect API key sign-in
- [x] Apple ID sign-in (unofficial, burner account recommended)
- [x] Automatic provisioning (device, bundle ID, certificate, profile)
- [x] iOS SDK bundle built from a user-supplied `Xcode.xip`
- [x] Code signing and verification for bundles and Mach-O binaries
- [x] `winx dev` one-command build → sign → install loop
- [x] ImGui IDE with Swift highlighting and Run
- [x] Prebuilt binaries and a Windows installer (installer, zip, Scoop bucket and winget manifests; built by the release workflow)
- [x] Wi-Fi device connections
- [x] LLDB debugging from the IDE (iOS 16 and earlier; see [Debugging](#debugging))
- [x] SourceKit-LSP code completion in the IDE
- [x] App extensions and multi-target projects
- [x] `.ipa` export for distribution
- [ ] Debugging on iOS 17 and later (CoreDevice tunnel)
- [ ] Mounting the developer disk image from WinXcode
- [ ] Code-signed release binaries

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and look for issues
labelled [`good first issue`](https://github.com/theclasscoder-eng/WinXcode/labels/good%20first%20issue).

## License

WinXcode is released under the [MIT License](LICENSE). Contributions are accepted under the same license.

## Acknowledgements

- [xtool](https://github.com/xtool-org/xtool): the design WinXcode is modelled on
- [Dear ImGui](https://github.com/ocornut/imgui), [ImGuiColorTextEdit](https://github.com/goossens/ImGuiColorTextEdit), [CLI11](https://github.com/CLIUtils/CLI11), [nlohmann/json](https://github.com/nlohmann/json), [yaml-cpp](https://github.com/jbeder/yaml-cpp), [miniz](https://github.com/richgel999/miniz), [xz](https://github.com/tukaani-project/xz), [Catch2](https://github.com/catchorg/Catch2)

<sub>WinXcode is not affiliated with or endorsed by Apple Inc. Xcode, iPhone and iOS are trademarks of Apple Inc.</sub>
