# Packaging

| Path | What it is |
|---|---|
| `inno/winxcode.iss` | [Inno Setup](https://jrsoftware.org/isinfo.php) script for `WinXcode-<version>-setup.exe`: per-user install, optional PATH entry, Start menu shortcut |
| `winget/*.template` | winget manifest templates (`WinXcode.WinXcode`), filled in per release |
| `render-manifests.ps1` | Computes the SHA-256 of the zip and the installer and writes the winget manifests and the Scoop manifest |
| `../bucket/winxcode.json` | Scoop manifest; this repository doubles as a Scoop bucket |
| `../.github/workflows/ci.yml` | Build, test and install-layout smoke test on every push and pull request |
| `../.github/workflows/release.yml` | On a `v*` tag: build with the static runtime, test, package, publish |

## Building the packages by hand

```powershell
cmake --preset vs2022-x64 -DWINX_STATIC_CRT=ON
cmake --build --preset release
cpack --config build/CPackConfig.cmake -C Release -B dist             # the zip
cmake --install build --config Release --prefix staging
ISCC.exe /DAppVersion=0.2.0 /DSourceDir=$PWD\staging /DOutputDir=$PWD\dist packaging\inno\winxcode.iss
pwsh packaging/render-manifests.ps1 -Version 0.2.0 -Zip dist\WinXcode-0.2.0-win64.zip `
    -Installer dist\WinXcode-0.2.0-setup.exe -Output dist\manifests
```

`WINX_STATIC_CRT=ON` links the Visual C++ runtime statically so the binaries start on a clean
Windows without the redistributable.

## Things to know

- The binaries are not Authenticode-signed. SmartScreen may warn on first run, and winget's
  validation pipeline may flag an unsigned installer for manual review. Signing needs a code-signing
  certificate, which this repository does not have.
- The committed Scoop manifest carries an all-zero hash until a release exists; `scoop install`
  fails its hash check until `bucket/winxcode.json` is replaced with the release's version.
  `checkver`/`autoupdate` are set up for Scoop's own bucket tooling.
- The winget manifests use `InstallerType: inno` with a per-user scope. Swift for Windows is not
  declared as a dependency because it is only needed to build apps, not to run `winx`.
