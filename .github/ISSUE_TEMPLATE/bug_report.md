---
name: Bug report
about: Something in winx or winxcode does not work as expected
title: "[Bug]: "
labels: bug, needs-triage
assignees: ''
---

<!--
Remove secrets before submitting: API key IDs, issuer IDs, .p8 contents,
Apple IDs, passwords, device UDIDs and pairing records.
-->

## Summary

<!-- One or two sentences describing the problem. -->

## Steps to reproduce

1. 
2. 
3. 

**Exact command(s) run:**

```powershell

```

## Expected behavior

<!-- What should have happened? -->

## Actual behavior

<!-- What happened instead? Paste the full error output below. -->

```text

```

## Environment

| Item | Value |
|---|---|
| WinXcode version / commit | <!-- `winx --version`, e.g. 0.2.0, or a commit like a1b2c3d --> |
| Component | <!-- winx CLI / winxcode IDE / ld64 shim / debugger / code completion / installer --> |
| Windows version | <!-- e.g. Windows 11 23H2 x64 --> |
| Visual Studio / MSVC version | |
| Swift for Windows version | <!-- swift --version --> |
| Xcode.xip version used for the SDK | |
| Sign-in mode | <!-- API key / Apple ID --> |
| iPhone model and iOS version | <!-- for debugging on iOS 17+, also attach the output of `winx device tunnel` --> |
| Connection | <!-- USB / Wi-Fi --> |
| Apple Devices or iTunes version | |

<details>
<summary><code>winx setup</code> output</summary>

```text

```

</details>

## Additional context

<!-- Screenshots, logs (winx device log), or anything else that helps. -->

## Checklist

- [ ] I searched existing issues and this is not a duplicate
- [ ] I can reproduce this on the latest `main`
- [ ] I removed all secrets and personal identifiers
