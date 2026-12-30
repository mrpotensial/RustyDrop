# RustyDrop

A lightweight, secure LAN file drop, mDNS discovery, and sandboxed shared folders add-on for Windows and [rustyfiles](https://github.com/gelenmedya/rustyfiles).

Share files and folders with any phone, tablet, or computer on the same local network using only a web browser — no app install required on the other device.

## Features

- **Zero-install browser access**: QR code + 128-bit random session URL (`/s/<token>`) + optional 6-digit PIN gate.
- **Shared Folders (Windows-like permissions)**: Grant `Read only`, `Read & write`, or `Full control` (browse, download, upload, new folder, rename, cut/paste move, and optional delete) strictly sandboxed inside each shared root.
- **Floating modal file preview**:
  - **PDF → PNG rendering** on the host PC using native WinRT `Windows.Data.Pdf` (so mobile browsers can view every page with Prev/Next and Zoom).
  - Images, text/code snippets, and HTTP `Range` audio/video streaming.
- **Quick Drop**: Send files or quick text notes/links from any browser straight to your PC, with optional host approval before saving.
- **LAN Discovery**: Automatic mDNS discovery for both RustyDrop (`_rustydrop._tcp.local.`) and rustyfiles Ferry (`_rustyfiles._udp.local.`).
- **Security by default**:
  - Server starts **off** until you click Start.
  - 128-bit CSPRNG session token, constant-time PIN check, `HttpOnly; SameSite=Strict` cookies, `X-CSRF-Token` on mutations.
  - Brute-force protection (5 wrong PINs → IP blocked for 5 minutes).
  - Strict canonical path sandbox (rejects `..`, reserved Windows names, and symlink escapes).
  - Optional self-signed HTTPS (`rustls` + `rcgen`) and local-network-only IP filtering.
  - Atomic `.ferrying` staging + BLAKE3 verification.
- **Follows rustyfiles' `look.json`** live (theme, accent, colors, font, text size).
- **Zero telemetry / zero internet calls**: The entire browser UI is bundled offline inside the binary.
- **Clean uninstall**: `rustydrop.exe --uninstall` removes the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\RustyDrop` entry.

## Settings

Stored in `%APPDATA%\rustydrop\settings.json`.

## Building

```powershell
cargo test
cargo build --release
```

Output: `target\release\rustydrop.exe`.

## License

MIT
