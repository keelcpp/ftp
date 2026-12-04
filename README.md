# ftp

**keel_ftp** (`keel::ftp`) is a lightweight, cross-platform C++20 FTP & FTPS client and embeddable server library for the `keelcpp` ecosystem, built on `keel` and `keel::net` under **0BSD**.

## SAST Tools

[![PVS-Studio](https://img.shields.io/badge/PVS--Studio-SAST%20Verified-01a8e5?style=for-the-badge)](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source)

[PVS-Studio](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source) - static code analyzer for Enterprise (C, C++, C#, Go, and Java) and Web (JS and TS) development.

## Features

- **FTP & FTPS Client (`FtpClient`)**:
  - Plain FTP, Explicit FTPS (`AUTH TLS` + `PBSZ 0` + `PROT P`), and Implicit FTPS (`ftps://`, port 990) with automatic TLS 1.2/1.3 session resumption on data channels.
  - IPv4 & IPv6 dual-stack Passive (`EPSV` -> `PASV`) and Active (`EPRT` -> `PORT`) modes.
  - Machine-readable `MLSD` / `MLST` listings with automatic fallback to Unix/Windows `LIST` parsing.
  - Resumable binary & ASCII transfers (`REST`) via `keel::File`, `ByteReader`, `Array<u8>`, or zero-allocation chunk callbacks with progress & cooperative cancellation.
  - One-shot URL helpers (`connect_url`, `url_download_bytes`, `url_upload_bytes`).
- **Embeddable FTP & FTPS Server (`FtpServer`)**:
  - Pluggable virtual filesystem (`Vfs`) with chrooted `LocalFsVfs` (immune to `..` and symlink escapes) and thread-safe `MemoryVfs`.
  - Configurable `TlsPolicy` (`Disabled`, `OptionalExplicit`, `RequireExplicit`, `Implicit`), `require_tls_session_reuse`, passive port ranges, NAT external IP, custom `AuthCallback`, and instant graceful shutdown.

## Building & Running Tests

```bash
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

Zero-Clause BSD ([0BSD](LICENSE)).
