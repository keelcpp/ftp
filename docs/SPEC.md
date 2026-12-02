# keel_ftp Specification

`keel_ftp` (`keel::ftp`) is a cross-platform C++20 FTP & FTPS client and server library built on `keel` and `keel::net` under the **0BSD** license.

## Standards Supported

- **RFC 959**: File Transfer Protocol (`USER`, `PASS`, `SYST`, `PWD`, `CWD`, `CDUP`, `MKD`, `RMD`, `DELE`, `RNFR`/`RNTO`, `TYPE I`/`TYPE A`, `PASV`, `PORT`, `RETR`, `STOR`, `APPE`, `LIST`, `NLST`, `STAT`, `NOOP`, `ABOR`, `SITE`, `QUIT`).
- **RFC 2428**: IPv6 & NAT Extensions (`EPSV`, `EPRT`).
- **RFC 2640**: Internationalization / UTF-8 path negotiation (`FEAT`, `OPTS UTF8 ON`).
- **RFC 3659**: Extensions to FTP (`MLSD`, `MLST`, `SIZE`, `MDTM`, `REST STREAM` resumable downloads & uploads).
- **RFC 4217**: Securing FTP with TLS (`AUTH TLS`, `PBSZ 0`, `PROT P` / `PROT C`, `CCC`, Implicit FTPS on port 990, and TLS 1.2/1.3 data-channel session resumption).

## Security & Reliability Guarantees

1. **Zero-Escape Sandboxed VFS**: `LocalFsVfs` canonicalizes UTF-8 virtual paths and resolves real OS paths to reject `..` traversal and symlink escapes outside the root directory.
2. **Bounce & SSRF Mitigation**:
   - `FtpClient` ignores untrusted `PASV` IP overrides by default (`trust_pasv_ip = false`), connecting data sockets to the authenticated control peer IP.
   - `FtpServer` rejects Active-mode `PORT`/`EPRT` targets pointing to privileged ports (`< 1024`) or foreign hosts (`allow_foreign_active_ip = false`).
3. **FTPS Data-Channel Protection**:
   - Full bidirectional `close_notify` framing prevents truncation attacks and `ECONNRESET` races with strict TLS peers (such as Python `ftplib.FTP_TLS` and OpenSSL).
   - Client automatically reuses the control TLS session on `PROT P` data channels; `FtpServer` optionally enforces session reuse (`require_tls_session_reuse = true`).
