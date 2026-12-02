#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/function_ref.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/net/addr.h"

namespace keel::ftp {

enum class SecurityMode : u8 {
    Plain       = 0, // Unencrypted FTP (RFC 959, default port 21)
    ExplicitTls = 1, // Explicit FTPS (`AUTH TLS` + `PBSZ 0` + `PROT P` on port 21, RFC 4217)
    ImplicitTls = 2, // Implicit FTPS (TLS from initial connect on port 990)
};

enum class DataMode : u8 {
    Passive = 0, // `EPSV` (RFC 2428) with fallback to `PASV` (RFC 959)
    Active  = 1, // `EPRT` (RFC 2428) with fallback to `PORT` (RFC 959)
};

enum class TransferType : u8 {
    Binary = 0, // `TYPE I` (8-bit image/octet stream)
    Ascii  = 1, // `TYPE A` (CRLF NVT-ASCII text mode)
};

enum class EntryKind : u8 {
    File       = 0,
    Directory  = 1,
    Symlink    = 2,
    CurrentDir = 3, // `cdir` in MLSD
    ParentDir  = 4, // `pdir` in MLSD
    Other      = 5,
};

// Zero-allocation value-type error combining `keel::ErrorCode`, 3-digit FTP reply code (`0` if transport error),
// and optional OS socket error code.
struct [[nodiscard]] FtpError {
    ErrorCode code = ErrorCode::Ok;
    u16 reply_code = 0;
    i32 os_error = 0;

    constexpr FtpError() noexcept = default;
    constexpr FtpError(ErrorCode c, u16 reply = 0, i32 os = 0) noexcept
        : code(c), reply_code(reply), os_error(os) {}
    constexpr FtpError(Error err) noexcept : code(err.code), reply_code(0), os_error(err.os_error) {}

    [[nodiscard]] static constexpr FtpError ok() noexcept { return FtpError{}; }
    [[nodiscard]] static FtpError from_reply(u16 reply_code) noexcept;

    [[nodiscard]] constexpr bool is_ok() const noexcept { return code == ErrorCode::Ok; }
    [[nodiscard]] constexpr bool is_err() const noexcept { return code != ErrorCode::Ok; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return code == ErrorCode::Ok; }

    [[nodiscard]] constexpr Error to_error() const noexcept { return Error{code, os_error}; }
    [[nodiscard]] constexpr bool operator==(const FtpError& other) const noexcept = default;
};

template <typename T = void>
using FtpResult = Result<T, FtpError>;

struct FtpReply {
    u16 code = 0;
    String message;

    FtpReply() noexcept = default;
    explicit FtpReply(Allocator* alloc) noexcept : message(alloc) {}

    [[nodiscard]] constexpr bool is_preliminary() const noexcept { return code >= 100u && code < 200u; }
    [[nodiscard]] constexpr bool is_positive_completion() const noexcept { return code >= 200u && code < 300u; }
    [[nodiscard]] constexpr bool is_positive_intermediate() const noexcept { return code >= 300u && code < 400u; }
    [[nodiscard]] constexpr bool is_transient_negative() const noexcept { return code >= 400u && code < 500u; }
    [[nodiscard]] constexpr bool is_permanent_negative() const noexcept { return code >= 500u && code < 600u; }
};

struct ServerFeatures {
    bool epsv = false;
    bool eprt = false;
    bool pasv = false;
    bool utf8 = false;
    bool mlsd = false;
    bool size = false;
    bool mdtm = false;
    bool rest_stream = false;
    bool auth_tls = false;
    bool pbsz = false;
    bool prot = false;
};

struct DirEntry {
    String name;
    EntryKind kind = EntryKind::File;
    u64 size = 0;
    i64 mtime_ns = 0; // UTC nanoseconds since Unix epoch (0 if unknown)
    u16 unix_mode = 0;

    DirEntry() noexcept = default;
    explicit DirEntry(Allocator* alloc) noexcept : name(alloc) {}

    [[nodiscard]] constexpr bool is_dir() const noexcept { return kind == EntryKind::Directory; }
    [[nodiscard]] constexpr bool is_file() const noexcept { return kind == EntryKind::File; }
};

// Return `false` from `ProgressFn` to abort an in-progress transfer (`ErrorCode::Cancelled`).
using ProgressFn = FunctionRef<bool(u64 transferred_bytes, u64 total_bytes)>;

// Protocol parsing & formatting utilities (exposed for testing and custom extensions).
[[nodiscard]] Result<u16, ParseError> parse_epsv_reply(StringRef reply_text) noexcept;
[[nodiscard]] Result<net::SocketAddr, ParseError> parse_pasv_reply(StringRef reply_text) noexcept;
[[nodiscard]] Result<net::SocketAddr, ParseError> parse_port_arg(StringRef arg) noexcept;
[[nodiscard]] Result<net::SocketAddr, ParseError> parse_eprt_arg(StringRef arg) noexcept;
[[nodiscard]] FixedString<64> format_port_arg(net::Ipv4Addr ip, u16 port) noexcept;
[[nodiscard]] FixedString<96> format_eprt_arg(const net::SocketAddr& addr) noexcept;

// RFC 3659 UTC timestamp (`YYYYMMDDHHMMSS[.sss]`) <-> Unix epoch nanoseconds.
[[nodiscard]] Result<i64, ParseError> parse_ftp_timestamp_ns(StringRef ts) noexcept;
[[nodiscard]] FixedString<24> format_ftp_timestamp(i64 epoch_ns, bool include_millis = false) noexcept;

// Parses a single RFC 3659 `MLSD` / `MLST` entry line or legacy Unix / Windows `LIST` line.
[[nodiscard]] Result<DirEntry> parse_mlsx_line(StringRef line, Allocator* alloc = nullptr);
[[nodiscard]] Optional<DirEntry> parse_list_line(StringRef line, Allocator* alloc = nullptr);

} // namespace keel::ftp
