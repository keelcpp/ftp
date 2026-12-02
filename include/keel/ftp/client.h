#pragma once

#include "keel/array.h"
#include "keel/atomic.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/function_ref.h"
#include "keel/io.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/net/addr.h"
#include "keel/net/tls.h"
#include "keel/ftp/types.h"

namespace keel::ftp {

namespace detail {
struct ClientImpl;
} // namespace detail

struct ClientConfig {
    SecurityMode security = SecurityMode::Plain;
    DataMode data_mode = DataMode::Passive;
    net::ResolveFamily family = net::ResolveFamily::Any;
    net::TlsClientConfig tls{};
    u64 connect_timeout_ms = 10000;
    u64 io_timeout_ms = 30000;
    const Atomic<bool>* cancel_flag = nullptr;
    bool auto_utf8 = true;
    bool prefer_epsv = true;
    bool trust_pasv_ip = false;
    bool reuse_tls_session = true;
};

struct TransferOptions {
    u64 resume_offset = 0;
    TransferType type = TransferType::Binary;
    ProgressFn on_progress{};
};

// Move-only cross-platform FTP / FTPS client (RFC 959, RFC 2428 EPSV/EPRT, RFC 2640 UTF-8,
// RFC 3659 MLSD/MLST/SIZE/MDTM/REST, RFC 4217 Explicit & Implicit FTPS with TLS session resumption).
class FtpClient {
public:
    constexpr FtpClient() noexcept = default;
    ~FtpClient() noexcept { close(); }

    FtpClient(const FtpClient&) = delete;
    FtpClient& operator=(const FtpClient&) = delete;

    constexpr FtpClient(FtpClient&& other) noexcept : m_impl(other.m_impl), m_alloc(other.m_alloc) {
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
    }

    FtpClient& operator=(FtpClient&& other) noexcept;

    [[nodiscard]] static FtpResult<FtpClient> connect(
        StringRef host,
        u16 port = 21,
        const ClientConfig& cfg = {},
        Allocator* alloc = nullptr
    );

    // Connects, authenticates, and optionally changes directory from an `ftp://`, `ftpes://`, or `ftps://` URL.
    [[nodiscard]] static FtpResult<FtpClient> connect_url(
        StringRef url,
        const ClientConfig& base_cfg = {},
        Allocator* alloc = nullptr
    );

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }
    [[nodiscard]] bool is_tls() const noexcept;
    [[nodiscard]] bool is_data_encrypted() const noexcept;

    [[nodiscard]] const ServerFeatures& features() const noexcept;
    [[nodiscard]] u16 last_reply_code() const noexcept;
    [[nodiscard]] StringRef last_reply_message() const noexcept KEEL_LIFETIMEBOUND;

    // Session & authentication
    [[nodiscard]] FtpResult<> login(StringRef user = "anonymous", StringRef password = "anonymous@");
    [[nodiscard]] FtpResult<> upgrade_tls();
    [[nodiscard]] FtpResult<> set_data_protection(bool encrypted);
    [[nodiscard]] FtpResult<> clear_command_channel();
    [[nodiscard]] FtpResult<String> system_type(Allocator* alloc = nullptr);
    [[nodiscard]] FtpResult<> noop();
    [[nodiscard]] FtpResult<FtpReply> raw_command(StringRef cmd_line, Allocator* alloc = nullptr);
    [[nodiscard]] FtpResult<FtpReply> site(StringRef args, Allocator* alloc = nullptr);
    [[nodiscard]] FtpResult<> quit() noexcept;
    void close() noexcept;

    // Directory & metadata commands
    [[nodiscard]] FtpResult<String> pwd(Allocator* alloc = nullptr);
    [[nodiscard]] FtpResult<> cwd(StringRef path);
    [[nodiscard]] FtpResult<> cdup();
    [[nodiscard]] FtpResult<> mkdir(StringRef path);
    [[nodiscard]] FtpResult<> rmdir(StringRef path);
    [[nodiscard]] FtpResult<> remove_file(StringRef path);
    [[nodiscard]] FtpResult<> rename(StringRef from_path, StringRef to_path);

    [[nodiscard]] FtpResult<u64> file_size(StringRef path);
    [[nodiscard]] FtpResult<i64> mod_time_ns(StringRef path);
    [[nodiscard]] FtpResult<DirEntry> stat_entry(StringRef path, Allocator* alloc = nullptr);
    [[nodiscard]] FtpResult<Array<DirEntry>> list_dir(StringRef path = {}, Allocator* alloc = nullptr);
    [[nodiscard]] FtpResult<Array<String>> list_names(StringRef path = {}, Allocator* alloc = nullptr);

    // Data transfers (zero-overhead streaming, memory slices, and direct `keel::File` / `ByteReader` I/O)
    [[nodiscard]] FtpResult<u64> download_stream(
        StringRef remote_path,
        FunctionRef<Error(ByteRef chunk)> sink,
        const TransferOptions& opts = {}
    );

    [[nodiscard]] FtpResult<Array<u8>> download_bytes(
        StringRef remote_path,
        const TransferOptions& opts = {},
        Allocator* alloc = nullptr
    );

    [[nodiscard]] FtpResult<u64> download_file(
        StringRef remote_path,
        StringRef local_path,
        const TransferOptions& opts = {}
    );

    [[nodiscard]] FtpResult<u64> upload_stream(
        StringRef remote_path,
        FunctionRef<Result<usize>(MutByteRef buf)> source,
        u64 total_size_hint = 0,
        bool append = false,
        const TransferOptions& opts = {}
    );

    [[nodiscard]] FtpResult<u64> upload_reader(
        StringRef remote_path,
        const ByteReader& reader,
        bool append = false,
        const TransferOptions& opts = {}
    );

    [[nodiscard]] FtpResult<u64> upload_bytes(
        StringRef remote_path,
        ByteRef data,
        bool append = false,
        const TransferOptions& opts = {}
    );

    [[nodiscard]] FtpResult<u64> upload_file(
        StringRef remote_path,
        StringRef local_path,
        bool append = false,
        const TransferOptions& opts = {}
    );

private:
    constexpr FtpClient(detail::ClientImpl* p, Allocator* a) noexcept : m_impl(p), m_alloc(a) {}

    detail::ClientImpl* m_impl = nullptr;
    Allocator* m_alloc = nullptr;
};

[[nodiscard]] FtpResult<Array<u8>> url_download_bytes(
    StringRef url,
    const ClientConfig& cfg = {},
    Allocator* alloc = nullptr
);

[[nodiscard]] FtpResult<u64> url_upload_bytes(
    StringRef url,
    ByteRef data,
    const ClientConfig& cfg = {}
);

} // namespace keel::ftp
