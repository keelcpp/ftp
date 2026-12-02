#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/function.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/net/addr.h"
#include "keel/net/tls.h"
#include "keel/ftp/types.h"
#include "keel/ftp/vfs.h"

namespace keel::ftp {

namespace detail {
struct ServerImpl;
} // namespace detail

enum class TlsPolicy : u8 {
    Disabled         = 0, // Plain FTP only
    OptionalExplicit = 1, // Plain FTP allowed; `AUTH TLS` advertised and supported
    RequireExplicit  = 2, // Require `AUTH TLS` before login and `PROT P` for all data channels
    Implicit         = 3, // Immediate TLS handshake upon connection accept + `PROT P` data channels
};

using AuthCallback = Function<AuthResult(StringRef username, StringRef password)>;

struct ServerConfig {
    net::SocketAddr bind_addr{net::Ipv4Addr::loopback(), 0};
    Optional<net::IpAddr> external_pasv_ip{};
    u16 pasv_port_min = 0;
    u16 pasv_port_max = 0;
    u32 max_clients = 64;
    u64 idle_timeout_ms = 60000;
    u64 transfer_timeout_ms = 60000;
    TlsPolicy tls_policy = TlsPolicy::Disabled;
    net::TlsServerConfig tls{};
    String banner;
    PermFlags anonymous_permissions = PermFlags::ReadOnly;
    bool require_tls_session_reuse = false;
    bool allow_anonymous = false;
    bool allow_active_mode = true;
    bool allow_foreign_active_ip = false;

    ServerConfig() noexcept = default;
    explicit ServerConfig(Allocator* alloc) noexcept : banner(alloc) {}
};

// Embeddable multi-client cross-platform FTP / FTPS server backed by a pluggable `Vfs`.
class FtpServer {
public:
    constexpr FtpServer() noexcept = default;
    ~FtpServer() noexcept { stop(); }

    FtpServer(const FtpServer&) = delete;
    FtpServer& operator=(const FtpServer&) = delete;

    constexpr FtpServer(FtpServer&& other) noexcept : m_impl(other.m_impl), m_alloc(other.m_alloc) {
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
    }

    FtpServer& operator=(FtpServer&& other) noexcept;

    [[nodiscard]] static Result<FtpServer> create(
        const ServerConfig& cfg,
        Vfs* vfs,
        AuthCallback auth = {},
        Allocator* alloc = nullptr
    );

    [[nodiscard]] Error start();
    void stop() noexcept;

    [[nodiscard]] bool is_running() const noexcept;
    [[nodiscard]] net::SocketAddr listen_addr() const noexcept;
    [[nodiscard]] u16 port() const noexcept { return listen_addr().port; }
    [[nodiscard]] u32 active_clients() const noexcept;
    [[nodiscard]] u64 total_connections() const noexcept;

private:
    constexpr FtpServer(detail::ServerImpl* p, Allocator* a) noexcept : m_impl(p), m_alloc(a) {}

    detail::ServerImpl* m_impl = nullptr;
    Allocator* m_alloc = nullptr;
};

} // namespace keel::ftp
