#pragma once

#include "keel/ftp/server.h"
#include "keel/ftp/types.h"
#include "keel/ftp/vfs.h"
#include "keel/net/poll.h"
#include "keel/net/stream.h"
#include "keel/net/tcp.h"
#include "keel/net/tls.h"
#include "keel/sync.h"
#include "keel/thread.h"

namespace keel::ftp::detail {

[[nodiscard]] bool has_crlf_or_nul(StringRef s) noexcept;
[[nodiscard]] bool eq_icase(StringRef a, StringRef b) noexcept;
[[nodiscard]] bool starts_with_icase(StringRef s, StringRef prefix) noexcept;

[[nodiscard]] FtpResult<> read_ftp_reply(net::LineReader& reader, net::NetStream& stream, FtpReply& out);
void parse_feat_reply(StringRef message, ServerFeatures& out) noexcept;

// Extracts quoted path from `257 "/current/dir" is current directory` (unescaping RFC 959 `""` -> `"`).
[[nodiscard]] Result<String> parse_pwd_reply(StringRef message, Allocator* alloc = nullptr);
[[nodiscard]] String quote_pwd_path(StringRef vpath, Allocator* alloc = nullptr);

[[nodiscard]] String format_mlsx_entry(const DirEntry& entry, PermFlags user_perms, Allocator* alloc = nullptr);
[[nodiscard]] String format_unix_list_entry(const DirEntry& entry, Allocator* alloc = nullptr);

// Gracefully closes a plain or `PROT P` TLS data connection without emitting TCP RSTs to peers
// performing bidirectional `SSL_shutdown` (`ftplib.FTP_TLS.unwrap()`).
void finish_data_stream(net::NetStream& stream, bool we_wrote_eof) noexcept;

// Streaming RFC 959 NVT-ASCII (`TYPE A`) converters (zero heap allocation, safe across arbitrary chunk splits).
[[nodiscard]] Error write_nvt_ascii_chunk(ByteRef src, bool& prev_was_cr, net::NetStream& dst) noexcept;
[[nodiscard]] usize decode_nvt_ascii_chunk(ByteRef wire_chunk, bool& pending_cr, MutByteRef out_buf) noexcept;

struct SessionSlot {
    ServerImpl* server = nullptr;
    net::TcpStream initial_tcp;
    Thread worker;
    Atomic<bool> cancel_flag{false};
    Atomic<bool> finished{false};
};

struct ServerImpl {
    ServerConfig cfg;
    Vfs* vfs = nullptr;
    AuthCallback auth_cb;
    Mutex auth_mutex;

    net::TcpListener listener;
    net::WakePipe wake_pipe;
    net::TlsServerContext tls_ctx;
    net::SocketAddr bound_addr{};

    Thread accept_thread;
    Mutex slots_mutex;
    Array<SessionSlot*> slots;

    Atomic<bool> running{false};
    Atomic<bool> stopping{false};
    Atomic<u32> active_count{0u};
    Atomic<u64> total_conns{0u};
    Atomic<u32> pasv_rr{0u};
    Allocator* alloc = nullptr;

    explicit ServerImpl(Allocator* a) noexcept : cfg(a), slots(a), alloc(a) {}
};

void run_ftp_session(SessionSlot* slot);

} // namespace keel::ftp::detail
