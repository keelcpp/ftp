#include "keel/ftp/client.h"

#include "ftp_internal.h"

#include "keel/arena.h"
#include "keel/format.h"
#include "keel/fs.h"
#include "keel/number.h"
#include "keel/net/uri.h"

namespace keel::ftp {

namespace detail {

struct ClientImpl {
    ClientConfig cfg{};
    String host;
    u16 port = 21;
    net::NetStream ctrl;
    net::LineReader reader;
    net::TlsClientContext tls_ctx;
    Optional<net::TlsSession> tls_session{};
    ServerFeatures feats{};
    FtpReply last_reply;
    Optional<TransferType> active_type{};
    Allocator* alloc = nullptr;
    bool data_prot_p = false;

    explicit ClientImpl(Allocator* a) noexcept
        : host(a), reader(4096, a), last_reply(a), alloc(a) {}
};

} // namespace detail

namespace {

[[nodiscard]] FtpResult<> send_line(detail::ClientImpl* impl, StringRef line) {
    if (!impl || !impl->ctrl.is_open()) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    if (detail::has_crlf_or_nul(line)) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    ArenaTemp scratch = get_scratch();
    String wire = String::with_capacity(line.size() + 2, scratch.allocator());
    wire.append(line);
    wire.append("\r\n");
    const Error err = impl->ctrl.write_str(wire.as_ref());
    if (err.is_err()) return FtpError(err);
    return FtpResult<>();
}

[[nodiscard]] FtpResult<> read_reply(detail::ClientImpl* impl) {
    auto res = detail::read_ftp_reply(impl->reader, impl->ctrl, impl->last_reply);
    if (res.is_err()) return res;
    if (impl->ctrl.is_tls() && impl->cfg.reuse_tls_session) {
        auto s = impl->ctrl.export_tls_session(impl->alloc);
        if (s.has_value()) {
            impl->tls_session = move(s);
        }
    }
    return FtpResult<>();
}

[[nodiscard]] FtpResult<> exec_cmd(detail::ClientImpl* impl, StringRef cmd_line) {
    KEEL_TRY(send_line(impl, cmd_line));
    return read_reply(impl);
}

[[nodiscard]] FtpResult<> exec_expect_2xx(detail::ClientImpl* impl, StringRef cmd_line) {
    KEEL_TRY(exec_cmd(impl, cmd_line));
    if (!impl->last_reply.is_positive_completion()) {
        return FtpError::from_reply(impl->last_reply.code);
    }
    return FtpResult<>();
}

[[nodiscard]] FtpResult<> ensure_transfer_type(detail::ClientImpl* impl, TransferType t) {
    if (impl->active_type.has_value() && impl->active_type.value() == t) {
        return FtpResult<>();
    }
    const StringRef cmd = (t == TransferType::Ascii) ? StringRef("TYPE A") : StringRef("TYPE I");
    KEEL_TRY(exec_expect_2xx(impl, cmd));
    impl->active_type = t;
    return FtpResult<>();
}

[[nodiscard]] FtpResult<> ensure_tls_ctx(detail::ClientImpl* impl) {
    if (impl->tls_ctx.is_valid()) return FtpResult<>();
    auto res = net::TlsClientContext::create(impl->cfg.tls, impl->alloc);
    if (res.is_err()) return FtpError(res.error());
    impl->tls_ctx = move(res.value());
    return FtpResult<>();
}

[[nodiscard]] FtpResult<net::NetStream> open_data_channel(
    detail::ClientImpl* impl,
    StringRef transfer_cmd,
    u64 resume_offset,
    TransferType ttype
) {
    if (detail::has_crlf_or_nul(transfer_cmd)) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    KEEL_TRY(ensure_transfer_type(impl, ttype));

    auto peer_res = impl->ctrl.peer_addr();
    if (peer_res.is_err()) return FtpError(peer_res.error());
    const net::IpAddr ctrl_peer_ip = peer_res.value().ip;

    net::TcpOptions data_tcp_opts{};
    data_tcp_opts.connect_timeout_ms = impl->cfg.connect_timeout_ms;
    data_tcp_opts.io_timeout_ms = impl->cfg.io_timeout_ms;
    data_tcp_opts.cancel_flag = impl->cfg.cancel_flag;

    net::TcpStream data_tcp;
    net::TcpListener active_listener;
    bool using_active = (impl->cfg.data_mode == DataMode::Active);

    if (!using_active) {
        net::SocketAddr target_addr{};
        bool have_addr = false;

        if (impl->cfg.prefer_epsv || ctrl_peer_ip.is_v6()) {
            KEEL_TRY(exec_cmd(impl, "EPSV"));
            if (impl->last_reply.code == 229u) {
                auto p_res = parse_epsv_reply(impl->last_reply.message.as_ref());
                if (p_res.is_err()) return FtpError(ErrorCode::InvalidData);
                target_addr = net::SocketAddr(ctrl_peer_ip, p_res.value());
                have_addr = true;
            } else if (ctrl_peer_ip.is_v6()) {
                return FtpError::from_reply(impl->last_reply.code);
            }
        }

        if (!have_addr) {
            KEEL_TRY(exec_cmd(impl, "PASV"));
            if (impl->last_reply.code != 227u) {
                return FtpError::from_reply(impl->last_reply.code);
            }
            auto sa_res = parse_pasv_reply(impl->last_reply.message.as_ref());
            if (sa_res.is_err()) return FtpError(ErrorCode::InvalidData);
            target_addr = sa_res.value();
            if (!impl->cfg.trust_pasv_ip || target_addr.ip.is_unspecified()) {
                target_addr.ip = ctrl_peer_ip;
            }
        }

        auto cres = net::TcpStream::connect(target_addr, data_tcp_opts);
        if (cres.is_err()) return FtpError(cres.error());
        data_tcp = move(cres.value());
    } else {
        auto local_res = impl->ctrl.local_addr();
        if (local_res.is_err()) return FtpError(local_res.error());
        const net::SocketAddr bind_sa(local_res.value().ip, 0);

        auto lres = net::TcpListener::bind(bind_sa);
        if (lres.is_err()) return FtpError(lres.error());
        active_listener = move(lres.value());

        auto actual_sa_res = active_listener.local_addr();
        if (actual_sa_res.is_err()) return FtpError(actual_sa_res.error());
        const net::SocketAddr actual_sa = actual_sa_res.value();

        ArenaTemp scratch = get_scratch();
        bool sent_active = false;
        if (impl->cfg.prefer_epsv || actual_sa.ip.is_v6()) {
            const FixedString<96> eprt_arg = format_eprt_arg(actual_sa);
            String cmd(scratch.allocator());
            cmd.append("EPRT ");
            cmd.append(eprt_arg.as_ref());
            KEEL_TRY(exec_cmd(impl, cmd.as_ref()));
            if (impl->last_reply.is_positive_completion()) {
                sent_active = true;
            } else if (actual_sa.ip.is_v6()) {
                return FtpError::from_reply(impl->last_reply.code);
            }
        }
        if (!sent_active) {
            const FixedString<64> port_arg = format_port_arg(actual_sa.ip.as_v4(), actual_sa.port);
            String cmd(scratch.allocator());
            cmd.append("PORT ");
            cmd.append(port_arg.as_ref());
            KEEL_TRY(exec_expect_2xx(impl, cmd.as_ref()));
        }
    }

    if (resume_offset > 0u) {
        char rbuf[40]{};
        String cmd;
        cmd.append("REST ");
        cmd.append(format_u64_to(resume_offset, MutStringRef(rbuf, sizeof(rbuf))));
        KEEL_TRY(exec_cmd(impl, cmd.as_ref()));
        if (impl->last_reply.code != 350u && !impl->last_reply.is_positive_completion()) {
            return FtpError::from_reply(impl->last_reply.code);
        }
    }

    KEEL_TRY(exec_cmd(impl, transfer_cmd));
    if (!impl->last_reply.is_preliminary()) {
        return FtpError::from_reply(impl->last_reply.code);
    }

    if (using_active) {
        auto ares = active_listener.accept(impl->cfg.connect_timeout_ms, nullptr, impl->cfg.cancel_flag);
        if (ares.is_err()) return FtpError(ares.error());
        data_tcp = move(ares.value());
        data_tcp.set_io_timeout_ms(impl->cfg.io_timeout_ms);
        data_tcp.set_cancel_flag(impl->cfg.cancel_flag);
    }

    net::NetStream data_stream(move(data_tcp));
    if (impl->data_prot_p) {
        KEEL_TRY(ensure_tls_ctx(impl));
        const net::TlsSession* resume_ptr =
            (impl->cfg.reuse_tls_session && impl->tls_session.has_value()) ? &impl->tls_session.value() : nullptr;
        const Error uerr = data_stream.upgrade_client_ctx(impl->tls_ctx, impl->host.as_ref(), resume_ptr, impl->alloc);
        if (uerr.is_err()) {
            return FtpError(uerr);
        }
        data_stream.set_require_close_notify(true);
    }

    return data_stream;
}

[[nodiscard]] FtpResult<> complete_data_channel(
    detail::ClientImpl* impl,
    net::NetStream& data_stream,
    bool we_wrote_eof
) {
    detail::finish_data_stream(data_stream, we_wrote_eof);
    KEEL_TRY(read_reply(impl));
    if (!impl->last_reply.is_positive_completion()) {
        return FtpError::from_reply(impl->last_reply.code);
    }
    return FtpResult<>();
}

} // namespace

FtpClient& FtpClient::operator=(FtpClient&& other) noexcept {
    if (this != &other) {
        close();
        m_impl = other.m_impl;
        m_alloc = other.m_alloc;
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
    }
    return *this;
}

FtpResult<FtpClient> FtpClient::connect(
    StringRef host,
    u16 port,
    const ClientConfig& cfg,
    Allocator* alloc
) {
    if (host.empty() || port == 0u || detail::has_crlf_or_nul(host)) {
        return FtpError(ErrorCode::InvalidArgument);
    }

    Allocator* a = alloc ? alloc : default_allocator();
    net::TcpOptions tcp_opts{};
    tcp_opts.connect_timeout_ms = cfg.connect_timeout_ms;
    tcp_opts.io_timeout_ms = cfg.io_timeout_ms;
    tcp_opts.family = cfg.family;
    tcp_opts.cancel_flag = cfg.cancel_flag;

    auto tcp_res = net::TcpStream::connect_host(host, port, tcp_opts);
    if (tcp_res.is_err()) return FtpError(tcp_res.error());

    void* mem = a->alloc_bytes(sizeof(detail::ClientImpl), alignof(detail::ClientImpl));
    auto* impl = ::new (mem) detail::ClientImpl(a);
    impl->cfg = cfg;
    impl->host.assign(host);
    impl->port = port;
    impl->ctrl = net::NetStream(move(tcp_res.value()));

    FtpClient client(impl, a);

    if (cfg.security == SecurityMode::ImplicitTls) {
        KEEL_TRY(ensure_tls_ctx(impl));
        const Error uerr = impl->ctrl.upgrade_client_ctx(impl->tls_ctx, impl->host.as_ref(), nullptr, a);
        if (uerr.is_err()) return FtpError(uerr);
        impl->data_prot_p = true;
    }

    KEEL_TRY(read_reply(impl));
    if (!impl->last_reply.is_positive_completion()) {
        return FtpError::from_reply(impl->last_reply.code);
    }

    if (cfg.security == SecurityMode::ExplicitTls) {
        KEEL_TRY(client.upgrade_tls());
    } else if (cfg.security == SecurityMode::ImplicitTls) {
        // Negotiate `PBSZ 0` + `PROT P` on implicit FTPS connections before or right after login;
        // some servers accept it pre-login, others post-login — we send it pre-login and repeat in login if needed.
        (void)exec_cmd(impl, "PBSZ 0");
        (void)exec_cmd(impl, "PROT P");
    }

    return client;
}

FtpResult<FtpClient> FtpClient::connect_url(
    StringRef url,
    const ClientConfig& base_cfg,
    Allocator* alloc
) {
    auto uri_res = net::parse_uri(url);
    if (uri_res.is_err()) return FtpError(ErrorCode::InvalidArgument);
    const net::UriView& u = uri_res.value();

    ClientConfig cfg = base_cfg;
    if (detail::eq_icase(u.scheme, "ftp")) {
        // Keep base_cfg.security if caller explicitly set ExplicitTls, else Plain.
    } else if (detail::eq_icase(u.scheme, "ftpes")) {
        cfg.security = SecurityMode::ExplicitTls;
    } else if (detail::eq_icase(u.scheme, "ftps")) {
        cfg.security = SecurityMode::ImplicitTls;
    } else {
        return FtpError(ErrorCode::InvalidArgument);
    }

    const u16 def_port = (cfg.security == SecurityMode::ImplicitTls) ? 990u : 21u;
    const u16 port = u.port.has_value() ? u.port.value() : def_port;

    Allocator* a = alloc ? alloc : default_allocator();
    KEEL_TRY_ASSIGN(FtpClient client, connect(u.host, port, cfg, a));

    ArenaTemp scratch = get_scratch(alloc);
    String user_dec(scratch.allocator());
    String pass_dec(scratch.allocator());
    if (u.has_userinfo && !u.username.empty()) {
        auto udec = net::percent_decode(u.username, scratch.allocator());
        if (udec.is_err()) return FtpError(udec.error());
        user_dec = move(udec.value());
        if (u.has_password) {
            auto pdec = net::percent_decode(u.password, scratch.allocator());
            if (pdec.is_err()) return FtpError(pdec.error());
            pass_dec = move(pdec.value());
        }
        KEEL_TRY(client.login(user_dec.as_ref(), pass_dec.as_ref()));
    } else {
        KEEL_TRY(client.login());
    }

    if (!u.path.empty() && u.path != "/") {
        auto pdec = net::percent_decode(u.path, scratch.allocator());
        if (pdec.is_err()) return FtpError(pdec.error());
        if (pdec.value().ends_with('/')) {
            KEEL_TRY(client.cwd(pdec.value().as_ref()));
        }
    }

    return client;
}

bool FtpClient::is_open() const noexcept { return m_impl && m_impl->ctrl.is_open(); }
bool FtpClient::is_tls() const noexcept { return m_impl && m_impl->ctrl.is_tls(); }
bool FtpClient::is_data_encrypted() const noexcept { return m_impl && m_impl->data_prot_p; }

const ServerFeatures& FtpClient::features() const noexcept {
    static constexpr ServerFeatures kEmpty{};
    return m_impl ? m_impl->feats : kEmpty;
}

u16 FtpClient::last_reply_code() const noexcept { return m_impl ? m_impl->last_reply.code : 0u; }

StringRef FtpClient::last_reply_message() const noexcept {
    return m_impl ? m_impl->last_reply.message.as_ref() : StringRef{};
}

FtpResult<> FtpClient::upgrade_tls() {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    if (m_impl->ctrl.is_tls()) return FtpResult<>();

    KEEL_TRY(ensure_tls_ctx(m_impl));
    KEEL_TRY(exec_cmd(m_impl, "AUTH TLS"));
    if (m_impl->last_reply.code != 234u) {
        return FtpError::from_reply(m_impl->last_reply.code);
    }

    m_impl->reader.clear();
    const Error uerr = m_impl->ctrl.upgrade_client_ctx(m_impl->tls_ctx, m_impl->host.as_ref(), nullptr, m_impl->alloc);
    if (uerr.is_err()) return FtpError(uerr);

    m_impl->active_type = kNullOpt;
    KEEL_TRY(set_data_protection(true));
    return FtpResult<>();
}

FtpResult<> FtpClient::set_data_protection(bool encrypted) {
    if (!m_impl || !m_impl->ctrl.is_tls()) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    KEEL_TRY(exec_expect_2xx(m_impl, "PBSZ 0"));
    KEEL_TRY(exec_expect_2xx(m_impl, encrypted ? "PROT P" : "PROT C"));
    m_impl->data_prot_p = encrypted;
    return FtpResult<>();
}

FtpResult<> FtpClient::clear_command_channel() {
    if (!m_impl || !m_impl->ctrl.is_tls()) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    KEEL_TRY(exec_expect_2xx(m_impl, "CCC"));
    m_impl->reader.clear();
    const Error derr = m_impl->ctrl.downgrade_to_plain();
    if (derr.is_err()) return FtpError(derr);
    return FtpResult<>();
}

FtpResult<> FtpClient::login(StringRef user, StringRef password) {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);

    ArenaTemp scratch = get_scratch();
    String ucmd(scratch.allocator());
    ucmd.append("USER ");
    ucmd.append(user);
    KEEL_TRY(exec_cmd(m_impl, ucmd.as_ref()));

    if (m_impl->last_reply.code == 331u) {
        String pcmd(scratch.allocator());
        pcmd.append("PASS ");
        pcmd.append(password);
        KEEL_TRY(exec_cmd(m_impl, pcmd.as_ref()));
    }
    if (!m_impl->last_reply.is_positive_completion()) {
        return FtpError::from_reply(m_impl->last_reply.code);
    }

    if (m_impl->cfg.security == SecurityMode::ImplicitTls && m_impl->ctrl.is_tls()) {
        (void)set_data_protection(true);
    }

    if (exec_cmd(m_impl, "FEAT").is_ok() && m_impl->last_reply.code == 211u) {
        detail::parse_feat_reply(m_impl->last_reply.message.as_ref(), m_impl->feats);
    }

    if (m_impl->cfg.auto_utf8) {
        if (exec_cmd(m_impl, "OPTS UTF8 ON").is_ok() && m_impl->last_reply.is_positive_completion()) {
            m_impl->feats.utf8 = true;
        }
    }

    return FtpResult<>();
}

FtpResult<String> FtpClient::system_type(Allocator* alloc) {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    KEEL_TRY(exec_expect_2xx(m_impl, "SYST"));
    return m_impl->last_reply.message.clone(alloc ? alloc : m_alloc);
}

FtpResult<> FtpClient::noop() {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    return exec_expect_2xx(m_impl, "NOOP");
}

FtpResult<FtpReply> FtpClient::raw_command(StringRef cmd_line, Allocator* alloc) {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    KEEL_TRY(exec_cmd(m_impl, cmd_line));
    FtpReply out(alloc ? alloc : m_alloc);
    out.code = m_impl->last_reply.code;
    out.message = m_impl->last_reply.message.clone(alloc ? alloc : m_alloc);
    return out;
}

FtpResult<FtpReply> FtpClient::site(StringRef args, Allocator* alloc) {
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("SITE ");
    cmd.append(args);
    return raw_command(cmd.as_ref(), alloc);
}

FtpResult<> FtpClient::quit() noexcept {
    if (!m_impl || !m_impl->ctrl.is_open()) return FtpResult<>();
    const auto res = exec_cmd(m_impl, "QUIT");
    close();
    return res;
}

void FtpClient::close() noexcept {
    if (m_impl) {
        (void)m_impl->ctrl.close();
        m_impl->~ClientImpl();
        m_alloc->free_bytes(m_impl, sizeof(detail::ClientImpl), alignof(detail::ClientImpl));
        m_impl = nullptr;
        m_alloc = nullptr;
    }
}

FtpResult<String> FtpClient::pwd(Allocator* alloc) {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    KEEL_TRY(exec_expect_2xx(m_impl, "PWD"));
    auto res = detail::parse_pwd_reply(m_impl->last_reply.message.as_ref(), alloc ? alloc : m_alloc);
    if (res.is_err()) return FtpError(res.error());
    return move(res.value());
}

FtpResult<> FtpClient::cwd(StringRef path) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("CWD ");
    cmd.append(path);
    return exec_expect_2xx(m_impl, cmd.as_ref());
}

FtpResult<> FtpClient::cdup() {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    return exec_expect_2xx(m_impl, "CDUP");
}

FtpResult<> FtpClient::mkdir(StringRef path) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("MKD ");
    cmd.append(path);
    return exec_expect_2xx(m_impl, cmd.as_ref());
}

FtpResult<> FtpClient::rmdir(StringRef path) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("RMD ");
    cmd.append(path);
    return exec_expect_2xx(m_impl, cmd.as_ref());
}

FtpResult<> FtpClient::remove_file(StringRef path) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("DELE ");
    cmd.append(path);
    return exec_expect_2xx(m_impl, cmd.as_ref());
}

FtpResult<> FtpClient::rename(StringRef from_path, StringRef to_path) {
    if (!m_impl || from_path.empty() || to_path.empty()) return FtpError(ErrorCode::InvalidArgument);
    ArenaTemp scratch = get_scratch();
    String cmd1(scratch.allocator());
    cmd1.append("RNFR ");
    cmd1.append(from_path);
    KEEL_TRY(exec_cmd(m_impl, cmd1.as_ref()));
    if (m_impl->last_reply.code != 350u) {
        return FtpError::from_reply(m_impl->last_reply.code);
    }

    String cmd2(scratch.allocator());
    cmd2.append("RNTO ");
    cmd2.append(to_path);
    return exec_expect_2xx(m_impl, cmd2.as_ref());
}

FtpResult<u64> FtpClient::file_size(StringRef path) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    KEEL_TRY(ensure_transfer_type(m_impl, TransferType::Binary));
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("SIZE ");
    cmd.append(path);
    KEEL_TRY(exec_cmd(m_impl, cmd.as_ref()));
    if (m_impl->last_reply.code != 213u) {
        return FtpError::from_reply(m_impl->last_reply.code);
    }
    auto res = parse_u64(m_impl->last_reply.message.as_ref(), 10);
    if (res.is_err()) return FtpError(ErrorCode::InvalidData);
    return res.value();
}

FtpResult<i64> FtpClient::mod_time_ns(StringRef path) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("MDTM ");
    cmd.append(path);
    KEEL_TRY(exec_cmd(m_impl, cmd.as_ref()));
    if (m_impl->last_reply.code != 213u) {
        return FtpError::from_reply(m_impl->last_reply.code);
    }
    auto res = parse_ftp_timestamp_ns(m_impl->last_reply.message.as_ref());
    if (res.is_err()) return FtpError(ErrorCode::InvalidData);
    return res.value();
}

FtpResult<DirEntry> FtpClient::stat_entry(StringRef path, Allocator* alloc) {
    if (!m_impl || path.empty()) return FtpError(ErrorCode::InvalidArgument);
    Allocator* a = alloc ? alloc : m_alloc;
    ArenaTemp scratch = get_scratch(a);

    String cmd(scratch.allocator());
    cmd.append("MLST ");
    cmd.append(path);
    KEEL_TRY(exec_cmd(m_impl, cmd.as_ref()));
    if (m_impl->last_reply.code == 250u) {
        const StringRef msg = m_impl->last_reply.message.as_ref();
        usize pos = 0;
        while (pos < msg.size()) {
            usize nl = msg.find('\n', pos);
            if (nl == kInvalidIndex) nl = msg.size();
            const StringRef line = msg.substr(pos, nl - pos);
            pos = nl + 1;
            if (line.find('=') != kInvalidIndex && line.find(';') != kInvalidIndex) {
                auto parsed = parse_mlsx_line(line, a);
                if (parsed.is_ok()) {
                    DirEntry e = move(parsed.value());
                    if (e.name.as_ref() != "/") {
                        const StringRef bn = path_basename(e.name.as_ref());
                        if (!bn.empty()) {
                            String clean = String::from(bn, a);
                            e.name = move(clean);
                        }
                    }
                    return e;
                }
            }
        }
    }

    // Fallback via SIZE + MDTM
    auto sz_res = file_size(path);
    if (sz_res.is_ok()) {
        DirEntry e(a);
        e.name.assign(path_basename(path));
        e.kind = EntryKind::File;
        e.size = sz_res.value();
        auto mt = mod_time_ns(path);
        if (mt.is_ok()) e.mtime_ns = mt.value();
        return e;
    }
    return FtpError::from_reply(m_impl->last_reply.code);
}

FtpResult<Array<DirEntry>> FtpClient::list_dir(StringRef path, Allocator* alloc) {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    Allocator* a = alloc ? alloc : m_alloc;
    ArenaTemp scratch = get_scratch(a);

    const bool use_mlsd = m_impl->feats.mlsd;
    String cmd(scratch.allocator());
    cmd.append(use_mlsd ? "MLSD" : "LIST");
    if (!path.empty()) {
        cmd.push_back(' ');
        cmd.append(path);
    }

    auto d_res = open_data_channel(m_impl, cmd.as_ref(), 0, TransferType::Ascii);
    bool actually_mlsd = use_mlsd;
    if (d_res.is_err() && use_mlsd && (d_res.error().reply_code == 500u || d_res.error().reply_code == 502u)) {
        cmd.clear();
        cmd.append("LIST");
        if (!path.empty()) {
            cmd.push_back(' ');
            cmd.append(path);
        }
        actually_mlsd = false;
        d_res = open_data_channel(m_impl, cmd.as_ref(), 0, TransferType::Ascii);
    }
    if (d_res.is_err()) return d_res.error();

    net::NetStream data = move(d_res.value());
    net::LineReader lreader(4096, scratch.allocator());
    String line(scratch.allocator());
    Array<DirEntry> entries(a);

    for (;;) {
        auto lr = lreader.read_line(data, line, 16384);
        if (lr.is_err()) {
            detail::finish_data_stream(data, false);
            return FtpError(lr.error());
        }
        if (!lr.value()) break;
        if (line.empty()) continue;

        if (actually_mlsd) {
            auto pres = parse_mlsx_line(line.as_ref(), a);
            if (pres.is_ok()) {
                const EntryKind k = pres.value().kind;
                if (k != EntryKind::CurrentDir && k != EntryKind::ParentDir &&
                    pres.value().name != "." && pres.value().name != "..") {
                    entries.push_back(move(pres.value()));
                }
            }
        } else {
            auto pres = parse_list_line(line.as_ref(), a);
            if (pres.has_value()) {
                entries.push_back(move(pres.value()));
            }
        }
    }

    KEEL_TRY(complete_data_channel(m_impl, data, false));
    return entries;
}

FtpResult<Array<String>> FtpClient::list_names(StringRef path, Allocator* alloc) {
    if (!m_impl) return FtpError(ErrorCode::InvalidArgument);
    Allocator* a = alloc ? alloc : m_alloc;
    ArenaTemp scratch = get_scratch(a);

    String cmd(scratch.allocator());
    cmd.append("NLST");
    if (!path.empty()) {
        cmd.push_back(' ');
        cmd.append(path);
    }

    KEEL_TRY_ASSIGN(net::NetStream data, open_data_channel(m_impl, cmd.as_ref(), 0, TransferType::Ascii));
    net::LineReader lreader(4096, scratch.allocator());
    String line(scratch.allocator());
    Array<String> names(a);

    for (;;) {
        auto lr = lreader.read_line(data, line, 16384);
        if (lr.is_err()) {
            detail::finish_data_stream(data, false);
            return FtpError(lr.error());
        }
        if (!lr.value()) break;
        if (!line.empty() && line != "." && line != "..") {
            names.push_back(line.clone(a));
        }
    }

    KEEL_TRY(complete_data_channel(m_impl, data, false));
    return names;
}

FtpResult<u64> FtpClient::download_stream(
    StringRef remote_path,
    FunctionRef<Error(ByteRef chunk)> sink,
    const TransferOptions& opts
) {
    if (!m_impl || remote_path.empty()) return FtpError(ErrorCode::InvalidArgument);

    u64 expected_total = 0;
    if (opts.on_progress && m_impl->feats.size && opts.type == TransferType::Binary) {
        auto sz = file_size(remote_path);
        if (sz.is_ok()) expected_total = sz.value();
    }

    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append("RETR ");
    cmd.append(remote_path);

    KEEL_TRY_ASSIGN(net::NetStream data, open_data_channel(m_impl, cmd.as_ref(), opts.resume_offset, opts.type));

    u8 buf[32768]{};
    u8 ascii_dec[32769]{};
    bool pending_cr = false;
    u64 transferred = 0;

    for (;;) {
        auto r = data.read(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) {
            detail::finish_data_stream(data, false);
            return FtpError(r.error());
        }
        if (r.value() == 0u) {
            if (opts.type == TransferType::Ascii && pending_cr) {
                const u8 cr = as<u8>('\r');
                const Error serr = sink(ByteRef(&cr, 1));
                if (serr.is_err()) {
                    detail::finish_data_stream(data, false);
                    (void)read_reply(m_impl);
                    return FtpError(serr);
                }
                ++transferred;
            }
            break;
        }

        ByteRef out_slice(buf, r.value());
        if (opts.type == TransferType::Ascii) {
            const usize dec_len = detail::decode_nvt_ascii_chunk(
                out_slice,
                pending_cr,
                MutByteRef(ascii_dec, sizeof(ascii_dec))
            );
            out_slice = ByteRef(ascii_dec, dec_len);
        }

        if (!out_slice.empty()) {
            const Error serr = sink(out_slice);
            if (serr.is_err()) {
                detail::finish_data_stream(data, false);
                (void)read_reply(m_impl);
                return FtpError(serr);
            }
        }

        transferred += out_slice.size();
        if (opts.on_progress && !opts.on_progress(opts.resume_offset + transferred, expected_total)) {
            detail::finish_data_stream(data, false);
            (void)read_reply(m_impl);
            return FtpError(ErrorCode::Cancelled);
        }
    }

    KEEL_TRY(complete_data_channel(m_impl, data, false));
    return transferred;
}

FtpResult<Array<u8>> FtpClient::download_bytes(
    StringRef remote_path,
    const TransferOptions& opts,
    Allocator* alloc
) {
    Array<u8> out(alloc ? alloc : m_alloc);
    auto res = download_stream(
        remote_path,
        [&out](ByteRef chunk) -> Error {
            const usize old_sz = out.size();
            out.resize(old_sz + chunk.size());
            mem_copy(out.data() + old_sz, chunk.data(), chunk.size());
            return Error::ok();
        },
        opts
    );
    if (res.is_err()) return res.error();
    return out;
}

FtpResult<u64> FtpClient::download_file(
    StringRef remote_path,
    StringRef local_path,
    const TransferOptions& opts
) {
    const FileMode mode = (opts.resume_offset > 0u) ? FileMode::ReadWrite : FileMode::Write;
    auto fres = File::open(local_path, mode);
    if (fres.is_err()) return FtpError(fres.error());
    File file = move(fres.value());

    if (opts.resume_offset > 0u) {
        auto sres = file.seek(as<i64>(opts.resume_offset), SeekOrigin::Begin);
        if (sres.is_err()) return FtpError(sres.error());
    }

    auto dres = download_stream(
        remote_path,
        [&file](ByteRef chunk) -> Error {
            file.write(chunk);
            return file.sticky_error();
        },
        opts
    );
    const Error cerr = file.close();
    if (dres.is_err()) return dres.error();
    if (cerr.is_err()) return FtpError(cerr);
    return dres.value();
}

FtpResult<u64> FtpClient::upload_stream(
    StringRef remote_path,
    FunctionRef<Result<usize>(MutByteRef buf)> source,
    u64 total_size_hint,
    bool append,
    const TransferOptions& opts
) {
    if (!m_impl || remote_path.empty()) return FtpError(ErrorCode::InvalidArgument);

    ArenaTemp scratch = get_scratch();
    String cmd(scratch.allocator());
    cmd.append(append ? "APPE " : "STOR ");
    cmd.append(remote_path);

    const u64 rest_off = append ? 0u : opts.resume_offset;
    KEEL_TRY_ASSIGN(net::NetStream data, open_data_channel(m_impl, cmd.as_ref(), rest_off, opts.type));

    u8 buf[32768]{};
    bool prev_was_cr = false;
    u64 sent = 0;

    for (;;) {
        auto r = source(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) {
            detail::finish_data_stream(data, true);
            return FtpError(r.error());
        }
        if (r.value() == 0u) break;

        const ByteRef chunk(buf, r.value());
        const Error werr = (opts.type == TransferType::Ascii)
                               ? detail::write_nvt_ascii_chunk(chunk, prev_was_cr, data)
                               : data.write_all(chunk);
        if (werr.is_err()) {
            detail::finish_data_stream(data, true);
            return FtpError(werr);
        }

        sent += r.value();
        if (opts.on_progress && !opts.on_progress(rest_off + sent, total_size_hint)) {
            detail::finish_data_stream(data, true);
            (void)read_reply(m_impl);
            return FtpError(ErrorCode::Cancelled);
        }
    }

    KEEL_TRY(complete_data_channel(m_impl, data, true));
    return sent;
}

FtpResult<u64> FtpClient::upload_reader(
    StringRef remote_path,
    const ByteReader& reader,
    bool append,
    const TransferOptions& opts
) {
    const u64 total = reader.size();
    u64 cursor = append ? 0u : opts.resume_offset;
    if (cursor > total) {
        return FtpError(ErrorCode::OutOfRange);
    }
    return upload_stream(
        remote_path,
        [&reader, &cursor](MutByteRef buf) -> Result<usize> {
            auto r = reader.read_at(cursor, buf);
            if (r.is_ok()) cursor += r.value();
            return r;
        },
        total,
        append,
        opts
    );
}

FtpResult<u64> FtpClient::upload_bytes(
    StringRef remote_path,
    ByteRef data,
    bool append,
    const TransferOptions& opts
) {
    MemoryReader mr(data);
    return upload_reader(remote_path, mr, append, opts);
}

FtpResult<u64> FtpClient::upload_file(
    StringRef remote_path,
    StringRef local_path,
    bool append,
    const TransferOptions& opts
) {
    auto fr_res = FileReader::open(local_path);
    if (fr_res.is_err()) return FtpError(fr_res.error());
    return upload_reader(remote_path, fr_res.value(), append, opts);
}

FtpResult<Array<u8>> url_download_bytes(StringRef url, const ClientConfig& cfg, Allocator* alloc) {
    auto uri_res = net::parse_uri(url);
    if (uri_res.is_err() || uri_res.value().path.empty() || uri_res.value().path.ends_with('/')) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    ArenaTemp scratch = get_scratch(alloc);
    auto path_dec = net::percent_decode(uri_res.value().path, scratch.allocator());
    if (path_dec.is_err()) return FtpError(path_dec.error());

    KEEL_TRY_ASSIGN(FtpClient client, FtpClient::connect_url(url, cfg, alloc));
    auto res = client.download_bytes(path_dec.value().as_ref(), {}, alloc);
    (void)client.quit();
    return res;
}

FtpResult<u64> url_upload_bytes(StringRef url, ByteRef data, const ClientConfig& cfg) {
    auto uri_res = net::parse_uri(url);
    if (uri_res.is_err() || uri_res.value().path.empty() || uri_res.value().path.ends_with('/')) {
        return FtpError(ErrorCode::InvalidArgument);
    }
    ArenaTemp scratch = get_scratch();
    auto path_dec = net::percent_decode(uri_res.value().path, scratch.allocator());
    if (path_dec.is_err()) return FtpError(path_dec.error());

    KEEL_TRY_ASSIGN(FtpClient client, FtpClient::connect_url(url, cfg));
    auto res = client.upload_bytes(path_dec.value().as_ref(), data, false, {});
    (void)client.quit();
    return res;
}

} // namespace keel::ftp
