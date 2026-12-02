#include "ftp_internal.h"

#include "keel/format.h"
#include "keel/fs.h"
#include "keel/number.h"

namespace keel::ftp::detail {

namespace {

enum class CmdStatus : u8 {
    NotMatched = 0,
    Handled    = 1,
    CloseConn  = 2,
};

struct SessionState {
    ServerImpl* srv = nullptr;
    const Atomic<bool>* cancel_flag = nullptr;
    net::NetStream ctrl;
    net::LineReader reader;
    net::TcpListener pasv_listener;
    Optional<net::SocketAddr> active_target{};

    SmallString<128> pending_user;
    PathBuf home_vpath;
    PathBuf cwd;
    PathBuf rnfr_vpath;

    PermFlags perms = PermFlags::None;
    TransferType transfer_type = TransferType::Binary;
    u64 rest_offset = 0;
    bool authenticated = false;
    bool prot_p = false;

    SessionState(ServerImpl* s, const Atomic<bool>* cf) noexcept
        : srv(s), cancel_flag(cf), reader(4096, default_allocator()) {
        home_vpath.assign("/");
        cwd.assign("/");
    }
};

[[nodiscard]] Error send_reply(net::NetStream& ctrl, u16 code, StringRef msg) noexcept {
    SmallString<1024> out;
    const usize first_nl = msg.find('\n');
    if (first_nl == kInvalidIndex) {
        format_into(out, "{} {}\r\n", as<u32>(code), msg);
        return ctrl.write_str(out.as_ref());
    }

    usize pos = 0;
    bool is_first = true;
    for (;;) {
        const usize nl = msg.find('\n', pos);
        if (nl == kInvalidIndex) {
            format_into(out, "{} {}\r\n", as<u32>(code), msg.substr(pos));
            break;
        }
        StringRef line = msg.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (is_first) {
            format_into(out, "{}-{}\r\n", as<u32>(code), line);
            is_first = false;
        } else {
            if (!line.empty() && line[0] >= '0' && line[0] <= '9') {
                out.push_back(' ');
            }
            out.append(line);
            out.append("\r\n");
        }
        pos = nl + 1;
    }
    return ctrl.write_str(out.as_ref());
}

void resolve_session_paths(const SessionState& st, StringRef arg, PathBuf& out_client_vp, PathBuf& out_vfs_vp) {
    canonicalize_virtual_path_into(st.cwd.as_ref(), arg.empty() ? StringRef(".") : arg, out_client_vp);
    if (st.home_vpath.as_ref() == "/" || st.home_vpath.empty()) {
        out_vfs_vp.assign(out_client_vp.as_ref());
        return;
    }
    PathBuf combined;
    combined.assign(st.home_vpath.as_ref());
    if (!out_client_vp.as_ref().starts_with('/')) combined.push_back('/');
    combined.append(out_client_vp.as_ref());
    canonicalize_virtual_path_into("/", combined.as_ref(), out_vfs_vp);
}

[[nodiscard]] u16 vfs_error_to_ftp_code(Error err) noexcept {
    switch (err.code) {
    case ErrorCode::PermissionDenied:
    case ErrorCode::NotFound:
    case ErrorCode::AlreadyExists:
        return 550;
    case ErrorCode::OutOfRange:
        return 554;
    case ErrorCode::InvalidArgument:
    case ErrorCode::InvalidData:
        return 501;
    default:
        return 451;
    }
}

[[nodiscard]] Result<net::TcpListener> bind_pasv_listener(ServerImpl* srv, const net::IpAddr& bind_ip) {
    net::ListenOptions lopts{};
    lopts.reuse_addr = true;
    lopts.ipv6_only = bind_ip.is_v6();

    if (srv->cfg.pasv_port_min == 0u || srv->cfg.pasv_port_max < srv->cfg.pasv_port_min) {
        return net::TcpListener::bind(net::SocketAddr(bind_ip, 0), lopts);
    }

    const u32 span = as<u32>(srv->cfg.pasv_port_max - srv->cfg.pasv_port_min) + 1u;
    const u32 start = srv->pasv_rr.fetch_add(1u, MemoryOrder::Relaxed);
    Error last_err{ErrorCode::AlreadyExists, 0};
    for (u32 i = 0; i < span; ++i) {
        const u16 port = as<u16>(srv->cfg.pasv_port_min + ((start + i) % span));
        auto res = net::TcpListener::bind(net::SocketAddr(bind_ip, port), lopts);
        if (res.is_ok()) return move(res.value());
        last_err = res.error();
    }
    return last_err;
}

[[nodiscard]] Result<net::NetStream> open_server_data_stream(SessionState& st) {
    if ((st.srv->cfg.tls_policy == TlsPolicy::RequireExplicit || st.srv->cfg.tls_policy == TlsPolicy::Implicit) &&
        !st.prot_p) {
        (void)send_reply(st.ctrl, 521, "Data connection requires PROT P");
        return Error{ErrorCode::PermissionDenied, 0};
    }

    net::TcpStream raw_tcp;
    if (st.pasv_listener.is_open()) {
        auto ares = st.pasv_listener.accept(st.srv->cfg.transfer_timeout_ms, &st.srv->wake_pipe, st.cancel_flag);
        (void)st.pasv_listener.close();
        if (ares.is_err()) {
            (void)send_reply(st.ctrl, 425, "Cannot open passive data connection");
            return ares.error();
        }
        raw_tcp = move(ares.value());
    } else if (st.active_target.has_value()) {
        const net::SocketAddr target = st.active_target.value();
        st.active_target = kNullOpt;

        net::TcpOptions topts{};
        topts.connect_timeout_ms = st.srv->cfg.transfer_timeout_ms;
        topts.io_timeout_ms = st.srv->cfg.transfer_timeout_ms;
        topts.cancel_flag = st.cancel_flag;

        auto cres = net::TcpStream::connect(target, topts);
        if (cres.is_err()) {
            (void)send_reply(st.ctrl, 425, "Cannot open active data connection");
            return cres.error();
        }
        raw_tcp = move(cres.value());
    } else {
        (void)send_reply(st.ctrl, 425, "Use PASV, EPSV, PORT, or EPRT first");
        return Error{ErrorCode::InvalidArgument, 0};
    }

    raw_tcp.set_io_timeout_ms(st.srv->cfg.transfer_timeout_ms);
    raw_tcp.set_cancel_flag(st.cancel_flag);

    KEEL_TRY(send_reply(st.ctrl, 150, "Opening data connection"));

    net::NetStream data(move(raw_tcp));
    if (st.prot_p) {
        const Error uerr = data.upgrade_server(st.srv->tls_ctx, default_allocator());
        if (uerr.is_err()) {
            (void)data.close();
            (void)send_reply(st.ctrl, 425, "TLS handshake failed on data connection");
            return uerr;
        }
        if (st.srv->cfg.require_tls_session_reuse && !data.is_session_reused()) {
            (void)data.close();
            (void)send_reply(st.ctrl, 425, "TLS session reuse required on data connection");
            return Error{ErrorCode::PermissionDenied, 0};
        }
        data.set_require_close_notify(true);
    }
    return data;
}

// ----------------------------------------------------------------------------
// Pre-auth & session-wide commands (`QUIT`, `NOOP`, `SYST`, `FEAT`, `OPTS`, `HELP`, `ABOR`)
// ----------------------------------------------------------------------------

[[nodiscard]] CmdStatus handle_general_cmd(SessionState& st, StringRef verb, StringRef arg) {
    if (eq_icase(verb, "QUIT")) {
        (void)send_reply(st.ctrl, 221, "Goodbye");
        return CmdStatus::CloseConn;
    }
    if (eq_icase(verb, "NOOP")) {
        (void)send_reply(st.ctrl, 200, "NOOP ok");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "SYST")) {
        (void)send_reply(st.ctrl, 215, "UNIX Type: L8");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "FEAT")) {
        SmallString<256> feat;
        feat.append("Features:\n EPSV\n EPRT\n PASV\n UTF8\n MLST type*;size*;modify*;perm*;\n MLSD\n SIZE\n MDTM\n REST STREAM\n");
        if (st.srv->cfg.tls_policy != TlsPolicy::Disabled) {
            feat.append(" AUTH TLS\n PBSZ\n PROT\n");
        }
        feat.append("End");
        (void)send_reply(st.ctrl, 211, feat.as_ref());
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "OPTS")) {
        if (starts_with_icase(arg, "UTF8")) {
            (void)send_reply(st.ctrl, 200, "UTF8 mode enabled");
        } else if (starts_with_icase(arg, "MLST")) {
            (void)send_reply(st.ctrl, 200, "MLST options set");
        } else {
            (void)send_reply(st.ctrl, 501, "Unsupported OPTS parameter");
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "HELP")) {
        (void)send_reply(st.ctrl, 214, "keel_ftp RFC 959/2428/2640/3659/4217 server");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "ABOR")) {
        (void)st.pasv_listener.close();
        st.active_target = kNullOpt;
        st.rest_offset = 0;
        (void)send_reply(st.ctrl, 226, "ABOR ok");
        return CmdStatus::Handled;
    }
    return CmdStatus::NotMatched;
}

// ----------------------------------------------------------------------------
// RFC 4217 TLS commands (`AUTH`, `PBSZ`, `PROT`, `CCC`)
// ----------------------------------------------------------------------------

[[nodiscard]] CmdStatus handle_tls_cmd(SessionState& st, StringRef verb, StringRef arg) {
    if (eq_icase(verb, "AUTH")) {
        if (st.srv->cfg.tls_policy == TlsPolicy::Disabled || st.srv->cfg.tls_policy == TlsPolicy::Implicit) {
            (void)send_reply(st.ctrl, 502, "AUTH not enabled");
            return CmdStatus::Handled;
        }
        if (st.ctrl.is_tls()) {
            (void)send_reply(st.ctrl, 503, "Already using TLS");
            return CmdStatus::Handled;
        }
        if (!eq_icase(arg, "TLS") && !eq_icase(arg, "SSL")) {
            (void)send_reply(st.ctrl, 504, "Unsupported AUTH mechanism");
            return CmdStatus::Handled;
        }
        if (send_reply(st.ctrl, 234, "Proceed with TLS negotiation").is_err()) {
            return CmdStatus::CloseConn;
        }
        st.reader.clear();
        if (st.ctrl.upgrade_server(st.srv->tls_ctx, default_allocator()).is_err()) {
            return CmdStatus::CloseConn;
        }
        st.authenticated = false;
        st.pending_user.clear();
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "PBSZ")) {
        (void)send_reply(st.ctrl, st.ctrl.is_tls() ? 200u : 503u, st.ctrl.is_tls() ? "PBSZ=0" : "PBSZ requires TLS");
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "PROT")) {
        if (!st.ctrl.is_tls()) {
            (void)send_reply(st.ctrl, 503, "PROT requires TLS");
        } else if (eq_icase(arg, "P")) {
            st.prot_p = true;
            (void)send_reply(st.ctrl, 200, "Protection level set to Private");
        } else if (eq_icase(arg, "C")) {
            if (st.srv->cfg.tls_policy == TlsPolicy::RequireExplicit ||
                st.srv->cfg.tls_policy == TlsPolicy::Implicit) {
                (void)send_reply(st.ctrl, 536, "Policy requires PROT P");
            } else {
                st.prot_p = false;
                (void)send_reply(st.ctrl, 200, "Protection level set to Clear");
            }
        } else {
            (void)send_reply(st.ctrl, 504, "Unsupported PROT level");
        }
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "CCC")) {
        if (!st.ctrl.is_tls()) {
            (void)send_reply(st.ctrl, 503, "Not using TLS");
            return CmdStatus::Handled;
        }
        if (st.srv->cfg.tls_policy == TlsPolicy::RequireExplicit ||
            st.srv->cfg.tls_policy == TlsPolicy::Implicit) {
            (void)send_reply(st.ctrl, 534, "Policy forbids CCC");
            return CmdStatus::Handled;
        }
        if (send_reply(st.ctrl, 200, "Clearing command channel").is_err()) {
            return CmdStatus::CloseConn;
        }
        st.reader.clear();
        return st.ctrl.downgrade_to_plain().is_ok() ? CmdStatus::Handled : CmdStatus::CloseConn;
    }

    return CmdStatus::NotMatched;
}

// ----------------------------------------------------------------------------
// Login & Authentication (`USER`, `PASS`, `ACCT`)
// ----------------------------------------------------------------------------

[[nodiscard]] CmdStatus handle_auth_cmd(SessionState& st, StringRef verb, StringRef arg) {
    if (eq_icase(verb, "USER")) {
        if (st.srv->cfg.tls_policy == TlsPolicy::RequireExplicit && !st.ctrl.is_tls()) {
            (void)send_reply(st.ctrl, 530, "Must issue AUTH TLS before USER");
            return CmdStatus::Handled;
        }
        if (arg.empty()) {
            (void)send_reply(st.ctrl, 501, "Missing username");
            return CmdStatus::Handled;
        }
        st.authenticated = false;
        st.pending_user.assign(arg);
        (void)send_reply(st.ctrl, 331, "User name okay, need password");
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "PASS")) {
        if (st.pending_user.empty()) {
            (void)send_reply(st.ctrl, 503, "Login with USER first");
            return CmdStatus::Handled;
        }
        AuthResult ares(default_allocator());
        const bool is_anon = eq_icase(st.pending_user.as_ref(), "anonymous") ||
                             eq_icase(st.pending_user.as_ref(), "ftp");
        if (st.srv->auth_cb) {
            LockGuard<Mutex> lk(st.srv->auth_mutex);
            ares = st.srv->auth_cb(st.pending_user.as_ref(), arg);
        } else if (is_anon && st.srv->cfg.allow_anonymous) {
            ares = AuthResult::allow(st.srv->cfg.anonymous_permissions, "/", default_allocator());
        }

        if (!ares.granted) {
            st.pending_user.clear();
            (void)send_reply(st.ctrl, 530, "Login incorrect");
            return CmdStatus::Handled;
        }

        st.authenticated = true;
        st.perms = ares.permissions;
        canonicalize_virtual_path_into("/", ares.home_dir.as_ref(), st.home_vpath);
        st.cwd.assign("/");
        st.rnfr_vpath.clear();
        st.rest_offset = 0;
        (void)send_reply(st.ctrl, 230, "Login successful");
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "ACCT")) {
        (void)send_reply(st.ctrl, 202, "ACCT not needed");
        return CmdStatus::Handled;
    }

    return CmdStatus::NotMatched;
}

// ----------------------------------------------------------------------------
// Session parameters & filesystem metadata (`TYPE`, `MODE`, `STRU`, `REST`, `PWD`, `CWD`, `MKD`, `SIZE`, `MDTM`, ...)
// ----------------------------------------------------------------------------

[[nodiscard]] CmdStatus handle_session_and_meta_cmd(SessionState& st, StringRef verb, StringRef arg) {
    if (eq_icase(verb, "TYPE")) {
        if (starts_with_icase(arg, "I") || eq_icase(arg, "L 8")) {
            st.transfer_type = TransferType::Binary;
            (void)send_reply(st.ctrl, 200, "Type set to I");
        } else if (starts_with_icase(arg, "A")) {
            st.transfer_type = TransferType::Ascii;
            (void)send_reply(st.ctrl, 200, "Type set to A");
        } else {
            (void)send_reply(st.ctrl, 504, "Unsupported TYPE");
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "MODE")) {
        (void)send_reply(st.ctrl, eq_icase(arg, "S") ? 200u : 504u,
                         eq_icase(arg, "S") ? "Mode S ok" : "Unsupported MODE");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "STRU")) {
        (void)send_reply(st.ctrl, eq_icase(arg, "F") ? 200u : 504u,
                         eq_icase(arg, "F") ? "Structure F ok" : "Unsupported STRU");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "SITE")) {
        (void)send_reply(st.ctrl, 200, "SITE command acknowledged");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "STAT") && arg.empty()) {
        (void)send_reply(st.ctrl, 211, "keel_ftp session active");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "REST")) {
        auto off = parse_u64(arg, 10);
        if (off.is_err()) {
            (void)send_reply(st.ctrl, 501, "Invalid REST offset");
        } else {
            st.rest_offset = off.value();
            SmallString<64> msg;
            format_into(msg, "Restarting at {}", st.rest_offset);
            (void)send_reply(st.ctrl, 350, msg.as_ref());
        }
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "PWD") || eq_icase(verb, "XPWD")) {
        String q = quote_pwd_path(st.cwd.as_ref(), default_allocator());
        q.append(" is current directory");
        (void)send_reply(st.ctrl, 257, q.as_ref());
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "CWD") || eq_icase(verb, "XCWD")) {
        if (!has_perm(st.perms, PermFlags::List)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        auto sres = st.srv->vfs->stat(vv.as_ref(), default_allocator());
        if (sres.is_err() || !sres.value().is_dir()) {
            (void)send_reply(st.ctrl, 550, "Directory not found");
        } else {
            st.cwd.assign(cv.as_ref());
            (void)send_reply(st.ctrl, 250, "Directory successfully changed");
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "CDUP") || eq_icase(verb, "XCUP")) {
        if (!has_perm(st.perms, PermFlags::List)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf next_cwd;
        canonicalize_virtual_path_into(st.cwd.as_ref(), "..", next_cwd);
        st.cwd.assign(next_cwd.as_ref());
        (void)send_reply(st.ctrl, 250, "Directory successfully changed");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "MKD") || eq_icase(verb, "XMKD")) {
        if (!has_perm(st.perms, PermFlags::CreateDir)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        if (arg.empty()) {
            (void)send_reply(st.ctrl, 501, "Missing directory path");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        const Error err = st.srv->vfs->make_dir(vv.as_ref());
        if (err.is_err()) {
            (void)send_reply(st.ctrl, vfs_error_to_ftp_code(err), "Failed to create directory");
        } else {
            String q = quote_pwd_path(cv.as_ref(), default_allocator());
            q.append(" created");
            (void)send_reply(st.ctrl, 257, q.as_ref());
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "RMD") || eq_icase(verb, "XRMD")) {
        if (!has_perm(st.perms, PermFlags::Delete)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        const Error err = st.srv->vfs->remove_dir(vv.as_ref());
        (void)send_reply(st.ctrl, err.is_ok() ? 250u : vfs_error_to_ftp_code(err),
                         err.is_ok() ? "Directory removed" : "Failed to remove directory");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "DELE")) {
        if (!has_perm(st.perms, PermFlags::Delete)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        const Error err = st.srv->vfs->remove_file(vv.as_ref());
        (void)send_reply(st.ctrl, err.is_ok() ? 250u : vfs_error_to_ftp_code(err),
                         err.is_ok() ? "File deleted" : "Failed to delete file");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "RNFR")) {
        if (!has_perm(st.perms, PermFlags::Rename)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        if (st.srv->vfs->stat(vv.as_ref(), default_allocator()).is_err()) {
            (void)send_reply(st.ctrl, 550, "Source path does not exist");
        } else {
            st.rnfr_vpath.assign(vv.as_ref());
            (void)send_reply(st.ctrl, 350, "Ready for RNTO");
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "RNTO")) {
        if (!has_perm(st.perms, PermFlags::Rename)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        if (st.rnfr_vpath.empty()) {
            (void)send_reply(st.ctrl, 503, "RNFR required before RNTO");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        const Error err = st.srv->vfs->rename(st.rnfr_vpath.as_ref(), vv.as_ref());
        st.rnfr_vpath.clear();
        (void)send_reply(st.ctrl, err.is_ok() ? 250u : vfs_error_to_ftp_code(err),
                         err.is_ok() ? "Rename successful" : "Rename failed");
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "SIZE")) {
        if (!has_perm(st.perms, PermFlags::Read)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        auto sres = st.srv->vfs->stat(vv.as_ref(), default_allocator());
        if (sres.is_err() || sres.value().is_dir()) {
            (void)send_reply(st.ctrl, 550, "Could not get file size");
        } else {
            char sbuf[24]{};
            (void)send_reply(st.ctrl, 213, format_u64_to(sres.value().size, MutStringRef(sbuf, sizeof(sbuf))));
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "MDTM")) {
        if (!has_perm(st.perms, PermFlags::Read)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        auto sres = st.srv->vfs->stat(vv.as_ref(), default_allocator());
        if (sres.is_err()) {
            (void)send_reply(st.ctrl, 550, "File not found");
        } else {
            const FixedString<24> ts = format_ftp_timestamp(sres.value().mtime_ns, false);
            (void)send_reply(st.ctrl, 213, ts.as_ref());
        }
        return CmdStatus::Handled;
    }
    if (eq_icase(verb, "MLST")) {
        if (!has_perm(st.perms, PermFlags::List)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        auto sres = st.srv->vfs->stat(vv.as_ref(), default_allocator());
        if (sres.is_err()) {
            (void)send_reply(st.ctrl, 550, "Path not found");
        } else {
            DirEntry e = move(sres.value());
            e.name.assign(cv.as_ref());
            const String fact = format_mlsx_entry(e, st.perms, default_allocator());
            SmallString<512> body;
            format_into(body, "Listing {}\n {}\nEnd", cv.as_ref(), fact.as_ref());
            (void)send_reply(st.ctrl, 250, body.as_ref());
        }
        return CmdStatus::Handled;
    }

    return CmdStatus::NotMatched;
}

// ----------------------------------------------------------------------------
// Data channel establishment (`EPSV`, `PASV`, `PORT`, `EPRT`)
// ----------------------------------------------------------------------------

[[nodiscard]] CmdStatus handle_data_setup_cmd(SessionState& st, StringRef verb, StringRef arg) {
    if (eq_icase(verb, "EPSV")) {
        if (eq_icase(arg, "ALL")) {
            (void)send_reply(st.ctrl, 200, "EPSV ALL ok");
            return CmdStatus::Handled;
        }
        auto loc_res = st.ctrl.local_addr();
        if (loc_res.is_err()) {
            (void)send_reply(st.ctrl, 425, "Cannot determine local address");
            return CmdStatus::Handled;
        }
        const net::IpAddr local_ip = loc_res.value().ip;
        if (!arg.empty()) {
            const bool want_v6 = (arg == "2");
            const bool want_v4 = (arg == "1");
            if ((!want_v4 && !want_v6) || (want_v6 != local_ip.is_v6())) {
                (void)send_reply(st.ctrl, 522, local_ip.is_v6() ? "Network protocol not supported, use (2)"
                                                                : "Network protocol not supported, use (1)");
                return CmdStatus::Handled;
            }
        }
        (void)st.pasv_listener.close();
        st.active_target = kNullOpt;
        auto lres = bind_pasv_listener(st.srv, local_ip);
        if (lres.is_err()) {
            (void)send_reply(st.ctrl, 425, "Failed to bind passive socket");
            return CmdStatus::Handled;
        }
        st.pasv_listener = move(lres.value());
        const u16 p = st.pasv_listener.local_addr().value().port;
        FixedString<64> msg{};
        format_into(msg, "Entering Extended Passive Mode (|||{}|)", as<u32>(p));
        (void)send_reply(st.ctrl, 229, msg.as_ref());
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "PASV")) {
        auto loc_res = st.ctrl.local_addr();
        if (loc_res.is_err()) {
            (void)send_reply(st.ctrl, 425, "Cannot determine local address");
            return CmdStatus::Handled;
        }
        const net::IpAddr local_ip = loc_res.value().ip;
        const net::IpAddr adv_ip = st.srv->cfg.external_pasv_ip.has_value()
                                       ? st.srv->cfg.external_pasv_ip.value()
                                       : local_ip.to_canonical();
        if (!adv_ip.is_v4()) {
            (void)send_reply(st.ctrl, 522, "PASV requires IPv4; use EPSV");
            return CmdStatus::Handled;
        }
        (void)st.pasv_listener.close();
        st.active_target = kNullOpt;
        auto lres = bind_pasv_listener(st.srv, local_ip);
        if (lres.is_err()) {
            (void)send_reply(st.ctrl, 425, "Failed to bind passive socket");
            return CmdStatus::Handled;
        }
        st.pasv_listener = move(lres.value());
        const u16 p = st.pasv_listener.local_addr().value().port;
        const FixedString<64> tup = format_port_arg(adv_ip.as_v4(), p);
        FixedString<96> msg{};
        format_into(msg, "Entering Passive Mode ({})", tup.as_ref());
        (void)send_reply(st.ctrl, 227, msg.as_ref());
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "PORT") || eq_icase(verb, "EPRT")) {
        if (!st.srv->cfg.allow_active_mode) {
            (void)send_reply(st.ctrl, 502, "Active mode disabled");
            return CmdStatus::Handled;
        }
        auto target_res = eq_icase(verb, "EPRT") ? parse_eprt_arg(arg) : parse_port_arg(arg);
        if (target_res.is_err()) {
            (void)send_reply(st.ctrl, 501, "Invalid address argument");
            return CmdStatus::Handled;
        }
        const net::SocketAddr target = target_res.value();
        if (target.port < 1024u) {
            (void)send_reply(st.ctrl, 501, "Privileged active port rejected");
            return CmdStatus::Handled;
        }
        if (!st.srv->cfg.allow_foreign_active_ip) {
            auto peer_res = st.ctrl.peer_addr();
            if (peer_res.is_err() || !(peer_res.value().ip.to_canonical() == target.ip.to_canonical())) {
                (void)send_reply(st.ctrl, 501, "Foreign active IP rejected");
                return CmdStatus::Handled;
            }
        }
        (void)st.pasv_listener.close();
        st.active_target = target;
        (void)send_reply(st.ctrl, 200, "Active data port accepted");
        return CmdStatus::Handled;
    }

    return CmdStatus::NotMatched;
}

// ----------------------------------------------------------------------------
// Data transfers (`MLSD`, `LIST`, `NLST`, `RETR`, `STOR`, `APPE`)
// ----------------------------------------------------------------------------

[[nodiscard]] CmdStatus handle_transfer_cmd(SessionState& st, StringRef verb, StringRef arg) {
    if (eq_icase(verb, "MLSD") || eq_icase(verb, "LIST") || eq_icase(verb, "NLST")) {
        if (!has_perm(st.perms, PermFlags::List)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        StringRef target_arg = arg;
        if (!eq_icase(verb, "MLSD") && target_arg.starts_with('-')) {
            const usize next_sp = target_arg.find(' ');
            target_arg = (next_sp == kInvalidIndex) ? StringRef{} : target_arg.substr(next_sp + 1);
        }
        PathBuf cv, vv;
        resolve_session_paths(st, target_arg, cv, vv);

        auto st_check = st.srv->vfs->stat(vv.as_ref(), default_allocator());
        if (st_check.is_err()) {
            (void)send_reply(st.ctrl, 550, "Directory not found");
            return CmdStatus::Handled;
        }

        auto dres = open_server_data_stream(st);
        if (dres.is_err()) return CmdStatus::Handled;
        net::NetStream data = move(dres.value());

        const bool is_mlsd = eq_icase(verb, "MLSD");
        const bool is_nlst = eq_icase(verb, "NLST");
        Error xfer_err = Error::ok();

        auto write_entry_row = [&](const DirEntry& de) -> Error {
            String row(default_allocator());
            if (is_mlsd) row = format_mlsx_entry(de, st.perms, default_allocator());
            else if (is_nlst) row.assign(de.name.as_ref());
            else row = format_unix_list_entry(de, default_allocator());
            row.append("\r\n");
            return data.write_str(row.as_ref());
        };

        if (!st_check.value().is_dir()) {
            xfer_err = write_entry_row(st_check.value());
        } else {
            xfer_err = st.srv->vfs->list_dir(
                vv.as_ref(),
                [&](const DirEntry& de) -> bool {
                    const Error werr = write_entry_row(de);
                    if (werr.is_err()) {
                        xfer_err = werr;
                        return false;
                    }
                    return true;
                },
                default_allocator()
            );
        }

        finish_data_stream(data, true);
        st.rest_offset = 0;
        (void)send_reply(st.ctrl, xfer_err.is_ok() ? 226u : 426u,
                         xfer_err.is_ok() ? "Directory send OK" : "Transfer aborted");
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "RETR")) {
        if (!has_perm(st.perms, PermFlags::Read)) {
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);
        auto st_check = st.srv->vfs->stat(vv.as_ref(), default_allocator());
        if (st_check.is_err() || st_check.value().is_dir()) {
            st.rest_offset = 0;
            (void)send_reply(st.ctrl, 550, "Failed to open file");
            return CmdStatus::Handled;
        }

        const u64 offset = st.rest_offset;
        st.rest_offset = 0;
        if (offset > st_check.value().size) {
            (void)send_reply(st.ctrl, 554, "REST offset beyond end of file");
            return CmdStatus::Handled;
        }

        auto dres = open_server_data_stream(st);
        if (dres.is_err()) return CmdStatus::Handled;
        net::NetStream data = move(dres.value());

        const bool is_ascii = (st.transfer_type == TransferType::Ascii);
        bool prev_was_cr = false;
        const Error rerr = st.srv->vfs->read_file_stream(vv.as_ref(), offset, [&](ByteRef chunk) -> Error {
            return is_ascii ? write_nvt_ascii_chunk(chunk, prev_was_cr, data) : data.write_all(chunk);
        });

        finish_data_stream(data, true);
        (void)send_reply(st.ctrl, rerr.is_ok() ? 226u : 426u,
                         rerr.is_ok() ? "Transfer complete" : "Transfer failed");
        return CmdStatus::Handled;
    }

    if (eq_icase(verb, "STOR") || eq_icase(verb, "APPE")) {
        if (!has_perm(st.perms, PermFlags::Write)) {
            st.rest_offset = 0;
            (void)send_reply(st.ctrl, 550, "Permission denied");
            return CmdStatus::Handled;
        }
        if (arg.empty()) {
            st.rest_offset = 0;
            (void)send_reply(st.ctrl, 501, "Missing filename");
            return CmdStatus::Handled;
        }

        const bool is_append = eq_icase(verb, "APPE");
        const u64 offset = is_append ? 0u : st.rest_offset;
        st.rest_offset = 0;

        PathBuf cv, vv;
        resolve_session_paths(st, arg, cv, vv);

        auto dres = open_server_data_stream(st);
        if (dres.is_err()) return CmdStatus::Handled;
        net::NetStream data = move(dres.value());

        const bool is_ascii = (st.transfer_type == TransferType::Ascii);
        bool pending_cr = false;
        bool wire_eof = false;
        u8 wire_buf[32768]{};

        const Error werr = st.srv->vfs->write_file_stream(
            vv.as_ref(),
            offset,
            is_append,
            [&](MutByteRef out_buf) -> Result<usize> {
                if (!is_ascii) {
                    return data.read(out_buf);
                }
                for (;;) {
                    if (wire_eof) {
                        if (pending_cr && !out_buf.empty()) {
                            out_buf[0] = as<u8>('\r');
                            pending_cr = false;
                            return usize{1};
                        }
                        return usize{0};
                    }
                    const usize max_wire = (out_buf.size() > 1u)
                                               ? keel::min<usize>(sizeof(wire_buf), out_buf.size() - 1u)
                                               : 1u;
                    auto r = data.read(MutByteRef(wire_buf, max_wire));
                    if (r.is_err()) return r.error();
                    if (r.value() == 0u) {
                        wire_eof = true;
                        continue;
                    }
                    const usize n = decode_nvt_ascii_chunk(ByteRef(wire_buf, r.value()), pending_cr, out_buf);
                    if (n > 0u) return n;
                }
            }
        );

        finish_data_stream(data, false);
        (void)send_reply(st.ctrl, werr.is_ok() ? 226u : vfs_error_to_ftp_code(werr),
                         werr.is_ok() ? "Transfer complete" : "Failed to store file");
        return CmdStatus::Handled;
    }

    return CmdStatus::NotMatched;
}

} // namespace

void run_ftp_session(SessionSlot* slot) {
    ServerImpl* srv = slot->server;
    SessionState st(srv, &slot->cancel_flag);

    slot->initial_tcp.set_io_timeout_ms(srv->cfg.idle_timeout_ms);
    slot->initial_tcp.set_cancel_flag(&slot->cancel_flag);
    st.ctrl = net::NetStream(move(slot->initial_tcp));

    if (srv->cfg.tls_policy == TlsPolicy::Implicit) {
        if (st.ctrl.upgrade_server(srv->tls_ctx, default_allocator()).is_err()) {
            (void)st.ctrl.close();
            return;
        }
        st.prot_p = true;
    }

    const StringRef banner = srv->cfg.banner.empty() ? StringRef("keel_ftp ready") : srv->cfg.banner.as_ref();
    if (send_reply(st.ctrl, 220, banner).is_err()) {
        (void)st.ctrl.close();
        return;
    }

    String line(default_allocator());
    while (!srv->stopping.load(MemoryOrder::Acquire) && !slot->cancel_flag.load(MemoryOrder::Acquire)) {
        auto lres = st.reader.read_line(st.ctrl, line, 8192);
        if (lres.is_err()) {
            if (lres.error().code == ErrorCode::TimedOut) {
                (void)send_reply(st.ctrl, 421, "Idle timeout, closing control connection");
            }
            break;
        }
        if (!lres.value()) break;
        if (line.empty()) continue;

        StringRef verb = line.as_ref();
        StringRef arg{};
        const usize sp = verb.find(' ');
        if (sp != kInvalidIndex) {
            arg = verb.substr(sp + 1);
            verb = verb.substr(0, sp);
        }

        CmdStatus status = handle_general_cmd(st, verb, arg);
        if (status == CmdStatus::NotMatched) status = handle_tls_cmd(st, verb, arg);
        if (status == CmdStatus::NotMatched) status = handle_auth_cmd(st, verb, arg);

        if (status == CmdStatus::CloseConn) break;
        if (status == CmdStatus::Handled) continue;

        if (!st.authenticated) {
            (void)send_reply(st.ctrl, 530, "Please login with USER and PASS");
            continue;
        }

        status = handle_session_and_meta_cmd(st, verb, arg);
        if (status == CmdStatus::NotMatched) status = handle_data_setup_cmd(st, verb, arg);
        if (status == CmdStatus::NotMatched) status = handle_transfer_cmd(st, verb, arg);

        if (status == CmdStatus::CloseConn) break;
        if (status == CmdStatus::NotMatched) {
            (void)send_reply(st.ctrl, 502, "Command not implemented");
        }
    }

    (void)st.pasv_listener.close();
    (void)st.ctrl.close();
}

} // namespace keel::ftp::detail
