#include "keel/ftp.h"

#include "keel/format.h"
#include "keel/fs.h"
#include "keel/io.h"
#include "keel/thread.h"
#include "keel/time.h"

namespace {

using namespace keel;
using namespace keel::ftp;

static u32 g_tests_run = 0;
static u32 g_tests_failed = 0;

#define CHECK(cond)                                                                                    \
    do {                                                                                               \
        ++g_tests_run;                                                                                 \
        if (!(cond)) {                                                                                 \
            ++g_tests_failed;                                                                          \
            keel::eprintln("FAIL [{}:{}]: {}", __FILE__, as<u32>(__LINE__), #cond);                    \
        }                                                                                              \
    } while (0)

static void test_protocol_parsers() {
    auto ep1 = parse_epsv_reply("229 Entering Extended Passive Mode (|||21210|)");
    CHECK(ep1.is_ok() && ep1.value() == 21210u);

    auto ep2 = parse_epsv_reply("229 Extended Passive (~~~65000~)");
    CHECK(ep2.is_ok() && ep2.value() == 65000u);
    CHECK(parse_epsv_reply("229 Bad (|||0|)").is_err());

    auto pv1 = parse_pasv_reply("227 Entering Passive Mode (192,168,1,50,8,73).");
    CHECK(pv1.is_ok());
    CHECK(pv1.value().ip == net::IpAddr(net::Ipv4Addr(192, 168, 1, 50)));
    CHECK(pv1.value().port == as<u16>((8u << 8u) | 73u));

    auto pv2 = parse_pasv_reply("227 Entering Passive Mode 127,0,0,1,4,210");
    CHECK(pv2.is_ok() && pv2.value().port == as<u16>((4u << 8u) | 210u));

    const FixedString<64> p_str = format_port_arg(net::Ipv4Addr(10, 0, 0, 5), 12345);
    auto p_parsed = parse_port_arg(p_str.as_ref());
    CHECK(p_parsed.is_ok() && p_parsed.value().port == 12345u);

    const net::SocketAddr v6_sa(net::Ipv6Addr::loopback(), 54321);
    const FixedString<96> eprt6 = format_eprt_arg(v6_sa);
    CHECK(eprt6 == "|2|::1|54321|");
    auto eprt_parsed = parse_eprt_arg(eprt6.as_ref());
    CHECK(eprt_parsed.is_ok() && eprt_parsed.value() == v6_sa);

    auto ts = parse_ftp_timestamp_ns("20261202163045.250");
    CHECK(ts.is_ok());
    CHECK(format_ftp_timestamp(ts.value(), false) == "20261202163045");
    CHECK(format_ftp_timestamp(ts.value(), true) == "20261202163045.250");

    auto ml = parse_mlsx_line("type=file;size=98765;modify=20261202163045;perm=r; report final.pdf");
    CHECK(ml.is_ok());
    CHECK(ml.value().is_file());
    CHECK(ml.value().size == 98765u);
    CHECK(ml.value().name == "report final.pdf");

    auto ul = parse_list_line("-rw-r--r--   1 user group     4321 Dec  2 16:30 hello world.txt");
    CHECK(ul.has_value());
    CHECK(ul.value().is_file());
    CHECK(ul.value().size == 4321u);
    CHECK(ul.value().name == "hello world.txt");

    auto dl = parse_list_line("12-02-26  04:30PM       <DIR>          Program Files");
    CHECK(dl.has_value());
    CHECK(dl.value().is_dir());
    CHECK(dl.value().name == "Program Files");

    CHECK(canonicalize_virtual_path("/a/b", "../../etc/passwd") == "/etc/passwd");
    CHECK(canonicalize_virtual_path("/a/b", "c/./d/..") == "/a/b/c");
}

static void test_local_vfs_sandbox() {
    auto root_dir_res = fs_create_temp_dir("keel_ftp_root_");
    auto out_dir_res = fs_create_temp_dir("keel_ftp_outside_");
    CHECK(root_dir_res.is_ok() && out_dir_res.is_ok());
    const String root_dir = move(root_dir_res.value());
    const String out_dir = move(out_dir_res.value());

    const String outside_secret = path_join(out_dir.as_ref(), "secret.txt");
    CHECK(fs_write_text(outside_secret.as_ref(), "TOP_SECRET").is_ok());

    const String planted_link = path_join(root_dir.as_ref(), "escape_link.txt");
    (void)fs_create_symlink(outside_secret.as_ref(), planted_link.as_ref());

    auto vfs_res = LocalFsVfs::open(root_dir.as_ref());
    CHECK(vfs_res.is_ok());
    LocalFsVfs vfs = move(vfs_res.value());

    // Symlink escape must be denied for stat, read, write, and delete.
    if (fs_is_symlink(planted_link.as_ref())) {
        auto st_sym = vfs.stat("/escape_link.txt");
        CHECK(st_sym.is_err() && st_sym.error().code == ErrorCode::PermissionDenied);

        Error r_sym = vfs.read_file_stream("/escape_link.txt", 0, [](ByteRef) { return Error::ok(); });
        CHECK(r_sym.is_err() && r_sym.code == ErrorCode::PermissionDenied);

        Error w_sym = vfs.write_file_stream("/escape_link.txt", 0, false, [](MutByteRef) -> Result<usize> {
            return usize{0};
        });
        CHECK(w_sym.is_err() && w_sym.code == ErrorCode::PermissionDenied);
    }

    // `..` traversal stays clamped inside `root_dir`.
    CHECK(vfs.make_dir("/../../safe_inside").is_ok());
    CHECK(fs_is_dir(path_join(root_dir.as_ref(), "safe_inside").as_ref()));

    (void)fs_remove_all(root_dir.as_ref());
    (void)fs_remove_all(out_dir.as_ref());
}

static void test_plain_ftp_matrix() {
    auto tmp_res = fs_create_temp_dir("keel_ftp_srv_");
    CHECK(tmp_res.is_ok());
    const String tmp_dir = move(tmp_res.value());
    CHECK(fs_create_dir(path_join(tmp_dir.as_ref(), "jail").as_ref()).is_ok());

    auto vfs_res = LocalFsVfs::open(tmp_dir.as_ref());
    CHECK(vfs_res.is_ok());
    LocalFsVfs vfs = move(vfs_res.value());

    ServerConfig scfg{};
    scfg.bind_addr = net::SocketAddr(net::Ipv4Addr::loopback(), 0);
    scfg.banner = String::from("keel test server");

    auto srv_res = FtpServer::create(
        scfg,
        &vfs,
        [](StringRef user, StringRef pass) -> AuthResult {
            if (user == "alice" && pass == "wonderland") {
                return AuthResult::allow(PermFlags::ReadWrite, "/");
            }
            if (user == "reader" && pass == "readonly") {
                return AuthResult::allow(PermFlags::ReadOnly, "/");
            }
            if (user == "prisoner" && pass == "cell") {
                return AuthResult::allow(PermFlags::ReadWrite, "/jail");
            }
            return AuthResult::deny();
        }
    );
    CHECK(srv_res.is_ok());
    FtpServer srv = move(srv_res.value());
    CHECK(srv.start().is_ok());
    const u16 port = srv.port();
    CHECK(port != 0u);

    // 1. Bad credentials + CRLF injection guard
    {
        auto c_res = FtpClient::connect("127.0.0.1", port);
        CHECK(c_res.is_ok());
        FtpClient c = move(c_res.value());

        auto bad_login = c.login("alice", "wrong");
        CHECK(bad_login.is_err());
        CHECK(bad_login.error().reply_code == 530u);

        auto crlf_attempt = c.cwd("foo\r\nDELE bar");
        CHECK(crlf_attempt.is_err() && crlf_attempt.error().code == ErrorCode::InvalidArgument);
    }

    // 2. Full ReadWrite lifecycle (EPSV + UTF-8 +appe + REST resume + MLSD/NLST)
    {
        auto c_res = FtpClient::connect("127.0.0.1", port);
        CHECK(c_res.is_ok());
        FtpClient c = move(c_res.value());
        CHECK(c.login("alice", "wonderland").is_ok());
        CHECK(c.features().epsv);
        CHECK(c.features().mlsd);
        CHECK(c.features().utf8);
        CHECK(c.noop().is_ok());

        CHECK(c.mkdir("/архив").is_ok());
        CHECK(c.cwd("/архив").is_ok());
        auto pwd_res = c.pwd();
        CHECK(pwd_res.is_ok() && pwd_res.value() == "/архив");

        Array<u8> payload;
        payload.resize(320 * 1024);
        for (usize i = 0; i < payload.size(); ++i) {
            payload[i] = as<u8>((i * 97u + 31u) & 0xFFu);
        }

        auto up_res = c.upload_bytes("данные.bin", payload.as_ref());
        CHECK(up_res.is_ok() && up_res.value() == payload.size());

        auto sz_res = c.file_size("данные.bin");
        CHECK(sz_res.is_ok() && sz_res.value() == payload.size());

        auto mt_res = c.mod_time_ns("данные.bin");
        CHECK(mt_res.is_ok() && mt_res.value() > 0);

        auto st_res = c.stat_entry("данные.bin");
        CHECK(st_res.is_ok() && st_res.value().size == payload.size());

        // Append 1024 extra bytes
        Array<u8> tail;
        tail.resize(1024);
        for (usize i = 0; i < tail.size(); ++i) tail[i] = 0xABu;
        CHECK(c.upload_bytes("данные.bin", tail.as_ref(), true).is_ok());
        CHECK(c.file_size("данные.bin").value_or(0) == payload.size() + tail.size());

        // Resumed download starting at offset 200000
        TransferOptions dl_opts{};
        dl_opts.resume_offset = 200000;
        u64 last_prog = 0;
        dl_opts.on_progress = [&](u64 done, u64 total) -> bool {
            last_prog = done;
            CHECK(total == payload.size() + tail.size());
            return true;
        };
        auto part_res = c.download_bytes("данные.bin", dl_opts);
        CHECK(part_res.is_ok());
        CHECK(part_res.value().size() == (payload.size() + tail.size() - 200000u));
        CHECK(last_prog == payload.size() + tail.size());
        CHECK(mem_cmp(part_res.value().data(), payload.data() + 200000, payload.size() - 200000) == 0);
        CHECK(part_res.value().back() == 0xABu);

        // Cancellation via progress callback
        TransferOptions cancel_opts{};
        cancel_opts.on_progress = [](u64 done, u64) -> bool { return done < 65536u; };
        auto cancelled = c.download_bytes("данные.bin", cancel_opts);
        CHECK(cancelled.is_err() && cancelled.error().code == ErrorCode::Cancelled);

        // Directory listings (MLSD & NLST)
        auto list_res = c.list_dir();
        CHECK(list_res.is_ok() && list_res.value().size() == 1u);
        CHECK(list_res.value()[0].name == "данные.bin");

        auto names_res = c.list_names();
        CHECK(names_res.is_ok() && names_res.value().size() == 1u);
        CHECK(names_res.value()[0] == "данные.bin");

        CHECK(c.rename("данные.bin", "переименован.bin").is_ok());
        CHECK(c.remove_file("переименован.bin").is_ok());
        CHECK(c.cdup().is_ok());
        CHECK(c.rmdir("/архив").is_ok());
        CHECK(c.quit().is_ok());
    }

    // 3. Active mode (EPRT & classic PORT) + classic PASV fallback
    for (u32 mode_idx = 0; mode_idx < 3; ++mode_idx) {
        ClientConfig ccfg{};
        if (mode_idx == 0) {
            ccfg.data_mode = DataMode::Passive;
            ccfg.prefer_epsv = false; // Classic PASV
        } else if (mode_idx == 1) {
            ccfg.data_mode = DataMode::Active;
            ccfg.prefer_epsv = true;  // Active EPRT
        } else {
            ccfg.data_mode = DataMode::Active;
            ccfg.prefer_epsv = false; // Classic PORT
        }

        auto c_res = FtpClient::connect("127.0.0.1", port, ccfg);
        CHECK(c_res.is_ok());
        FtpClient c = move(c_res.value());
        CHECK(c.login("alice", "wonderland").is_ok());

        const u8 msg[] = "active_and_pasv_mode_payload_verification";
        CHECK(c.upload_bytes("/mode_test.txt", ByteRef(msg, sizeof(msg) - 1)).is_ok());
        auto dl = c.download_bytes("/mode_test.txt");
        CHECK(dl.is_ok() && dl.value().size() == sizeof(msg) - 1);
        CHECK(mem_cmp(dl.value().data(), msg, sizeof(msg) - 1) == 0);
        CHECK(c.remove_file("/mode_test.txt").is_ok());
        CHECK(c.quit().is_ok());
    }

    // 4. ReadOnly enforcement + per-user virtual chroot (`/jail`)
    {
        auto ro_res = FtpClient::connect("127.0.0.1", port);
        CHECK(ro_res.is_ok());
        FtpClient ro = move(ro_res.value());
        CHECK(ro.login("reader", "readonly").is_ok());
        const u8 b = 1;
        auto denied = ro.upload_bytes("/forbidden.bin", ByteRef(&b, 1));
        CHECK(denied.is_err() && denied.error().reply_code == 550u);
        (void)ro.quit();

        auto j_res = FtpClient::connect("127.0.0.1", port);
        CHECK(j_res.is_ok());
        FtpClient j = move(j_res.value());
        CHECK(j.login("prisoner", "cell").is_ok());
        CHECK(j.pwd().value_or("") == "/");
        CHECK(j.cwd("../../..").is_ok());
        CHECK(j.pwd().value_or("") == "/");
        const u8 note[] = "inside_jail";
        CHECK(j.upload_bytes("note.txt", ByteRef(note, sizeof(note) - 1)).is_ok());
        CHECK(fs_is_file(path_join(tmp_dir.as_ref(), "jail", "note.txt").as_ref()));
        CHECK(!fs_is_file(path_join(tmp_dir.as_ref(), "note.txt").as_ref()));
        (void)j.quit();
    }

        // 5. One-shot URL upload & download + NVT-ASCII (`TYPE A`) CRLF normalization
    {
        auto c_res = FtpClient::connect("127.0.0.1", port);
        CHECK(c_res.is_ok());
        FtpClient c = move(c_res.value());
        CHECK(c.login("alice", "wonderland").is_ok());

        TransferOptions ascii_opts{};
        ascii_opts.type = TransferType::Ascii;
        const StringRef mixed_text = "alpha\nbeta\r\ngamma\n";
        CHECK(c.upload_bytes(
                   "/ascii_test.txt",
                   ByteRef(reinterpret_cast<const u8*>(mixed_text.data()), mixed_text.size()),
                   false,
                   ascii_opts
               ).is_ok());

        // Stored VFS file must contain canonical `\n` (`"alpha\nbeta\ngamma\n"`, 17 bytes)
        CHECK(c.file_size("/ascii_test.txt").value_or(0) == 17u);

        auto ascii_dl = c.download_bytes("/ascii_test.txt", ascii_opts);
        CHECK(ascii_dl.is_ok() && ascii_dl.value().size() == 17u);
        CHECK(mem_cmp(ascii_dl.value().data(), "alpha\nbeta\ngamma\n", 17) == 0);
        CHECK(c.remove_file("/ascii_test.txt").is_ok());
        (void)c.quit();

        String url;
        format_into(url, "ftp://alice:wonderland@127.0.0.1:{}/url_one_shot.bin", as<u32>(port));
        const u8 raw[] = "url_helper_test_1234567890";
        CHECK(url_upload_bytes(url.as_ref(), ByteRef(raw, sizeof(raw) - 1)).is_ok());
        auto got = url_download_bytes(url.as_ref());
        CHECK(got.is_ok() && got.value().size() == sizeof(raw) - 1);
        CHECK(mem_cmp(got.value().data(), raw, sizeof(raw) - 1) == 0);
    }

    srv.stop();
    (void)fs_remove_all(tmp_dir.as_ref());
}

static void test_ipv6_memory_vfs() {
    MemoryVfs mem_vfs;
    const u8 seed[] = "ipv6_hello_world";
    CHECK(mem_vfs.put_file("/pub/v6.txt", ByteRef(seed, sizeof(seed) - 1)).is_ok());

    ServerConfig scfg{};
    scfg.bind_addr = net::SocketAddr(net::Ipv6Addr::loopback(), 0);
    scfg.allow_anonymous = true;
    scfg.anonymous_permissions = PermFlags::ReadWrite;

    auto srv_res = FtpServer::create(scfg, &mem_vfs);
    if (srv_res.is_err()) {
        // Host kernel may have IPv6 disabled in restricted containers.
        return;
    }
    FtpServer srv = move(srv_res.value());
    CHECK(srv.start().is_ok());

    for (u32 active = 0; active < 2; ++active) {
        ClientConfig ccfg{};
        ccfg.family = net::ResolveFamily::Ipv6Only;
        ccfg.data_mode = (active == 1u) ? DataMode::Active : DataMode::Passive;

        auto cres = FtpClient::connect("::1", srv.port(), ccfg);
        CHECK(cres.is_ok());
        FtpClient c = move(cres.value());
        CHECK(c.login().is_ok());

        auto dl = c.download_bytes("/pub/v6.txt");
        CHECK(dl.is_ok() && dl.value().size() == sizeof(seed) - 1);
        (void)c.quit();
    }

    srv.stop();
}

static void test_ftps_explicit_and_implicit() {
    if (!net::tls_is_available()) {
        keel::println("TLS backend unavailable, skipping FTPS tests");
        return;
    }

    auto cert_res = net::generate_self_signed_cert("localhost");
    CHECK(cert_res.is_ok());
    const net::SelfSignedCert& cert = cert_res.value();

    MemoryVfs vfs;

    // 1. Explicit FTPS (`RequireExplicit` + strict `require_tls_session_reuse = true`)
    {
        ServerConfig scfg{};
        scfg.bind_addr = net::SocketAddr(net::Ipv4Addr::loopback(), 0);
        scfg.tls_policy = TlsPolicy::RequireExplicit;
        scfg.tls.cert_chain_pem = cert.cert_pem.as_ref();
        scfg.tls.private_key_pem = cert.private_key_pem.as_ref();
        scfg.tls.pkcs12_der = cert.pkcs12_der.as_ref();
        scfg.require_tls_session_reuse = (net::tls_active_backend() == net::TlsBackendKind::OpenSsl);

        auto srv_res = FtpServer::create(scfg, &vfs, [](StringRef u, StringRef p) -> AuthResult {
            return (u == "sec" && p == "tls13") ? AuthResult::allow(PermFlags::ReadWrite) : AuthResult::deny();
        });
        CHECK(srv_res.is_ok());
        FtpServer srv = move(srv_res.value());
        CHECK(srv.start().is_ok());

        // Plain login without AUTH TLS must be rejected with 530!
        {
            auto plain_c = FtpClient::connect("127.0.0.1", srv.port());
            CHECK(plain_c.is_ok());
            auto rej = plain_c.value().login("sec", "tls13");
            CHECK(rej.is_err() && rej.error().reply_code == 530u);
        }

        // Explicit FTPS client with full X.509 Peer verification + TLS 1.3 data session reuse!
        ClientConfig ccfg{};
        ccfg.security = SecurityMode::ExplicitTls;
        ccfg.tls.verify_mode = net::TlsVerifyMode::Peer;
        ccfg.tls.ca_cert_pem = cert.cert_pem.as_ref();

        auto c_res = FtpClient::connect("localhost", srv.port(), ccfg);
        CHECK(c_res.is_ok());
        FtpClient c = move(c_res.value());
        CHECK(c.is_tls());
        CHECK(c.is_data_encrypted());
        CHECK(c.login("sec", "tls13").is_ok());

        Array<u8> big;
        big.resize(400 * 1024);
        for (usize i = 0; i < big.size(); ++i) {
            big[i] = as<u8>((i * 59u + 7u) & 0xFFu);
        }

        CHECK(c.upload_bytes("/encrypted.bin", big.as_ref()).is_ok());
        auto entries = c.list_dir("/");
        CHECK(entries.is_ok() && entries.value().size() == 1u);
        CHECK(entries.value()[0].size == big.size());

        auto roundtrip = c.download_bytes("/encrypted.bin");
        CHECK(roundtrip.is_ok() && roundtrip.value().size() == big.size());
        CHECK(mem_cmp(roundtrip.value().data(), big.data(), big.size()) == 0);

        // `PROT C` must be rejected under `RequireExplicit`
        auto prot_c_rej = c.set_data_protection(false);
        CHECK(prot_c_rej.is_err() && prot_c_rej.error().reply_code == 536u);

        CHECK(c.quit().is_ok());
        srv.stop();
    }

    // 2. Implicit FTPS (`ftps://` URL)
    {
        ServerConfig scfg{};
        scfg.bind_addr = net::SocketAddr(net::Ipv4Addr::loopback(), 0);
        scfg.tls_policy = TlsPolicy::Implicit;
        scfg.tls.cert_chain_pem = cert.cert_pem.as_ref();
        scfg.tls.private_key_pem = cert.private_key_pem.as_ref();
        scfg.tls.pkcs12_der = cert.pkcs12_der.as_ref();
        scfg.allow_anonymous = true;
        scfg.anonymous_permissions = PermFlags::ReadWrite;

        auto srv_res = FtpServer::create(scfg, &vfs);
        CHECK(srv_res.is_ok());
        FtpServer srv = move(srv_res.value());
        CHECK(srv.start().is_ok());

        ClientConfig ccfg{};
        ccfg.tls.verify_mode = net::TlsVerifyMode::Peer;
        ccfg.tls.ca_cert_pem = cert.cert_pem.as_ref();

        String url;
        format_into(url, "ftps://localhost:{}/implicit_ok.bin", as<u32>(srv.port()));
        const u8 data[] = "implicit_ftps_payload_ok";
        CHECK(url_upload_bytes(url.as_ref(), ByteRef(data, sizeof(data) - 1), ccfg).is_ok());
        auto dl = url_download_bytes(url.as_ref(), ccfg);
        CHECK(dl.is_ok() && dl.value().size() == sizeof(data) - 1);
        CHECK(mem_cmp(dl.value().data(), data, sizeof(data) - 1) == 0);

        srv.stop();
    }
}

// ============================================================================
// CLI Modes for Differential Verification (`tests/verify_reference.py`)
// ============================================================================

static i32 run_cli_serve(StringRef mode, StringRef root_dir, StringRef cert_out, StringRef port_file) {
    auto vfs_res = LocalFsVfs::open(root_dir);
    if (vfs_res.is_err()) return 2;
    LocalFsVfs vfs = move(vfs_res.value());

    ServerConfig scfg{};
    scfg.bind_addr = net::SocketAddr(net::Ipv4Addr::loopback(), 0);
    scfg.allow_anonymous = true;
    scfg.anonymous_permissions = PermFlags::ReadOnly;

    net::SelfSignedCert cert;
    if (mode == "--serve-ftps") {
        auto cres = net::generate_self_signed_cert("localhost");
        if (cres.is_err()) return 3;
        cert = move(cres.value());
        if (fs_write_text(cert_out, cert.cert_pem.as_ref()).is_err()) return 4;
        scfg.tls_policy = TlsPolicy::RequireExplicit;
        scfg.tls.cert_chain_pem = cert.cert_pem.as_ref();
        scfg.tls.private_key_pem = cert.private_key_pem.as_ref();
        scfg.tls.pkcs12_der = cert.pkcs12_der.as_ref();
    }

    auto srv_res = FtpServer::create(scfg, &vfs, [](StringRef u, StringRef p) -> AuthResult {
        if (u == "keeluser" && p == "keelpass") {
            return AuthResult::allow(PermFlags::ReadWrite, "/");
        }
        return AuthResult::deny();
    });
    if (srv_res.is_err()) return 5;
    FtpServer srv = move(srv_res.value());
    if (srv.start().is_err()) return 6;

    String port_text;
    format_into(port_text, "{}\n", as<u32>(srv.port()));
    if (fs_write_text_atomic(port_file, port_text.as_ref()).is_err()) return 7;

    // Wait until parent process closes stdin.
    u8 tmp[16]{};
    while (stdin_read(MutByteRef(tmp, sizeof(tmp))).value_or(0) > 0u) {
    }
    srv.stop();
    return 0;
}

static i32 run_cli_client_check(StringRef url, StringRef ca_file) {
    ClientConfig cfg{};
    if (!ca_file.empty() && ca_file != "none") {
        cfg.tls.verify_mode = net::TlsVerifyMode::Peer;
        cfg.tls.ca_cert_file = ca_file;
    }

    auto cres = FtpClient::connect_url(url, cfg);
    if (cres.is_err()) {
        keel::eprintln("connect_url failed: code={} reply={}", as<u32>(to_underlying(cres.error().code)),
                       as<u32>(cres.error().reply_code));
        return 10;
    }
    FtpClient c = move(cres.value());

    if (c.mkdir("/кириллица").is_err()) return 11;
    if (c.cwd("/кириллица").is_err()) return 12;

    Array<u8> data;
    data.resize(150 * 1024);
    for (usize i = 0; i < data.size(); ++i) {
        data[i] = as<u8>((i * 41u + 3u) & 0xFFu);
    }

    if (c.upload_bytes("blob.bin", data.as_ref()).is_err()) return 13;
    if (c.file_size("blob.bin").value_or(0) != data.size()) return 14;

    auto ls = c.list_dir();
    if (ls.is_err() || ls.value().size() != 1u || ls.value()[0].name != "blob.bin") return 15;

    TransferOptions ropts{};
    ropts.resume_offset = 50000;
    auto part = c.download_bytes("blob.bin", ropts);
    if (part.is_err() || part.value().size() != data.size() - 50000u) return 16;
    if (mem_cmp(part.value().data(), data.data() + 50000, part.value().size()) != 0) return 17;

    if (c.rename("blob.bin", "moved.bin").is_err()) return 18;
    if (c.remove_file("moved.bin").is_err()) return 19;
    if (c.cdup().is_err()) return 20;
    if (c.rmdir("/кириллица").is_err()) return 21;
    (void)c.quit();
    return 0;
}

} // namespace

int main(int argc, char** argv) { // keel-lint: ignore
    if (argc >= 2) {
        const StringRef mode(argv[1]);
        if (mode == "--serve-plain" && argc == 4) {
            return run_cli_serve(mode, StringRef(argv[2]), {}, StringRef(argv[3]));
        }
        if (mode == "--serve-ftps" && argc == 5) {
            return run_cli_serve(mode, StringRef(argv[2]), StringRef(argv[3]), StringRef(argv[4]));
        }
        if (mode == "--client-check" && argc == 4) {
            return run_cli_client_check(StringRef(argv[2]), StringRef(argv[3]));
        }
        keel::eprintln("Invalid CLI arguments");
        return 1;
    }

    test_protocol_parsers();
    test_local_vfs_sandbox();
    test_plain_ftp_matrix();
    test_ipv6_memory_vfs();
    test_ftps_explicit_and_implicit();

    if (g_tests_failed == 0) {
        keel::println("ALL {} CHECKS PASSED!", g_tests_run);
        return 0;
    }
    keel::eprintln("{} / {} CHECKS FAILED!", g_tests_failed, g_tests_run);
    return 1;
}
