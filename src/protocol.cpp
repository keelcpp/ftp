#include "ftp_internal.h"

#include "keel/arena.h"
#include "keel/format.h"
#include "keel/number.h"
#include "keel/net/poll.h"

namespace keel::ftp {

FtpError FtpError::from_reply(u16 reply_code) noexcept {
    ErrorCode ec = ErrorCode::IoError;
    if (reply_code > 0u && reply_code < 400u) {
        return FtpError(ErrorCode::InvalidData, reply_code, 0);
    }
    switch (reply_code) {
    case 421:
    case 425:
    case 426:
    case 450:
    case 451:
        ec = ErrorCode::IoError;
        break;
    case 500:
    case 501:
    case 503:
    case 504:
        ec = ErrorCode::InvalidArgument;
        break;
    case 502:
        ec = ErrorCode::NotSupported;
        break;
    case 332:
    case 521:
    case 522:
    case 530:
    case 532:
    case 534:
    case 535:
    case 536:
        ec = ErrorCode::PermissionDenied;
        break;
    case 550:
        ec = ErrorCode::NotFound;
        break;
    case 553:
        ec = ErrorCode::InvalidArgument;
        break;
    default:
        ec = ErrorCode::Unknown;
        break;
    }
    return FtpError(ec, reply_code, 0);
}

namespace {

[[nodiscard]] constexpr char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? as<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] constexpr bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }

[[nodiscard]] constexpr StringRef trim_ws(StringRef s) noexcept {
    usize b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) {
        ++b;
    }
    usize e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) {
        --e;
    }
    return s.substr(b, e - b);
}

[[nodiscard]] constexpr bool parse_3digits(StringRef s, u16& out_code) noexcept {
    if (s.size() < 3 || !is_digit(s[0]) || !is_digit(s[1]) || !is_digit(s[2])) {
        return false;
    }
    out_code = as<u16>(as<u16>(s[0] - '0') * 100u + as<u16>(s[1] - '0') * 10u + as<u16>(s[2] - '0'));
    return true;
}

// Civil calendar <-> days since 1970-01-01 (proleptic Gregorian, pure integer math).
[[nodiscard]] constexpr i64 days_from_civil(i32 y, u32 m, u32 d) noexcept {
    const i64 yr = as<i64>(y) - ((m <= 2u) ? 1 : 0);
    const i64 era = ((yr >= 0) ? yr : (yr - 399)) / 400;
    const u32 yoe = as<u32>(yr - era * 400);
    const u32 doy = (153u * ((m > 2u) ? (m - 3u) : (m + 9u)) + 2u) / 5u + d - 1u;
    const u32 doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097LL + as<i64>(doe) - 719468LL;
}

struct CivilDate {
    i32 year = 1970;
    u32 month = 1;
    u32 day = 1;
};

[[nodiscard]] constexpr CivilDate civil_from_days(i64 z) noexcept {
    z += 719468LL;
    const i64 era = ((z >= 0) ? z : (z - 146096LL)) / 146097LL;
    const u32 doe = as<u32>(z - era * 146097LL);
    const u32 yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    const i64 y = as<i64>(yoe) + era * 400LL;
    const u32 doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    const u32 mp = (5u * doy + 2u) / 153u;
    const u32 d = doy - (153u * mp + 2u) / 5u + 1u;
    const u32 m = (mp < 10u) ? (mp + 3u) : (mp - 9u);
    return CivilDate{as<i32>(y + ((m <= 2u) ? 1 : 0)), m, d};
}

[[nodiscard]] constexpr bool is_leap_year(i32 y) noexcept {
    return (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0));
}

[[nodiscard]] constexpr u32 days_in_month(i32 y, u32 m) noexcept {
    constexpr u8 kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1u || m > 12u) return 0u;
    if (m == 2u && is_leap_year(y)) return 29u;
    return kDays[m - 1u];
}

[[nodiscard]] constexpr bool parse_fixed_u32(StringRef s, usize off, usize len, u32& out) noexcept {
    if (off + len > s.size()) return false;
    u32 v = 0;
    for (usize i = 0; i < len; ++i) {
        const char c = s[off + i];
        if (!is_digit(c)) return false;
        v = v * 10u + as<u32>(c - '0');
    }
    out = v;
    return true;
}

void write_2digits(char* dst, u32 val) noexcept {
    dst[0] = as<char>('0' + ((val / 10u) % 10u));
    dst[1] = as<char>('0' + (val % 10u));
}

void write_4digits(char* dst, u32 val) noexcept {
    dst[0] = as<char>('0' + ((val / 1000u) % 10u));
    dst[1] = as<char>('0' + ((val / 100u) % 10u));
    dst[2] = as<char>('0' + ((val / 10u) % 10u));
    dst[3] = as<char>('0' + (val % 10u));
}

} // namespace

namespace detail {

bool has_crlf_or_nul(StringRef s) noexcept {
    for (usize i = 0; i < s.size(); ++i) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\0') return true;
    }
    return false;
}

bool eq_icase(StringRef a, StringRef b) noexcept {
    if (a.size() != b.size()) return false;
    for (usize i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    }
    return true;
}

bool starts_with_icase(StringRef s, StringRef prefix) noexcept {
    if (s.size() < prefix.size()) return false;
    return eq_icase(s.substr(0, prefix.size()), prefix);
}

FtpResult<> read_ftp_reply(net::LineReader& reader, net::NetStream& stream, FtpReply& out) {
    out.code = 0;
    out.message.clear();

    String line(out.message.allocator());

    auto ok_res = reader.read_line(stream, line);
    if (ok_res.is_err()) return FtpError(ok_res.error());
    if (!ok_res.value()) return FtpError(ErrorCode::EndOfFile);

    u16 code = 0;
    if (!parse_3digits(line.as_ref(), code)) {
        return FtpError(ErrorCode::InvalidData);
    }

    out.code = code;
    if (line.size() == 3) {
        return FtpResult<>();
    }
    if (line[3] == ' ') {
        out.message.assign(line.as_ref().substr(4));
        return FtpResult<>();
    }
    if (line[3] != '-') {
        return FtpError(ErrorCode::InvalidData);
    }

    out.message.assign(line.as_ref().substr(4));
    for (;;) {
        auto next_res = reader.read_line(stream, line);
        if (next_res.is_err()) return FtpError(next_res.error());
        if (!next_res.value()) return FtpError(ErrorCode::EndOfFile);

        u16 end_code = 0;
        if (parse_3digits(line.as_ref(), end_code) && end_code == code &&
            (line.size() == 3 || line[3] == ' ')) {
            if (line.size() > 4) {
                if (!out.message.empty()) out.message.push_back('\n');
                out.message.append(line.as_ref().substr(4));
            }
            return FtpResult<>();
        }

        if (!out.message.empty()) out.message.push_back('\n');
        out.message.append(line.as_ref());
    }
}

void parse_feat_reply(StringRef message, ServerFeatures& out) noexcept {
    usize pos = 0;
    while (pos < message.size()) {
        usize nl = message.find('\n', pos);
        if (nl == kInvalidIndex) nl = message.size();
        StringRef feat = trim_ws(message.substr(pos, nl - pos));
        pos = nl + 1;
        if (feat.size() >= 4 && is_digit(feat[0]) && is_digit(feat[1]) && is_digit(feat[2]) && feat[3] == '-') {
            feat = trim_ws(feat.substr(4));
        }
        if (feat.empty()) continue;

        if (eq_icase(feat, "EPSV") || starts_with_icase(feat, "EPSV ")) out.epsv = true;
        else if (eq_icase(feat, "EPRT") || starts_with_icase(feat, "EPRT ")) out.eprt = true;
        else if (eq_icase(feat, "PASV") || starts_with_icase(feat, "PASV ")) out.pasv = true;
        else if (eq_icase(feat, "UTF8") || starts_with_icase(feat, "UTF8 ")) out.utf8 = true;
        else if (eq_icase(feat, "MLSD") || eq_icase(feat, "MLST") || starts_with_icase(feat, "MLST ")) out.mlsd = true;
        else if (eq_icase(feat, "SIZE") || starts_with_icase(feat, "SIZE ")) out.size = true;
        else if (eq_icase(feat, "MDTM") || starts_with_icase(feat, "MDTM ")) out.mdtm = true;
        else if (eq_icase(feat, "REST STREAM") || eq_icase(feat, "REST")) out.rest_stream = true;
        else if (eq_icase(feat, "PBSZ") || starts_with_icase(feat, "PBSZ ")) out.pbsz = true;
        else if (eq_icase(feat, "PROT") || starts_with_icase(feat, "PROT ")) out.prot = true;
        else if (starts_with_icase(feat, "AUTH")) {
            for (usize i = 4; i + 3 <= feat.size(); ++i) {
                if (eq_icase(feat.substr(i, 3), "TLS")) {
                    out.auth_tls = true;
                    break;
                }
            }
        }
    }
}

Result<String> parse_pwd_reply(StringRef message, Allocator* alloc) {
    const usize first_q = message.find('"');
    if (first_q == kInvalidIndex) {
        return Error{ErrorCode::InvalidData, 0};
    }
    String out(alloc);
    usize i = first_q + 1;
    while (i < message.size()) {
        if (message[i] == '"') {
            if (i + 1 < message.size() && message[i + 1] == '"') {
                out.push_back('"');
                i += 2;
                continue;
            }
            return out;
        }
        out.push_back(message[i]);
        ++i;
    }
    return Error{ErrorCode::InvalidData, 0};
}

String quote_pwd_path(StringRef vpath, Allocator* alloc) {
    String out(alloc);
    out.push_back('"');
    for (usize i = 0; i < vpath.size(); ++i) {
        if (vpath[i] == '"') out.push_back('"');
        out.push_back(vpath[i]);
    }
    out.push_back('"');
    return out;
}

String format_mlsx_entry(const DirEntry& entry, PermFlags user_perms, Allocator* alloc) {
    String out(alloc);
    out.append("type=");
    switch (entry.kind) {
    case EntryKind::Directory:
        out.append("dir");
        break;
    case EntryKind::CurrentDir:
        out.append("cdir");
        break;
    case EntryKind::ParentDir:
        out.append("pdir");
        break;
    case EntryKind::Symlink:
        out.append("OS.unix=symlink");
        break;
    case EntryKind::File:
    case EntryKind::Other:
    default:
        out.append("file");
        break;
    }

    if (entry.kind == EntryKind::File) {
        char sbuf[24]{};
        const StringRef sz = format_u64_to(entry.size, MutStringRef(sbuf, sizeof(sbuf)));
        out.append(";size=");
        out.append(sz);
    }

    if (entry.mtime_ns > 0) {
        const FixedString<24> ts = format_ftp_timestamp(entry.mtime_ns, false);
        out.append(";modify=");
        out.append(ts.as_ref());
    }

    out.append(";perm=");
    const bool is_dir = (entry.kind == EntryKind::Directory || entry.kind == EntryKind::CurrentDir ||
                         entry.kind == EntryKind::ParentDir);
    if (is_dir) {
        if (has_perm(user_perms, PermFlags::List)) out.append("el");
        if (has_perm(user_perms, PermFlags::CreateDir)) out.push_back('m');
        if (has_perm(user_perms, PermFlags::Write)) out.push_back('c');
        if (entry.kind == EntryKind::Directory) {
            if (has_perm(user_perms, PermFlags::Delete)) out.push_back('d');
            if (has_perm(user_perms, PermFlags::Rename)) out.push_back('f');
        }
    } else {
        if (has_perm(user_perms, PermFlags::Read)) out.push_back('r');
        if (has_perm(user_perms, PermFlags::Write)) out.append("aw");
        if (has_perm(user_perms, PermFlags::Delete)) out.push_back('d');
        if (has_perm(user_perms, PermFlags::Rename)) out.push_back('f');
    }

    out.push_back(';');
    out.push_back(' ');
    out.append(entry.name.as_ref());
    return out;
}

String format_unix_list_entry(const DirEntry& entry, Allocator* alloc) {
    static constexpr StringRef kMonths[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    const i64 sec = (entry.mtime_ns > 0) ? (entry.mtime_ns / 1000000000LL) : 0LL;
    i64 days = sec / 86400LL;
    i64 rem = sec % 86400LL;
    if (rem < 0) {
        rem += 86400LL;
        --days;
    }
    const CivilDate cd = civil_from_days(days);
    const u32 hh = as<u32>(rem / 3600LL);
    const u32 mm = as<u32>((rem % 3600LL) / 60LL);

    String out(alloc);
    out.append(entry.is_dir() ? "drwxr-xr-x" : "-rw-r--r--");
    format_into(
        out,
        " 1 ftp ftp {} {} {:02} {:02}:{:02} {}",
        entry.size,
        kMonths[(cd.month >= 1u && cd.month <= 12u) ? (cd.month - 1u) : 0u],
        cd.day,
        hh,
        mm,
        entry.name.as_ref()
    );
    return out;
}

void finish_data_stream(net::NetStream& stream, bool we_wrote_eof) noexcept {
    if (!stream.is_open()) return;
    if (stream.is_tls()) {
        (void)stream.close_notify();
        if (we_wrote_eof) {
            // Drain incoming peer `close_notify` briefly so closing our socket never triggers a TCP RST
            // against strict peers running bidirectional `SSL_shutdown` (`ftplib.FTP_TLS.unwrap()`).
            stream.set_io_timeout_ms(100);
            u8 drain_buf[64]{};
            (void)stream.read(MutByteRef(drain_buf, sizeof(drain_buf)));
        }
    }
    (void)stream.close();
}

Error write_nvt_ascii_chunk(ByteRef src, bool& prev_was_cr, net::NetStream& dst) noexcept {
    u8 out[8192]{};
    usize out_len = 0;
    for (usize i = 0; i < src.size(); ++i) {
        const u8 b = src[i];
        if (b == as<u8>('\n') && !prev_was_cr) {
            out[out_len++] = as<u8>('\r');
            out[out_len++] = as<u8>('\n');
        } else {
            out[out_len++] = b;
        }
        prev_was_cr = (b == as<u8>('\r'));
        if (out_len >= sizeof(out) - 2) {
            KEEL_TRY(dst.write_all(ByteRef(out, out_len)));
            out_len = 0;
        }
    }
    if (out_len > 0) {
        KEEL_TRY(dst.write_all(ByteRef(out, out_len)));
    }
    return Error::ok();
}

usize decode_nvt_ascii_chunk(ByteRef wire_chunk, bool& pending_cr, MutByteRef out_buf) noexcept {
    KEEL_BOUNDS_ASSERT(out_buf.size() >= wire_chunk.size() + 1u);
    usize out_len = 0;
    for (usize i = 0; i < wire_chunk.size(); ++i) {
        const u8 b = wire_chunk[i];
        if (pending_cr) {
            if (b == as<u8>('\n')) {
                out_buf[out_len++] = as<u8>('\n');
                pending_cr = false;
                continue;
            }
            out_buf[out_len++] = as<u8>('\r');
            pending_cr = false;
        }
        if (b == as<u8>('\r')) {
            pending_cr = true;
        } else {
            out_buf[out_len++] = b;
        }
    }
    return out_len;
}

} // namespace detail

Result<u16, ParseError> parse_epsv_reply(StringRef reply_text) noexcept {
    const usize open_p = reply_text.rfind('(');
    const usize close_p = reply_text.rfind(')');
    if (open_p == kInvalidIndex || close_p == kInvalidIndex || close_p <= open_p + 4) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    const StringRef inner = reply_text.substr(open_p + 1, close_p - open_p - 1);
    const char d = inner[0];
    if (as<u8>(d) < 33u || as<u8>(d) > 126u || inner.size() < 5 || inner[1] != d || inner[2] != d ||
        inner.back() != d) {
        return ParseError{ErrorCode::InvalidData, open_p + 1};
    }
    const StringRef port_str = inner.substr(3, inner.size() - 4);
    auto pres = parse_u64(port_str, 10);
    if (pres.is_err() || pres.value() == 0ULL || pres.value() > 65535ULL) {
        return ParseError{ErrorCode::InvalidData, open_p + 4};
    }
    return as<u16>(pres.value());
}

Result<net::SocketAddr, ParseError> parse_pasv_reply(StringRef reply_text) noexcept {
    usize start = reply_text.rfind('(');
    usize end = reply_text.rfind(')');
    StringRef body{};
    if (start != kInvalidIndex && end != kInvalidIndex && end > start + 1) {
        body = reply_text.substr(start + 1, end - start - 1);
    } else {
        // Fallback for non-parenthesized `227 Entering Passive Mode 127,0,0,1,8,73`
        usize i = reply_text.size();
        while (i > 0 && (is_digit(reply_text[i - 1]) || reply_text[i - 1] == ',')) {
            --i;
        }
        start = i;
        body = reply_text.substr(i);
    }
    return parse_port_arg(body);
}

Result<net::SocketAddr, ParseError> parse_port_arg(StringRef arg) noexcept {
    const StringRef s = trim_ws(arg);
    u8 nums[6]{};
    usize pos = 0;
    for (usize i = 0; i < 6; ++i) {
        const usize tok_start = pos;
        usize comma = s.find(',', pos);
        if (i < 5) {
            if (comma == kInvalidIndex) return ParseError{ErrorCode::InvalidData, pos};
        } else {
            if (comma != kInvalidIndex) return ParseError{ErrorCode::InvalidData, comma};
            comma = s.size();
        }
        auto v = parse_u64(s.substr(tok_start, comma - tok_start), 10);
        if (v.is_err() || v.value() > 255ULL) {
            return ParseError{ErrorCode::InvalidData, tok_start};
        }
        nums[i] = as<u8>(v.value());
        pos = comma + 1;
    }
    const u16 port = as<u16>((as<u16>(nums[4]) << 8u) | as<u16>(nums[5]));
    if (port == 0u) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    return net::SocketAddr(net::Ipv4Addr(nums[0], nums[1], nums[2], nums[3]), port);
}

Result<net::SocketAddr, ParseError> parse_eprt_arg(StringRef arg) noexcept {
    const StringRef s = trim_ws(arg);
    if (s.size() < 7) return ParseError{ErrorCode::InvalidData, 0};
    const char d = s[0];
    if (as<u8>(d) < 33u || as<u8>(d) > 126u || s.back() != d) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    const usize d1 = s.find(d, 1);
    if (d1 == kInvalidIndex) return ParseError{ErrorCode::InvalidData, 1};
    const usize d2 = s.find(d, d1 + 1);
    if (d2 == kInvalidIndex || d2 + 1 >= s.size() - 1) return ParseError{ErrorCode::InvalidData, d1 + 1};
    if (s.find(d, d2 + 1) != s.size() - 1) return ParseError{ErrorCode::InvalidData, d2 + 1};

    const StringRef af_str = s.substr(1, d1 - 1);
    const StringRef ip_str = s.substr(d1 + 1, d2 - d1 - 1);
    const StringRef port_str = s.substr(d2 + 1, (s.size() - 1) - (d2 + 1));

    auto pres = parse_u64(port_str, 10);
    if (pres.is_err() || pres.value() == 0ULL || pres.value() > 65535ULL) {
        return ParseError{ErrorCode::InvalidData, d2 + 1};
    }
    const u16 port = as<u16>(pres.value());

    if (af_str == "1") {
        auto v4 = net::Ipv4Addr::parse(ip_str);
        if (v4.is_err()) return ParseError{ErrorCode::InvalidData, d1 + 1};
        return net::SocketAddr(v4.value(), port);
    }
    if (af_str == "2") {
        auto ip = net::IpAddr::parse(ip_str);
        if (ip.is_err() || !ip.value().is_v6()) return ParseError{ErrorCode::InvalidData, d1 + 1};
        return net::SocketAddr(ip.value(), port);
    }
    return ParseError{ErrorCode::InvalidData, 1};
}

FixedString<64> format_port_arg(net::Ipv4Addr ip, u16 port) noexcept {
    FixedString<64> out{};
    format_into(
        out,
        "{},{},{},{},{},{}",
        as<u32>(ip.octets[0]),
        as<u32>(ip.octets[1]),
        as<u32>(ip.octets[2]),
        as<u32>(ip.octets[3]),
        as<u32>((port >> 8u) & 0xFFu),
        as<u32>(port & 0xFFu)
    );
    return out;
}

FixedString<96> format_eprt_arg(const net::SocketAddr& addr) noexcept {
    FixedString<96> out{};
    const u32 af = addr.ip.is_v6() ? 2u : 1u;
    const FixedString<64> ips = addr.ip.to_string();
    format_into(out, "|{}|{}|{}|", af, ips.as_ref(), as<u32>(addr.port));
    return out;
}

Result<i64, ParseError> parse_ftp_timestamp_ns(StringRef ts) noexcept {
    const StringRef s = trim_ws(ts);
    if (s.size() < 14) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    u32 year = 0, mon = 0, day = 0, hh = 0, mm = 0, ss = 0;
    if (!parse_fixed_u32(s, 0, 4, year) || !parse_fixed_u32(s, 4, 2, mon) || !parse_fixed_u32(s, 6, 2, day) ||
        !parse_fixed_u32(s, 8, 2, hh) || !parse_fixed_u32(s, 10, 2, mm) || !parse_fixed_u32(s, 12, 2, ss)) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    if (year < 1970u || mon < 1u || mon > 12u || day < 1u || day > days_in_month(as<i32>(year), mon) ||
        hh > 23u || mm > 59u || ss > 60u) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    i64 frac_ns = 0;
    if (s.size() > 14) {
        if (s[14] != '.' || s.size() == 15) {
            return ParseError{ErrorCode::InvalidData, 14};
        }
        i64 scale = 100000000LL;
        for (usize i = 15; i < s.size(); ++i) {
            if (!is_digit(s[i])) return ParseError{ErrorCode::InvalidData, i};
            if (scale > 0) {
                frac_ns += as<i64>(s[i] - '0') * scale;
                scale /= 10LL;
            }
        }
    }

    const i64 days = days_from_civil(as<i32>(year), mon, day);
    const i64 clamped_ss = (ss == 60u) ? 59LL : as<i64>(ss);
    const i64 secs = days * 86400LL + as<i64>(hh) * 3600LL + as<i64>(mm) * 60LL + clamped_ss;
    return secs * 1000000000LL + frac_ns;
}

FixedString<24> format_ftp_timestamp(i64 epoch_ns, bool include_millis) noexcept {
    if (epoch_ns < 0) epoch_ns = 0;
    const i64 secs = epoch_ns / 1000000000LL;
    const u32 millis = as<u32>((epoch_ns % 1000000000LL) / 1000000LL);
    const i64 days = secs / 86400LL;
    const u32 rem = as<u32>(secs % 86400LL);

    const CivilDate cd = civil_from_days(days);
    const u32 hh = rem / 3600u;
    const u32 mm = (rem % 3600u) / 60u;
    const u32 ss = rem % 60u;

    FixedString<24> out{};
    char* b = out.inline_buffer();
    write_4digits(b + 0, as<u32>(cd.year));
    write_2digits(b + 4, cd.month);
    write_2digits(b + 6, cd.day);
    write_2digits(b + 8, hh);
    write_2digits(b + 10, mm);
    write_2digits(b + 12, ss);
    if (include_millis) {
        b[14] = '.';
        b[15] = as<char>('0' + ((millis / 100u) % 10u));
        b[16] = as<char>('0' + ((millis / 10u) % 10u));
        b[17] = as<char>('0' + (millis % 10u));
        out.set_inline_size(18);
    } else {
        out.set_inline_size(14);
    }
    return out;
}

Result<DirEntry> parse_mlsx_line(StringRef line, Allocator* alloc) {
    StringRef s = line;
    if (!s.empty() && s.back() == '\r') s.remove_suffix(1);
    while (!s.empty() && s.front() == ' ') {
        s.remove_prefix(1);
    }

    const usize sp = s.find(' ');
    if (sp == kInvalidIndex || sp + 1 > s.size()) {
        return Error{ErrorCode::InvalidData, 0};
    }

    const StringRef facts = s.substr(0, sp);
    const StringRef name_part = s.substr(sp + 1);
    if (name_part.empty()) {
        return Error{ErrorCode::InvalidData, 0};
    }

    DirEntry entry(alloc);
    entry.name.assign(name_part);
    entry.kind = EntryKind::File;

    usize pos = 0;
    while (pos < facts.size()) {
        usize semi = facts.find(';', pos);
        if (semi == kInvalidIndex) semi = facts.size();
        const StringRef kv = facts.substr(pos, semi - pos);
        pos = semi + 1;
        if (kv.empty()) continue;

        const usize eq = kv.find('=');
        if (eq == kInvalidIndex) continue;
        const StringRef k = kv.substr(0, eq);
        const StringRef v = kv.substr(eq + 1);

        if (detail::eq_icase(k, "type")) {
            if (detail::eq_icase(v, "dir")) entry.kind = EntryKind::Directory;
            else if (detail::eq_icase(v, "cdir")) entry.kind = EntryKind::CurrentDir;
            else if (detail::eq_icase(v, "pdir")) entry.kind = EntryKind::ParentDir;
            else if (detail::starts_with_icase(v, "OS.unix=symlink") || detail::eq_icase(v, "symlink")) {
                entry.kind = EntryKind::Symlink;
            } else if (detail::eq_icase(v, "file")) {
                entry.kind = EntryKind::File;
            } else {
                entry.kind = EntryKind::Other;
            }
        } else if (detail::eq_icase(k, "size") || detail::eq_icase(k, "sizd")) {
            auto sz = parse_u64(v, 10);
            if (sz.is_ok()) entry.size = sz.value();
        } else if (detail::eq_icase(k, "modify")) {
            auto ts = parse_ftp_timestamp_ns(v);
            if (ts.is_ok()) entry.mtime_ns = ts.value();
        } else if (detail::eq_icase(k, "unix.mode")) {
            auto md = parse_u64(v, 8);
            if (md.is_ok() && md.value() <= 0xFFFFULL) entry.unix_mode = as<u16>(md.value());
        }
    }

    return entry;
}

Optional<DirEntry> parse_list_line(StringRef line, Allocator* alloc) {
    StringRef s = trim_ws(line);
    if (s.empty() || detail::starts_with_icase(s, "total ")) {
        return kNullOpt;
    }

    // 1. Windows / IIS MS-DOS style: `MM-DD-YY  HH:MMAM       <DIR>          Name`
    if (s.size() > 17 && is_digit(s[0]) && is_digit(s[1]) && (s[2] == '-' || s[2] == '/')) {
        usize pos = 0;
        // Skip date token & time token
        for (usize tok = 0; tok < 2; ++tok) {
            while (pos < s.size() && s[pos] != ' ' && s[pos] != '\t') ++pos;
            while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) ++pos;
        }
        if (pos >= s.size()) return kNullOpt;

        DirEntry entry(alloc);
        if (detail::starts_with_icase(s.substr(pos), "<DIR>")) {
            entry.kind = EntryKind::Directory;
            pos += 5;
        } else {
            entry.kind = EntryKind::File;
            const usize sz_start = pos;
            while (pos < s.size() && is_digit(s[pos])) ++pos;
            auto sz = parse_u64(s.substr(sz_start, pos - sz_start), 10);
            if (sz.is_ok()) entry.size = sz.value();
        }
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) ++pos;
        if (pos >= s.size()) return kNullOpt;
        const StringRef name = s.substr(pos);
        if (name == "." || name == "..") return kNullOpt;
        entry.name.assign(name);
        return entry;
    }

    // 2. Classic Unix `ls -l` style: `drwxr-xr-x 2 owner group 4096 Dec  2 16:00 filename`
    const char ftype = s[0];
    if (ftype != '-' && ftype != 'd' && ftype != 'l') {
        return kNullOpt;
    }

    // Advance past 8 whitespace-separated columns (mode, links, owner, group, size, month, day, time/year).
    StringRef tokens[8]{};
    usize pos = 0;
    for (usize col = 0; col < 8; ++col) {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) ++pos;
        if (pos >= s.size()) return kNullOpt;
        const usize start = pos;
        while (pos < s.size() && s[pos] != ' ' && s[pos] != '\t') ++pos;
        tokens[col] = s.substr(start, pos - start);
    }
    // Single space separates column 8 from filename (preserving leading spaces inside filenames if any).
    if (pos >= s.size()) return kNullOpt;
    ++pos;
    while (pos < s.size() && tokens[7].size() < 4 && s[pos] == ' ') {
        ++pos;
    }
    StringRef name = s.substr(pos);
    if (ftype == 'l') {
        const usize arrow = name.find(" -> ");
        if (arrow != kInvalidIndex) name = name.substr(0, arrow);
    }
    if (name.empty() || name == "." || name == "..") {
        return kNullOpt;
    }

    DirEntry entry(alloc);
    entry.name.assign(name);
    if (ftype == 'd') entry.kind = EntryKind::Directory;
    else if (ftype == 'l') entry.kind = EntryKind::Symlink;
    else entry.kind = EntryKind::File;

    auto sz = parse_u64(tokens[4], 10);
    if (sz.is_ok()) entry.size = sz.value();
    return entry;
}

} // namespace keel::ftp
