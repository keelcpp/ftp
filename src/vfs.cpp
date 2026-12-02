#include "keel/ftp/vfs.h"

#include "keel/small_array.h"
#include "keel/time.h"
#include "keel/utf8.h"

namespace keel::ftp {

void canonicalize_virtual_path_into(StringRef cwd, StringRef input_path, PathBuf& out) {
    SmallArray<StringRef, 32> segs;

    auto push_segments = [&segs](StringRef raw) {
        usize i = 0;
        while (i < raw.size()) {
            while (i < raw.size() && (raw[i] == '/' || raw[i] == '\\')) {
                ++i;
            }
            if (i >= raw.size()) break;
            const usize start = i;
            while (i < raw.size() && raw[i] != '/' && raw[i] != '\\') {
                ++i;
            }
            const StringRef seg = raw.substr(start, i - start);
            if (seg.empty() || seg == ".") {
                continue;
            }
            if (seg == "..") {
                if (!segs.empty()) {
                    segs.pop_back();
                }
                continue;
            }
            segs.push_back(seg);
        }
    };

    const bool is_abs = !input_path.empty() && (input_path[0] == '/' || input_path[0] == '\\');
    if (!is_abs) {
        push_segments(cwd);
    }
    push_segments(input_path);

    out.clear();
    if (segs.empty()) {
        out.push_back('/');
        return;
    }
    for (usize i = 0; i < segs.size(); ++i) {
        out.push_back('/');
        out.append(segs[i]);
    }
}

String canonicalize_virtual_path(StringRef cwd, StringRef input_path, Allocator* alloc) {
    PathBuf buf(alloc);
    canonicalize_virtual_path_into(cwd, input_path, buf);
    return String::from(buf.as_ref(), alloc);
}

// ============================================================================
// LocalFsVfs
// ============================================================================

namespace {

[[nodiscard]] bool is_within_root(StringRef real_candidate, StringRef real_root) noexcept {
    if (real_root == "/") {
        return real_candidate.starts_with('/');
    }
    if (real_candidate == real_root) {
        return true;
    }
    return real_candidate.size() > real_root.size() &&
           real_candidate.starts_with(real_root) &&
           (real_candidate[real_root.size()] == '/' || real_candidate[real_root.size()] == '\\');
}

} // namespace

Result<LocalFsVfs> LocalFsVfs::open(StringRef root_dir, Allocator* alloc) {
    if (root_dir.empty() || !fs_is_dir(root_dir)) {
        return Error{ErrorCode::NotFound, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto real_res = fs_realpath(root_dir, a);
    if (real_res.is_err()) return real_res.error();

    String root = move(real_res.value());
    while (root.size() > 1 && (root.back() == '/' || root.back() == '\\')) {
        root.pop_back();
    }
    return LocalFsVfs(move(root));
}

Error LocalFsVfs::resolve_sandboxed(StringRef vpath, bool must_exist, PathBuf& out_os_path) const {
    if (m_root_real.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    for (usize i = 0; i < vpath.size(); ++i) {
        if (vpath[i] == '\0') return Error{ErrorCode::InvalidArgument, 0};
    }
    if (!utf8_validate(vpath)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") {
        out_os_path.assign(m_root_real.as_ref());
        return Error::ok();
    }

    path_join_into(m_root_real.as_ref(), canon.as_ref().substr(1), out_os_path);

    if (fs_is_symlink(out_os_path.as_ref())) {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    if (must_exist) {
        if (!fs_exists(out_os_path.as_ref())) {
            return Error{ErrorCode::NotFound, 0};
        }
        auto real_res = fs_realpath(out_os_path.as_ref());
        if (real_res.is_err()) return real_res.error();
        if (!is_within_root(real_res.value().as_ref(), m_root_real.as_ref())) {
            return Error{ErrorCode::PermissionDenied, 0};
        }
        return Error::ok();
    }

    const StringRef parent = path_dirname(out_os_path.as_ref());
    if (!fs_exists(parent)) {
        return Error{ErrorCode::NotFound, 0};
    }
    auto parent_real = fs_realpath(parent);
    if (parent_real.is_err()) return parent_real.error();
    if (!is_within_root(parent_real.value().as_ref(), m_root_real.as_ref())) {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    if (fs_exists(out_os_path.as_ref())) {
        auto real_res = fs_realpath(out_os_path.as_ref());
        if (real_res.is_err()) return real_res.error();
        if (!is_within_root(real_res.value().as_ref(), m_root_real.as_ref())) {
            return Error{ErrorCode::PermissionDenied, 0};
        }
    }
    return Error::ok();
}

Result<DirEntry> LocalFsVfs::stat(StringRef vpath, Allocator* alloc) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    auto st_res = fs_stat(os_path.as_ref());
    if (st_res.is_err()) return st_res.error();

    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    const StringRef base = (canon.as_ref() == "/") ? StringRef("/") : path_basename(canon.as_ref());

    DirEntry out(alloc ? alloc : default_allocator());
    out.name.assign(base);
    out.kind = st_res.value().is_dir ? EntryKind::Directory : EntryKind::File;
    out.size = st_res.value().is_dir ? 0u : st_res.value().size;
    out.mtime_ns = st_res.value().mtime_ns;
    out.unix_mode = st_res.value().is_dir ? 0755u : 0644u;
    return out;
}

Error LocalFsVfs::list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb, Allocator* alloc) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    if (!fs_is_dir(os_path.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    Allocator* a = alloc ? alloc : default_allocator();
    return fs_read_dir(os_path.as_ref(), [&](const keel::DirEntry& de) -> bool {
        if (fs_is_symlink(de.full_path)) {
            return true;
        }
        auto st = fs_stat(de.full_path);
        if (st.is_err()) return true;

        DirEntry item(a);
        item.name.assign(de.name);
        item.kind = st.value().is_dir ? EntryKind::Directory : EntryKind::File;
        item.size = st.value().is_dir ? 0u : st.value().size;
        item.mtime_ns = st.value().mtime_ns;
        item.unix_mode = st.value().is_dir ? 0755u : 0644u;
        return cb(item);
    });
}

Error LocalFsVfs::make_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::AlreadyExists, 0};

    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), false, os_path));
    return fs_create_dir(os_path.as_ref());
}

Error LocalFsVfs::remove_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};

    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), true, os_path));
    if (!fs_is_dir(os_path.as_ref())) return Error{ErrorCode::NotFound, 0};
    return fs_remove(os_path.as_ref());
}

Error LocalFsVfs::remove_file(StringRef vpath) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    if (!fs_is_file(os_path.as_ref())) return Error{ErrorCode::NotFound, 0};
    return fs_remove(os_path.as_ref());
}

Error LocalFsVfs::rename(StringRef from_vpath, StringRef to_vpath) {
    PathBuf canon_from;
    canonicalize_virtual_path_into("/", from_vpath, canon_from);
    if (canon_from.as_ref() == "/") {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    PathBuf src_os;
    KEEL_TRY(resolve_sandboxed(canon_from.as_ref(), true, src_os));
    PathBuf dst_os;
    KEEL_TRY(resolve_sandboxed(to_vpath, false, dst_os));
    return fs_rename(src_os.as_ref(), dst_os.as_ref());
}

Error LocalFsVfs::read_file_stream(StringRef vpath, u64 offset, FunctionRef<Error(ByteRef chunk)> sink) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    if (!fs_is_file(os_path.as_ref())) return Error{ErrorCode::NotFound, 0};

    auto fres = File::open(os_path.as_ref(), FileMode::Read);
    if (fres.is_err()) return fres.error();
    File file = move(fres.value());

    if (offset > 0u) {
        auto sz_res = file.size();
        if (sz_res.is_err()) return sz_res.error();
        if (offset > as<u64>(sz_res.value())) {
            return Error{ErrorCode::OutOfRange, 0};
        }
        auto sres = file.seek(as<i64>(offset), SeekOrigin::Begin);
        if (sres.is_err()) return sres.error();
    }

    u8 buf[32768]{};
    for (;;) {
        auto r = file.read(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) break;
        KEEL_TRY(sink(ByteRef(buf, r.value())));
    }
    return file.close();
}

Error LocalFsVfs::write_file_stream(
    StringRef vpath,
    u64 offset,
    bool append,
    FunctionRef<Result<usize>(MutByteRef buf)> source
) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, false, os_path));
    if (fs_is_dir(os_path.as_ref())) {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    FileMode mode = FileMode::Write;
    if (append) {
        mode = FileMode::Append;
    } else if (offset > 0u) {
        mode = FileMode::ReadWrite;
    }

    auto fres = File::open(os_path.as_ref(), mode);
    if (fres.is_err()) return fres.error();
    File file = move(fres.value());

    if (!append && offset > 0u) {
        auto sz_res = file.size();
        if (sz_res.is_err()) return sz_res.error();
        if (offset > as<u64>(sz_res.value())) {
            return Error{ErrorCode::OutOfRange, 0};
        }
        auto sres = file.seek(as<i64>(offset), SeekOrigin::Begin);
        if (sres.is_err()) return sres.error();
    }

    u8 buf[32768]{};
    for (;;) {
        auto r = source(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) break;
        file.write(ByteRef(buf, r.value()));
        if (file.sticky_error().is_err()) {
            return file.sticky_error();
        }
    }
    return file.close();
}

// ============================================================================
// MemoryVfs
// ============================================================================

MemoryVfs::MemoryVfs(Allocator* alloc)
    : m_nodes(alloc ? alloc : default_allocator()), m_alloc(alloc ? alloc : default_allocator()) {
    Node root(m_alloc);
    root.path.assign("/");
    root.is_dir = true;
    root.mtime_ns = wall_clock_ns();
    m_nodes.push_back(move(root));
}

isize MemoryVfs::find_node_unlocked(StringRef vpath) const noexcept {
    for (usize i = 0; i < m_nodes.size(); ++i) {
        if (m_nodes[i].path.as_ref() == vpath) {
            return as<isize>(i);
        }
    }
    return -1;
}

Error MemoryVfs::put_file(StringRef vpath, ByteRef data) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::InvalidArgument, 0};

    LockGuard<SharedMutex> lk(m_mutex);
    const i64 now = wall_clock_ns();

    usize slash = 1;
    while (slash < canon.size()) {
        const usize next = canon.as_ref().find('/', slash);
        if (next == kInvalidIndex) break;
        const StringRef dir_part = canon.as_ref().substr(0, next);
        const isize idx = find_node_unlocked(dir_part);
        if (idx < 0) {
            Node d(m_alloc);
            d.path.assign(dir_part);
            d.is_dir = true;
            d.mtime_ns = now;
            m_nodes.push_back(move(d));
        } else if (!m_nodes[as<usize>(idx)].is_dir) {
            return Error{ErrorCode::InvalidArgument, 0};
        }
        slash = next + 1;
    }

    const isize existing = find_node_unlocked(canon.as_ref());
    if (existing >= 0) {
        Node& n = m_nodes[as<usize>(existing)];
        if (n.is_dir) return Error{ErrorCode::PermissionDenied, 0};
        n.content.resize(data.size());
        if (!data.empty()) mem_copy(n.content.data(), data.data(), data.size());
        n.mtime_ns = now;
        return Error::ok();
    }

    Node n(m_alloc);
    n.path.assign(canon.as_ref());
    n.is_dir = false;
    n.mtime_ns = now;
    n.content.resize(data.size());
    if (!data.empty()) mem_copy(n.content.data(), data.data(), data.size());
    m_nodes.push_back(move(n));
    return Error::ok();
}

Result<Array<u8>> MemoryVfs::get_file(StringRef vpath, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    SharedLock<SharedMutex> lk(m_mutex);
    const isize idx = find_node_unlocked(canon.as_ref());
    if (idx < 0 || m_nodes[as<usize>(idx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }
    return m_nodes[as<usize>(idx)].content.clone(alloc ? alloc : default_allocator());
}

Result<DirEntry> MemoryVfs::stat(StringRef vpath, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    SharedLock<SharedMutex> lk(m_mutex);
    const isize idx = find_node_unlocked(canon.as_ref());
    if (idx < 0) return Error{ErrorCode::NotFound, 0};

    const Node& n = m_nodes[as<usize>(idx)];
    DirEntry out(alloc ? alloc : default_allocator());
    out.name.assign((canon.as_ref() == "/") ? StringRef("/") : path_basename(canon.as_ref()));
    out.kind = n.is_dir ? EntryKind::Directory : EntryKind::File;
    out.size = n.is_dir ? 0u : as<u64>(n.content.size());
    out.mtime_ns = n.mtime_ns;
    out.unix_mode = n.is_dir ? 0755u : 0644u;
    return out;
}

Error MemoryVfs::list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    Allocator* a = alloc ? alloc : default_allocator();

    Array<DirEntry> snapshot(a);
    {
        SharedLock<SharedMutex> lk(m_mutex);
        const isize idx = find_node_unlocked(canon.as_ref());
        if (idx < 0) return Error{ErrorCode::NotFound, 0};
        if (!m_nodes[as<usize>(idx)].is_dir) return Error{ErrorCode::InvalidArgument, 0};

        PathBuf prefix;
        prefix.assign(canon.as_ref());
        if (prefix != "/") prefix.push_back('/');

        for (usize i = 0; i < m_nodes.size(); ++i) {
            const StringRef p = m_nodes[i].path.as_ref();
            if (p == canon.as_ref() || !p.starts_with(prefix.as_ref())) continue;
            const StringRef rem = p.substr(prefix.size());
            if (rem.empty() || rem.find('/') != kInvalidIndex) continue;

            DirEntry e(a);
            e.name.assign(rem);
            e.kind = m_nodes[i].is_dir ? EntryKind::Directory : EntryKind::File;
            e.size = m_nodes[i].is_dir ? 0u : as<u64>(m_nodes[i].content.size());
            e.mtime_ns = m_nodes[i].mtime_ns;
            e.unix_mode = m_nodes[i].is_dir ? 0755u : 0644u;
            snapshot.push_back(move(e));
        }
    }

    for (usize i = 0; i < snapshot.size(); ++i) {
        if (!cb(snapshot[i])) break;
    }
    return Error::ok();
}

Error MemoryVfs::make_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::AlreadyExists, 0};

    LockGuard<SharedMutex> lk(m_mutex);
    if (find_node_unlocked(canon.as_ref()) >= 0) {
        return Error{ErrorCode::AlreadyExists, 0};
    }
    const StringRef parent = path_dirname(canon.as_ref());
    const isize pidx = find_node_unlocked(parent.empty() ? StringRef("/") : parent);
    if (pidx < 0 || !m_nodes[as<usize>(pidx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    Node d(m_alloc);
    d.path.assign(canon.as_ref());
    d.is_dir = true;
    d.mtime_ns = wall_clock_ns();
    m_nodes.push_back(move(d));
    return Error::ok();
}

Error MemoryVfs::remove_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};

    LockGuard<SharedMutex> lk(m_mutex);
    const isize idx = find_node_unlocked(canon.as_ref());
    if (idx < 0 || !m_nodes[as<usize>(idx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    PathBuf prefix;
    prefix.assign(canon.as_ref());
    prefix.push_back('/');
    for (usize i = 0; i < m_nodes.size(); ++i) {
        if (m_nodes[i].path.as_ref().starts_with(prefix.as_ref())) {
            return Error{ErrorCode::AlreadyExists, 0};
        }
    }
    m_nodes.swap_remove(as<usize>(idx));
    return Error::ok();
}

Error MemoryVfs::remove_file(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    LockGuard<SharedMutex> lk(m_mutex);
    const isize idx = find_node_unlocked(canon.as_ref());
    if (idx < 0 || m_nodes[as<usize>(idx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }
    m_nodes.swap_remove(as<usize>(idx));
    return Error::ok();
}

Error MemoryVfs::rename(StringRef from_vpath, StringRef to_vpath) {
    PathBuf src;
    PathBuf dst;
    canonicalize_virtual_path_into("/", from_vpath, src);
    canonicalize_virtual_path_into("/", to_vpath, dst);
    if (src.as_ref() == "/" || dst.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};
    if (src.as_ref() == dst.as_ref()) return Error::ok();

    LockGuard<SharedMutex> lk(m_mutex);
    const isize sidx = find_node_unlocked(src.as_ref());
    if (sidx < 0) return Error{ErrorCode::NotFound, 0};

    const StringRef dst_parent = path_dirname(dst.as_ref());
    const isize dp_idx = find_node_unlocked(dst_parent.empty() ? StringRef("/") : dst_parent);
    if (dp_idx < 0 || !m_nodes[as<usize>(dp_idx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    const isize didx = find_node_unlocked(dst.as_ref());
    if (didx >= 0) {
        if (m_nodes[as<usize>(didx)].is_dir) return Error{ErrorCode::AlreadyExists, 0};
        m_nodes.swap_remove(as<usize>(didx));
    }

    PathBuf src_prefix;
    src_prefix.assign(src.as_ref());
    src_prefix.push_back('/');

    for (usize i = 0; i < m_nodes.size(); ++i) {
        if (m_nodes[i].path.as_ref() == src.as_ref()) {
            m_nodes[i].path.assign(dst.as_ref());
        } else if (m_nodes[i].path.as_ref().starts_with(src_prefix.as_ref())) {
            String updated(m_alloc);
            updated.assign(dst.as_ref());
            updated.append(m_nodes[i].path.as_ref().substr(src.size()));
            m_nodes[i].path = move(updated);
        }
    }
    return Error::ok();
}

Error MemoryVfs::read_file_stream(StringRef vpath, u64 offset, FunctionRef<Error(ByteRef chunk)> sink) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    u8 chunk[32768]{};
    u64 cursor = offset;
    bool checked_initial = false;

    for (;;) {
        usize got = 0;
        {
            SharedLock<SharedMutex> lk(m_mutex);
            const isize idx = find_node_unlocked(canon.as_ref());
            if (idx < 0 || m_nodes[as<usize>(idx)].is_dir) {
                return Error{ErrorCode::NotFound, 0};
            }
            const Array<u8>& src = m_nodes[as<usize>(idx)].content;
            if (!checked_initial) {
                if (cursor > as<u64>(src.size())) {
                    return Error{ErrorCode::OutOfRange, 0};
                }
                checked_initial = true;
            }
            if (cursor >= as<u64>(src.size())) {
                break;
            }
            got = keel::min<usize>(src.size() - as<usize>(cursor), sizeof(chunk));
            mem_copy(chunk, src.data() + as<usize>(cursor), got);
        }

        KEEL_TRY(sink(ByteRef(chunk, got)));
        cursor += got;
    }
    return Error::ok();
}

Error MemoryVfs::write_file_stream(
    StringRef vpath,
    u64 offset,
    bool append,
    FunctionRef<Result<usize>(MutByteRef buf)> source
) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};

    Array<u8> incoming(default_allocator());
    u8 chunk[32768]{};
    for (;;) {
        auto r = source(MutByteRef(chunk, sizeof(chunk)));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) break;
        const usize old_sz = incoming.size();
        incoming.resize(old_sz + r.value());
        mem_copy(incoming.data() + old_sz, chunk, r.value());
    }

    LockGuard<SharedMutex> lk(m_mutex);
    const StringRef parent = path_dirname(canon.as_ref());
    const isize pidx = find_node_unlocked(parent.empty() ? StringRef("/") : parent);
    if (pidx < 0 || !m_nodes[as<usize>(pidx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    const isize idx = find_node_unlocked(canon.as_ref());
    if (idx >= 0 && m_nodes[as<usize>(idx)].is_dir) {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    if (idx < 0) {
        if (!append && offset > 0u) {
            return Error{ErrorCode::OutOfRange, 0};
        }
        Node n(m_alloc);
        n.path.assign(canon.as_ref());
        n.is_dir = false;
        n.mtime_ns = wall_clock_ns();
        n.content.resize(incoming.size());
        if (!incoming.empty()) mem_copy(n.content.data(), incoming.data(), incoming.size());
        m_nodes.push_back(move(n));
        return Error::ok();
    }

    Node& n = m_nodes[as<usize>(idx)];
    if (append) {
        const usize old_sz = n.content.size();
        n.content.resize(old_sz + incoming.size());
        if (!incoming.empty()) mem_copy(n.content.data() + old_sz, incoming.data(), incoming.size());
    } else if (offset == 0u) {
        n.content.resize(incoming.size());
        if (!incoming.empty()) mem_copy(n.content.data(), incoming.data(), incoming.size());
    } else {
        if (offset > as<u64>(n.content.size())) {
            return Error{ErrorCode::OutOfRange, 0};
        }
        const usize start = as<usize>(offset);
        n.content.resize(start + incoming.size());
        if (!incoming.empty()) mem_copy(n.content.data() + start, incoming.data(), incoming.size());
    }
    n.mtime_ns = wall_clock_ns();
    return Error::ok();
}

} // namespace keel::ftp
