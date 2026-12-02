#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/fs.h"
#include "keel/function_ref.h"
#include "keel/io.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/sync.h"
#include "keel/ftp/types.h"

namespace keel::ftp {

enum class PermFlags : u16 {
    None      = 0,
    Read      = 1u << 0, // RETR, SIZE, MDTM
    List      = 1u << 1, // LIST, NLST, MLSD, MLST, STAT, CWD, PWD
    Write     = 1u << 2, // STOR, APPE, REST+STOR
    Delete    = 1u << 3, // DELE, RMD
    Rename    = 1u << 4, // RNFR, RNTO
    CreateDir = 1u << 5, // MKD
    ReadOnly  = Read | List,
    ReadWrite = Read | List | Write | Delete | Rename | CreateDir,
};

[[nodiscard]] constexpr PermFlags operator|(PermFlags a, PermFlags b) noexcept {
    return from_underlying<PermFlags>(to_underlying(a) | to_underlying(b));
}

[[nodiscard]] constexpr PermFlags operator&(PermFlags a, PermFlags b) noexcept {
    return from_underlying<PermFlags>(to_underlying(a) & to_underlying(b));
}

[[nodiscard]] constexpr bool has_perm(PermFlags perms, PermFlags req) noexcept {
    return (to_underlying(perms) & to_underlying(req)) == to_underlying(req);
}

struct AuthResult {
    bool granted = false;
    PermFlags permissions = PermFlags::None;
    String home_dir; // Virtual path inside VFS (default `"/"`)

    AuthResult() noexcept = default;
    explicit AuthResult(Allocator* alloc) noexcept : home_dir(alloc) {}

    [[nodiscard]] static AuthResult allow(PermFlags perms = PermFlags::ReadWrite, StringRef home = "/",
                                          Allocator* alloc = nullptr) {
        AuthResult r(alloc);
        r.granted = true;
        r.permissions = perms;
        r.home_dir.assign(home.empty() ? StringRef("/") : home);
        return r;
    }

    [[nodiscard]] static AuthResult deny() noexcept { return AuthResult{}; }
};

// Canonicalizes an FTP virtual path relative to `cwd` (always starting with `/`), collapsing `.` and clamping `..` at `/`.
void canonicalize_virtual_path_into(StringRef cwd, StringRef input_path, PathBuf& out);
[[nodiscard]] String canonicalize_virtual_path(StringRef cwd, StringRef input_path, Allocator* alloc = nullptr);

// Virtual filesystem interface backing `FtpServer`. Paths passed to `Vfs` methods are always canonicalized
// UTF-8 virtual paths starting with `/` (e.g. `"/pub/data.bin"`).
class Vfs {
public:
    virtual ~Vfs() noexcept = default;

    [[nodiscard]] virtual Result<DirEntry> stat(StringRef vpath, Allocator* alloc = nullptr) = 0;
    [[nodiscard]] virtual Error list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb,
                                         Allocator* alloc = nullptr) = 0;

    [[nodiscard]] virtual Error make_dir(StringRef vpath) = 0;
    [[nodiscard]] virtual Error remove_dir(StringRef vpath) = 0;
    [[nodiscard]] virtual Error remove_file(StringRef vpath) = 0;
    [[nodiscard]] virtual Error rename(StringRef from_vpath, StringRef to_vpath) = 0;

    // Streams `[offset, EOF)` of `vpath` into `sink`. Return `false` from `sink` to cancel (`ErrorCode::Cancelled`).
    [[nodiscard]] virtual Error read_file_stream(
        StringRef vpath,
        u64 offset,
        FunctionRef<Error(ByteRef chunk)> sink
    ) = 0;

    // Writes incoming `source` chunks to `vpath`.
    // - `append == true`: appends at end of file (creating if missing).
    // - `append == false && offset == 0`: creates or truncates file at byte 0.
    // - `append == false && offset > 0`: opens existing (or creates) file and writes starting at `offset` (`REST`),
    //   truncating at final written position if appropriate or preserving prefix `[0, offset)`.
    [[nodiscard]] virtual Error write_file_stream(
        StringRef vpath,
        u64 offset,
        bool append,
        FunctionRef<Result<usize>(MutByteRef buf)> source
    ) = 0;
};

// Chrooted local OS directory VFS. Rejects any symlink escape outside `root_dir`.
class LocalFsVfs final : public Vfs {
public:
    LocalFsVfs() noexcept = default;
    ~LocalFsVfs() noexcept override = default;

    LocalFsVfs(const LocalFsVfs&) = delete;
    LocalFsVfs& operator=(const LocalFsVfs&) = delete;
    LocalFsVfs(LocalFsVfs&&) noexcept = default;
    LocalFsVfs& operator=(LocalFsVfs&&) noexcept = default;

    [[nodiscard]] static Result<LocalFsVfs> open(StringRef root_dir, Allocator* alloc = nullptr);

    [[nodiscard]] StringRef root_dir() const noexcept KEEL_LIFETIMEBOUND { return m_root_real.as_ref(); }

    [[nodiscard]] Result<DirEntry> stat(StringRef vpath, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb,
                                 Allocator* alloc = nullptr) override;
    [[nodiscard]] Error make_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_file(StringRef vpath) override;
    [[nodiscard]] Error rename(StringRef from_vpath, StringRef to_vpath) override;
    [[nodiscard]] Error read_file_stream(StringRef vpath, u64 offset,
                                         FunctionRef<Error(ByteRef chunk)> sink) override;
    [[nodiscard]] Error write_file_stream(StringRef vpath, u64 offset, bool append,
                                          FunctionRef<Result<usize>(MutByteRef buf)> source) override;

private:
    explicit LocalFsVfs(String&& real_root) noexcept : m_root_real(keel::move(real_root)) {}

    [[nodiscard]] Error resolve_sandboxed(StringRef vpath, bool must_exist, PathBuf& out_os_path) const;

    String m_root_real;
};

// Thread-safe in-memory virtual filesystem (ideal for embedded servers and fast deterministic tests).
class MemoryVfs final : public Vfs {
public:
    explicit MemoryVfs(Allocator* alloc = nullptr);
    ~MemoryVfs() noexcept override = default;

    MemoryVfs(const MemoryVfs&) = delete;
    MemoryVfs& operator=(const MemoryVfs&) = delete;

    // Convenience helper to pre-populate a file in memory.
    [[nodiscard]] Error put_file(StringRef vpath, ByteRef data);
    [[nodiscard]] Result<Array<u8>> get_file(StringRef vpath, Allocator* alloc = nullptr);

    [[nodiscard]] Result<DirEntry> stat(StringRef vpath, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb,
                                 Allocator* alloc = nullptr) override;
    [[nodiscard]] Error make_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_file(StringRef vpath) override;
    [[nodiscard]] Error rename(StringRef from_vpath, StringRef to_vpath) override;
    [[nodiscard]] Error read_file_stream(StringRef vpath, u64 offset,
                                         FunctionRef<Error(ByteRef chunk)> sink) override;
    [[nodiscard]] Error write_file_stream(StringRef vpath, u64 offset, bool append,
                                          FunctionRef<Result<usize>(MutByteRef buf)> source) override;

private:
    struct Node {
        String path;
        Array<u8> content;
        i64 mtime_ns = 0;
        bool is_dir = false;

        explicit Node(Allocator* alloc) noexcept : path(alloc), content(alloc) {}
    };

    [[nodiscard]] isize find_node_unlocked(StringRef vpath) const noexcept;

    mutable SharedMutex m_mutex;
    Array<Node> m_nodes;
    Allocator* m_alloc = nullptr;
};

} // namespace keel::ftp
