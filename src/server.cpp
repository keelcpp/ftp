#include "keel/ftp/server.h"

#include "ftp_internal.h"

namespace keel::ftp {

namespace {

void reap_finished_slots_locked(detail::ServerImpl* srv) noexcept {
    usize i = 0;
    while (i < srv->slots.size()) {
        detail::SessionSlot* slot = srv->slots[i];
        if (slot->finished.load(MemoryOrder::Acquire)) {
            slot->worker.join();
            slot->~SessionSlot();
            default_allocator()->free_bytes(slot, sizeof(detail::SessionSlot), alignof(detail::SessionSlot));
            srv->slots.swap_remove(i);
            continue;
        }
        ++i;
    }
}

void run_accept_loop(detail::ServerImpl* srv) {
    while (!srv->stopping.load(MemoryOrder::Acquire)) {
        auto ares = srv->listener.accept(net::kInfiniteTimeoutMs, &srv->wake_pipe, &srv->stopping);
        if (ares.is_err()) {
            if (srv->stopping.load(MemoryOrder::Acquire) || ares.error().code == ErrorCode::Cancelled) {
                break;
            }
            continue;
        }

        net::TcpStream client_tcp = move(ares.value());

        if (srv->active_count.load(MemoryOrder::Acquire) >= srv->cfg.max_clients) {
            net::NetStream reject_stream(move(client_tcp));
            (void)reject_stream.write_str("421 Too many connections, try again later\r\n");
            (void)reject_stream.close();
            continue;
        }

        Allocator* sys_alloc = default_allocator();
        void* smem = sys_alloc->alloc_bytes(sizeof(detail::SessionSlot), alignof(detail::SessionSlot));
        auto* slot = ::new (smem) detail::SessionSlot();
        slot->server = srv;
        slot->initial_tcp = move(client_tcp);

        srv->active_count.fetch_add(1u, MemoryOrder::AcqRel);
        srv->total_conns.fetch_add(1u, MemoryOrder::Relaxed);

        auto tres = Thread::spawn(
            [slot]() {
                detail::run_ftp_session(slot);
                slot->server->active_count.fetch_sub(1u, MemoryOrder::AcqRel);
                slot->finished.store(true, MemoryOrder::Release);
            },
            "keel_ftp_sess",
            sys_alloc
        );

        if (tres.is_err()) {
            srv->active_count.fetch_sub(1u, MemoryOrder::AcqRel);
            slot->~SessionSlot();
            sys_alloc->free_bytes(slot, sizeof(detail::SessionSlot), alignof(detail::SessionSlot));
            continue;
        }

        slot->worker = move(tres.value());
        LockGuard<Mutex> lk(srv->slots_mutex);
        reap_finished_slots_locked(srv);
        srv->slots.push_back(slot);
    }
}

} // namespace

FtpServer& FtpServer::operator=(FtpServer&& other) noexcept {
    if (this != &other) {
        stop();
        m_impl = other.m_impl;
        m_alloc = other.m_alloc;
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
    }
    return *this;
}

Result<FtpServer> FtpServer::create(
    const ServerConfig& cfg,
    Vfs* vfs,
    AuthCallback auth,
    Allocator* alloc
) {
    if (!vfs) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    Allocator* a = alloc ? alloc : default_allocator();
    void* mem = a->alloc_bytes(sizeof(detail::ServerImpl), alignof(detail::ServerImpl));
    auto* impl = ::new (mem) detail::ServerImpl(a);
    impl->vfs = vfs;
    impl->auth_cb = move(auth);

    impl->cfg.bind_addr = cfg.bind_addr;
    impl->cfg.external_pasv_ip = cfg.external_pasv_ip;
    impl->cfg.pasv_port_min = cfg.pasv_port_min;
    impl->cfg.pasv_port_max = cfg.pasv_port_max;
    impl->cfg.max_clients = (cfg.max_clients == 0u) ? 1u : cfg.max_clients;
    impl->cfg.idle_timeout_ms = cfg.idle_timeout_ms;
    impl->cfg.transfer_timeout_ms = cfg.transfer_timeout_ms;
    impl->cfg.tls_policy = cfg.tls_policy;
    impl->cfg.tls = cfg.tls;
    impl->cfg.banner = cfg.banner.clone(a);
    impl->cfg.anonymous_permissions = cfg.anonymous_permissions;
    impl->cfg.require_tls_session_reuse = cfg.require_tls_session_reuse;
    impl->cfg.allow_anonymous = cfg.allow_anonymous;
    impl->cfg.allow_active_mode = cfg.allow_active_mode;
    impl->cfg.allow_foreign_active_ip = cfg.allow_foreign_active_ip;

    FtpServer srv(impl, a);

    if (cfg.tls_policy != TlsPolicy::Disabled) {
        auto tctx_res = net::TlsServerContext::create(cfg.tls, default_allocator());
        if (tctx_res.is_err()) return tctx_res.error();
        impl->tls_ctx = move(tctx_res.value());
    }

    auto wres = net::WakePipe::create();
    if (wres.is_err()) return wres.error();
    impl->wake_pipe = move(wres.value());

    net::ListenOptions lopts{};
    lopts.reuse_addr = true;
    lopts.ipv6_only = cfg.bind_addr.ip.is_v6();
    auto lres = net::TcpListener::bind(cfg.bind_addr, lopts);
    if (lres.is_err()) return lres.error();
    impl->listener = move(lres.value());

    auto ba_res = impl->listener.local_addr();
    if (ba_res.is_err()) return ba_res.error();
    impl->bound_addr = ba_res.value();

    return srv;
}

Error FtpServer::start() {
    if (!m_impl) return Error{ErrorCode::InvalidArgument, 0};
    if (m_impl->running.load(MemoryOrder::Acquire)) return Error::ok();

    m_impl->stopping.store(false, MemoryOrder::Release);
    detail::ServerImpl* raw = m_impl;
    auto tres = Thread::spawn([raw]() { run_accept_loop(raw); }, "keel_ftp_accept", default_allocator());
    if (tres.is_err()) return tres.error();
    m_impl->accept_thread = move(tres.value());
    m_impl->running.store(true, MemoryOrder::Release);
    return Error::ok();
}

void FtpServer::stop() noexcept {
    if (!m_impl) return;

    if (m_impl->running.exchange(false, MemoryOrder::AcqRel)) {
        m_impl->stopping.store(true, MemoryOrder::Release);
        (void)m_impl->wake_pipe.notify();
        {
            LockGuard<Mutex> lk(m_impl->slots_mutex);
            for (usize i = 0; i < m_impl->slots.size(); ++i) {
                m_impl->slots[i]->cancel_flag.store(true, MemoryOrder::Release);
            }
        }
        m_impl->accept_thread.join();
    }

    Array<detail::SessionSlot*> remaining(default_allocator());
    {
        LockGuard<Mutex> lk(m_impl->slots_mutex);
        for (usize i = 0; i < m_impl->slots.size(); ++i) {
            m_impl->slots[i]->cancel_flag.store(true, MemoryOrder::Release);
            remaining.push_back(m_impl->slots[i]);
        }
        m_impl->slots.clear();
    }
    for (usize i = 0; i < remaining.size(); ++i) {
        remaining[i]->worker.join();
        remaining[i]->~SessionSlot();
        default_allocator()->free_bytes(remaining[i], sizeof(detail::SessionSlot), alignof(detail::SessionSlot));
    }

    (void)m_impl->listener.close();
    m_impl->wake_pipe.close();

    m_impl->~ServerImpl();
    m_alloc->free_bytes(m_impl, sizeof(detail::ServerImpl), alignof(detail::ServerImpl));
    m_impl = nullptr;
    m_alloc = nullptr;
}

bool FtpServer::is_running() const noexcept {
    return m_impl && m_impl->running.load(MemoryOrder::Acquire);
}

net::SocketAddr FtpServer::listen_addr() const noexcept {
    return m_impl ? m_impl->bound_addr : net::SocketAddr{};
}

u32 FtpServer::active_clients() const noexcept {
    return m_impl ? m_impl->active_count.load(MemoryOrder::Acquire) : 0u;
}

u64 FtpServer::total_connections() const noexcept {
    return m_impl ? m_impl->total_conns.load(MemoryOrder::Relaxed) : 0u;
}

} // namespace keel::ftp
