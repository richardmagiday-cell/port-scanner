#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX  // keep windows.h from defining min/max macros
#endif
#ifndef FD_SETSIZE
#define FD_SETSIZE 1024  // Windows fd_set is an array; the default of 64 is too small
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#endif

#include "portscan/scanner.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <future>
#include <map>
#include <mutex>
#include <stdexcept>

namespace portscan {

namespace {

#if defined(_WIN32)
using sock_t = SOCKET;
const sock_t kInvalidSocket = INVALID_SOCKET;
void close_socket(sock_t s) { closesocket(s); }
int last_error() { return WSAGetLastError(); }
bool in_progress(int err) { return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS; }
bool refused(int err) { return err == WSAECONNREFUSED; }
bool set_nonblocking(sock_t s) {
    u_long on = 1;
    return ioctlsocket(s, FIONBIO, &on) == 0;
}
#else
using sock_t = int;
const sock_t kInvalidSocket = -1;
void close_socket(sock_t s) { ::close(s); }
int last_error() { return errno; }
bool in_progress(int err) { return err == EINPROGRESS || err == EWOULDBLOCK; }
bool refused(int err) { return err == ECONNREFUSED; }
bool set_nonblocking(sock_t s) {
    const int flags = fcntl(s, F_GETFL, 0);
    return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

struct Target {
    sockaddr_storage addr{};
    socklen_t len = 0;
    int family = AF_INET;
    std::string text;
};

Target resolve(const std::string& host) {
    ensure_network();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) {
        throw std::runtime_error("cannot resolve host '" + host + "'");
    }
    // Prefer IPv4 when both exist; it is what most people expect to scan.
    const addrinfo* pick = res;
    for (const addrinfo* p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET) { pick = p; break; }
    }
    Target t;
    std::memcpy(&t.addr, pick->ai_addr, pick->ai_addrlen);
    t.len = static_cast<socklen_t>(pick->ai_addrlen);
    t.family = pick->ai_family;
    char buf[INET6_ADDRSTRLEN] = {};
    const void* raw = t.family == AF_INET ? static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(&t.addr)->sin_addr)
                                          : static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(&t.addr)->sin6_addr);
    inet_ntop(t.family, raw, buf, sizeof buf);
    t.text = buf;
    freeaddrinfo(res);
    return t;
}

void set_port(Target& t, std::uint16_t port) {
    if (t.family == AF_INET) reinterpret_cast<sockaddr_in*>(&t.addr)->sin_port = htons(port);
    else reinterpret_cast<sockaddr_in6*>(&t.addr)->sin6_port = htons(port);
}

// Starts a non-blocking connect. Returns the socket, or kInvalidSocket with
// `state` set when the outcome was known immediately.
sock_t start_connect(Target target, std::uint16_t port, PortState& state) {
    set_port(target, port);
    sock_t s = socket(target.family, SOCK_STREAM, IPPROTO_TCP);
    if (s == kInvalidSocket) throw std::runtime_error("socket() failed; try a lower concurrency");
    if (!set_nonblocking(s)) {
        close_socket(s);
        throw std::runtime_error("could not make socket non-blocking");
    }
    if (connect(s, reinterpret_cast<sockaddr*>(&target.addr), target.len) == 0) {
        state = PortState::Open;
        close_socket(s);
        return kInvalidSocket;
    }
    const int err = last_error();
    if (in_progress(err)) return s;
    state = refused(err) ? PortState::Closed : PortState::Filtered;
    close_socket(s);
    return kInvalidSocket;
}

PortState finished_state(sock_t s) {
    int err = 0;
    socklen_t len = sizeof err;
    getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
    if (err == 0) return PortState::Open;
    return refused(err) ? PortState::Closed : PortState::Filtered;
}

// Waits up to `ms` for the socket to become readable and reads what arrives.
std::string read_some(sock_t s, int ms) {
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(s, &readable);
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    if (select(static_cast<int>(s) + 1, &readable, nullptr, nullptr, &tv) <= 0) return "";
    char buf[512];
    const auto n = recv(s, buf, sizeof buf, 0);
    return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : "";
}

std::string grab_banner(Target target, std::uint16_t port, int timeout_ms, const std::string& host) {
    PortState state = PortState::Filtered;
    sock_t s = start_connect(target, port, state);
    if (s == kInvalidSocket) return "";
    fd_set writable;
    FD_ZERO(&writable);
    FD_SET(s, &writable);
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    std::string banner;
    if (select(static_cast<int>(s) + 1, nullptr, &writable, nullptr, &tv) > 0 && finished_state(s) == PortState::Open) {
        // Many services (SSH, FTP, SMTP) speak first. If this one stays quiet,
        // try an HTTP request, since web servers are the usual silent ones.
        banner = read_some(s, timeout_ms / 2);
        if (banner.empty()) {
            const std::string probe = "HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n";
            send(s, probe.data(), static_cast<int>(probe.size()), 0);
            banner = read_some(s, timeout_ms / 2);
        }
    }
    close_socket(s);
    return sanitize_banner(banner);
}

}  // namespace

const char* to_string(PortState s) {
    switch (s) {
        case PortState::Open: return "open";
        case PortState::Closed: return "closed";
        case PortState::Filtered: return "filtered";
    }
    return "?";
}

int ScanReport::count(PortState s) const {
    return static_cast<int>(std::count_if(results.begin(), results.end(), [s](const PortResult& r) { return r.state == s; }));
}

void ensure_network() {
#if defined(_WIN32)
    static const bool ready = [] {
        WSADATA data;
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    if (!ready) throw std::runtime_error("WSAStartup failed");
#endif
}

std::string resolve_host(const std::string& host) { return resolve(host).text; }

std::string sanitize_banner(const std::string& raw, std::size_t max_length) {
    std::string out;
    for (char c : raw) {
        if (c == '\r' || c == '\n') {
            if (!out.empty()) break;  // keep the first non-empty line
            continue;
        }
        const auto u = static_cast<unsigned char>(c);
        out += (u >= 32 && u < 127) ? c : '.';
        if (out.size() >= max_length) break;
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

ScanReport scan(const ScanOptions& options,
                const std::function<void(std::size_t, std::size_t)>& progress) {
    if (options.ports.empty()) throw std::invalid_argument("no ports to scan");
    const int concurrency = std::clamp(options.concurrency, 1, 512);
    const auto started = Clock::now();
    const Target target = resolve(options.host);

    ScanReport report;
    report.host = options.host;
    report.address = target.text;

    struct Pending {
        std::uint16_t port;
        Clock::time_point start;
    };
    std::deque<std::uint16_t> queue(options.ports.begin(), options.ports.end());
    std::map<sock_t, Pending> active;
    const std::size_t total = options.ports.size();

    const auto finish = [&](std::uint16_t port, PortState state, double latency) {
        PortResult r;
        r.port = port;
        r.state = state;
        r.latency_ms = state == PortState::Open ? latency : 0;
        report.results.push_back(r);
        if (progress) progress(report.results.size(), total);
    };

    while (!queue.empty() || !active.empty()) {
        while (!queue.empty() && static_cast<int>(active.size()) < concurrency) {
            const std::uint16_t port = queue.front();
            queue.pop_front();
            PortState state = PortState::Filtered;
            const auto t0 = Clock::now();
            const sock_t s = start_connect(target, port, state);
            if (s == kInvalidSocket) finish(port, state, ms_since(t0));
            else active.emplace(s, Pending{port, t0});
        }
        if (active.empty()) continue;

        fd_set writable, failed;
        FD_ZERO(&writable);
        FD_ZERO(&failed);
        sock_t max_fd = 0;
        for (const auto& entry : active) {
            FD_SET(entry.first, &writable);
            FD_SET(entry.first, &failed);  // Windows reports refused connects here
            max_fd = std::max(max_fd, entry.first);
        }
        timeval tv{0, 50 * 1000};  // wake regularly to expire timeouts
        const int ready = select(static_cast<int>(max_fd) + 1, nullptr, &writable, &failed, &tv);
        if (ready < 0) throw std::runtime_error("select() failed");

        for (auto it = active.begin(); it != active.end();) {
            const sock_t s = it->first;
            const Pending p = it->second;
            const double elapsed = ms_since(p.start);
            if (FD_ISSET(s, &writable) || FD_ISSET(s, &failed)) {
                finish(p.port, finished_state(s), elapsed);
            } else if (elapsed >= options.timeout_ms) {
                finish(p.port, PortState::Filtered, elapsed);
            } else {
                ++it;
                continue;
            }
            close_socket(s);
            it = active.erase(it);
        }
    }

    std::sort(report.results.begin(), report.results.end(),
              [](const PortResult& a, const PortResult& b) { return a.port < b.port; });

    if (options.grab_banners) {
        std::vector<std::future<void>> jobs;
        for (auto& r : report.results) {
            if (r.state != PortState::Open) continue;
            jobs.push_back(std::async(std::launch::async, [&r, &target, &options] {
                r.banner = grab_banner(target, r.port, options.banner_timeout_ms, options.host);
            }));
            if (jobs.size() >= 32) {
                for (auto& j : jobs) j.get();
                jobs.clear();
            }
        }
        for (auto& j : jobs) j.get();
    }

    report.elapsed_ms = ms_since(started);
    return report;
}

}  // namespace portscan
