#pragma once

// A tiny loopback TCP server for tests. It accepts connections on a free port
// and runs `on_client` for each, until destroyed.
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX  // keep windows.h from defining min/max macros
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <atomic>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <thread>

#include "portscan/scanner.hpp"

namespace testing_net {

#if defined(_WIN32)
using sock_t = SOCKET;
inline void close_sock(sock_t s) { closesocket(s); }
#else
using sock_t = int;
inline void close_sock(sock_t s) { ::close(s); }
#endif

inline sock_t bind_loopback(std::uint16_t& port) {
    portscan::ensure_network();
    sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) throw std::runtime_error("bind failed");
    socklen_t len = sizeof addr;
    getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len);
    port = ntohs(addr.sin_port);
    return s;
}

// A port that was free a moment ago and has nothing listening on it.
inline std::uint16_t unused_port() {
    std::uint16_t port = 0;
    close_sock(bind_loopback(port));
    return port;
}

class LocalServer {
public:
    explicit LocalServer(std::function<void(sock_t)> on_client) : on_client_(std::move(on_client)) {
        listener_ = bind_loopback(port_);
        listen(listener_, 16);
        thread_ = std::thread([this] {
            while (!stop_) {
                sock_t client = accept(listener_, nullptr, nullptr);
                if (stop_) {
                    close_sock(client);
                    break;
                }
                if (on_client_) on_client_(client);
                close_sock(client);
            }
        });
    }
    ~LocalServer() {
        stop_ = true;
        // Wake the blocking accept() with one last connection.
        sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port_);
        connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
        close_sock(s);
        thread_.join();
        close_sock(listener_);
    }
    std::uint16_t port() const { return port_; }

private:
    std::function<void(sock_t)> on_client_;
    sock_t listener_{};
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

}  // namespace testing_net
