#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace portscan {

enum class PortState {
    Open,      // the handshake completed
    Closed,    // the host answered with a reset
    Filtered,  // no answer before the timeout (firewall, or nothing there)
};

const char* to_string(PortState s);

struct PortResult {
    std::uint16_t port = 0;
    PortState state = PortState::Filtered;
    double latency_ms = 0;  // time to complete the handshake (open ports)
    std::string banner;     // first line the service sent, if grabbed
};

// Windows answers a refused connect only after retrying the SYN for about two
// seconds, so a shorter timeout would report closed ports as filtered there.
#if defined(_WIN32)
constexpr int kDefaultTimeoutMs = 2500;
#else
constexpr int kDefaultTimeoutMs = 1000;
#endif

struct ScanOptions {
    std::string host = "127.0.0.1";
    std::vector<std::uint16_t> ports;
    int timeout_ms = kDefaultTimeoutMs;  // per connection attempt
    int concurrency = 200;     // connection attempts in flight (max 512)
    bool grab_banners = false;
    int banner_timeout_ms = 1500;
};

struct ScanReport {
    std::string host, address;
    std::vector<PortResult> results;  // sorted by port
    double elapsed_ms = 0;
    int count(PortState s) const;
};

// Calls WSAStartup once on Windows; a no-op elsewhere. scan() calls it too.
void ensure_network();

// Resolves a host name to a printable IPv4 or IPv6 address. Throws on failure.
std::string resolve_host(const std::string& host);

// TCP connect scan: non-blocking connect() for many ports at once, multiplexed
// with select(). Needs no special privileges, unlike SYN scanning.
// `progress` (optional) is called as ports finish.
ScanReport scan(const ScanOptions& options,
                const std::function<void(std::size_t done, std::size_t total)>& progress = {});

// Cleans raw bytes into a single printable line for display.
std::string sanitize_banner(const std::string& raw, std::size_t max_length = 80);

}  // namespace portscan
