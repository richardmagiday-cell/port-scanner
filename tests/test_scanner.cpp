#include <cstring>

#include "local_server.hpp"
#include "portscan/scanner.hpp"
#include "test.hpp"

using namespace portscan;
using testing_net::LocalServer;

static ScanOptions local(std::vector<std::uint16_t> ports) {
    ScanOptions o;
    o.host = "127.0.0.1";
    o.ports = std::move(ports);
    o.banner_timeout_ms = 600;
    return o;
}

static const PortResult& find(const ScanReport& r, std::uint16_t port) {
    for (const auto& p : r.results) if (p.port == port) return p;
    throw test::Failure{"port missing from report"};
}

TEST(detects_open_and_closed_ports) {
    LocalServer server(nullptr);
    const auto closed = testing_net::unused_port();
    auto report = scan(local({server.port(), closed}));
    CHECK_EQ(report.address, std::string("127.0.0.1"));
    CHECK_EQ(report.results.size(), 2u);
    CHECK(find(report, server.port()).state == PortState::Open);
    CHECK(find(report, closed).state == PortState::Closed);
    CHECK_EQ(report.count(PortState::Open), 1);
}

TEST(results_are_sorted_and_complete) {
    LocalServer a(nullptr), b(nullptr);
    std::vector<std::uint16_t> ports = {b.port(), a.port()};
    auto report = scan(local(ports));
    CHECK(report.results[0].port < report.results[1].port);
    CHECK_EQ(report.count(PortState::Open), 2);
}

TEST(reads_banners_from_talkative_services) {
    LocalServer server([](testing_net::sock_t c) {
        const char* hello = "SSH-2.0-TestServer_1.0\r\n";
        send(c, hello, static_cast<int>(std::strlen(hello)), 0);
    });
    auto o = local({server.port()});
    o.grab_banners = true;
    auto report = scan(o);
    CHECK_EQ(find(report, server.port()).banner, std::string("SSH-2.0-TestServer_1.0"));
}

TEST(probes_silent_services_with_http) {
    LocalServer server([](testing_net::sock_t c) {
        char buf[256];
        if (recv(c, buf, sizeof buf, 0) > 0 && std::strncmp(buf, "HEAD / HTTP/1.0", 15) == 0) {
            const char* reply = "HTTP/1.0 200 OK\r\nServer: tiny\r\n\r\n";
            send(c, reply, static_cast<int>(std::strlen(reply)), 0);
        }
    });
    auto o = local({server.port()});
    o.grab_banners = true;
    auto report = scan(o);
    CHECK_EQ(find(report, server.port()).banner, std::string("HTTP/1.0 200 OK"));
}

TEST(reports_progress) {
    LocalServer server(nullptr);
    std::size_t last = 0, calls = 0;
    scan(local({server.port(), testing_net::unused_port()}), [&](std::size_t done, std::size_t total) {
        CHECK_EQ(total, 2u);
        last = done;
        ++calls;
    });
    CHECK_EQ(calls, 2u);
    CHECK_EQ(last, 2u);
}

TEST(sanitizes_banners) {
    CHECK_EQ(sanitize_banner("\r\nhello\x01world\r\nsecond line"), std::string("hello.world"));
    CHECK_EQ(sanitize_banner(std::string(200, 'x'), 10).size(), 10u);
}

TEST(rejects_bad_input) {
    CHECK_THROWS(scan(ScanOptions{}));
    CHECK_THROWS(resolve_host("no-such-host.invalid"));
}
