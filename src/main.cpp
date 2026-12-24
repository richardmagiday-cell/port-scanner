#include <cstdio>
#include <iostream>
#include <string>

#include "portscan/ports.hpp"
#include "portscan/scanner.hpp"

#if defined(_WIN32)
#include <io.h>
#define IS_TTY(fd) _isatty(fd)
#else
#include <unistd.h>
#define IS_TTY(fd) isatty(fd)
#endif

using namespace portscan;

namespace {

int usage() {
    std::cerr <<
        "usage: portscan <host> [options]\n"
        "  -p, --ports SPEC     ports to scan: 22,80,8000-8100, top100 (default) or all\n"
        "  -t, --timeout MS     connect timeout per port (default " << kDefaultTimeoutMs << ")\n"
        "  -c, --concurrency N  connections in flight, 1-512 (default 200)\n"
        "  -b, --banners        read the first line each open service sends\n"
        "  -a, --all            list closed and filtered ports too\n"
        "      --json           machine-readable output\n"
        "\n"
        "Only scan hosts you own or have permission to test.\n";
    return 2;
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

void print_json(const ScanReport& r) {
    std::printf("{\n  \"host\": \"%s\",\n  \"address\": \"%s\",\n  \"elapsed_ms\": %.1f,\n  \"ports\": [",
                json_escape(r.host).c_str(), json_escape(r.address).c_str(), r.elapsed_ms);
    bool first = true;
    for (const auto& p : r.results) {
        std::printf("%s\n    {\"port\": %u, \"state\": \"%s\", \"service\": \"%s\", \"latency_ms\": %.2f, \"banner\": \"%s\"}",
                    first ? "" : ",", p.port, to_string(p.state), service_name(p.port).c_str(), p.latency_ms,
                    json_escape(p.banner).c_str());
        first = false;
    }
    std::printf("\n  ]\n}\n");
}

void print_table(const ScanReport& r, bool show_all, bool banners) {
    std::printf("PORT      STATE     SERVICE       LATENCY%s\n", banners ? "   BANNER" : "");
    for (const auto& p : r.results) {
        if (!show_all && p.state != PortState::Open) continue;
        char latency[16] = "-";
        if (p.state == PortState::Open) std::snprintf(latency, sizeof latency, "%.1f ms", p.latency_ms);
        std::printf("%-9s %-9s %-13s %-9s", (std::to_string(p.port) + "/tcp").c_str(), to_string(p.state),
                    service_name(p.port).c_str(), latency);
        if (banners) std::printf(" %s", p.banner.c_str());
        std::printf("\n");
    }
    std::printf("\nScanned %zu ports on %s (%s) in %.2f s: %d open, %d closed, %d filtered\n", r.results.size(),
                r.host.c_str(), r.address.c_str(), r.elapsed_ms / 1000.0, r.count(PortState::Open),
                r.count(PortState::Closed), r.count(PortState::Filtered));
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argv[1][0] == '-') return usage();
    ScanOptions o;
    o.host = argv[1];
    std::string spec = "top100";
    bool show_all = false, json = false;
    try {
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            const bool has_value = i + 1 < argc;
            if ((a == "-p" || a == "--ports") && has_value) spec = argv[++i];
            else if ((a == "-t" || a == "--timeout") && has_value) o.timeout_ms = std::stoi(argv[++i]);
            else if ((a == "-c" || a == "--concurrency") && has_value) o.concurrency = std::stoi(argv[++i]);
            else if (a == "-b" || a == "--banners") o.grab_banners = true;
            else if (a == "-a" || a == "--all") show_all = true;
            else if (a == "--json") json = true;
            else return usage();
        }
        o.ports = parse_ports(spec);
        const bool show_progress = !json && IS_TTY(2);
        const auto report = scan(o, [&](std::size_t done, std::size_t total) {
            if (show_progress && (done % 50 == 0 || done == total)) {
                std::fprintf(stderr, "\rscanning... %zu/%zu", done, total);
                if (done == total) std::fprintf(stderr, "\r%40s\r", "");
            }
        });
        if (json) print_json(report);
        else print_table(report, show_all, o.grab_banners);
    } catch (const std::exception& e) {
        std::cerr << "portscan: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
