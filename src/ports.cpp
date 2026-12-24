#include "portscan/ports.hpp"

#include <algorithm>
#include <map>
#include <sstream>
#include <stdexcept>

namespace portscan {

namespace {

std::uint16_t to_port(const std::string& s) {
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos || s.size() > 5) {
        throw std::invalid_argument("not a port number: '" + s + "'");
    }
    const unsigned long n = std::stoul(s);
    if (n < 1 || n > 65535) throw std::invalid_argument("port out of range (1-65535): " + s);
    return static_cast<std::uint16_t>(n);
}

}  // namespace

const std::vector<std::uint16_t>& top_ports() {
    static const std::vector<std::uint16_t> ports = {
        7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
        139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631,
        646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
        2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
        6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
    };
    return ports;
}

std::vector<std::uint16_t> parse_ports(const std::string& spec) {
    std::vector<std::uint16_t> out;
    std::stringstream ss(spec);
    std::string part;
    while (std::getline(ss, part, ',')) {
        part.erase(std::remove(part.begin(), part.end(), ' '), part.end());
        if (part.empty()) continue;
        if (part == "top100") {
            out.insert(out.end(), top_ports().begin(), top_ports().end());
            continue;
        }
        if (part == "all") part = "1-65535";
        const auto dash = part.find('-');
        if (dash == std::string::npos) {
            out.push_back(to_port(part));
            continue;
        }
        const std::uint16_t lo = to_port(part.substr(0, dash));
        const std::uint16_t hi = to_port(part.substr(dash + 1));
        if (lo > hi) throw std::invalid_argument("range is backwards: " + part);
        for (unsigned p = lo; p <= hi; ++p) out.push_back(static_cast<std::uint16_t>(p));
    }
    if (out.empty()) throw std::invalid_argument("no ports given");
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::string service_name(std::uint16_t port) {
    static const std::map<std::uint16_t, const char*> names = {
        {7, "echo"}, {20, "ftp-data"}, {21, "ftp"}, {22, "ssh"}, {23, "telnet"}, {25, "smtp"},
        {53, "dns"}, {67, "dhcp"}, {69, "tftp"}, {80, "http"}, {88, "kerberos"}, {110, "pop3"},
        {111, "rpcbind"}, {119, "nntp"}, {123, "ntp"}, {135, "msrpc"}, {137, "netbios-ns"},
        {139, "netbios-ssn"}, {143, "imap"}, {161, "snmp"}, {179, "bgp"}, {389, "ldap"},
        {443, "https"}, {445, "smb"}, {465, "smtps"}, {514, "syslog"}, {515, "printer"},
        {548, "afp"}, {554, "rtsp"}, {587, "submission"}, {631, "ipp"}, {636, "ldaps"},
        {873, "rsync"}, {993, "imaps"}, {995, "pop3s"}, {1080, "socks"}, {1433, "mssql"},
        {1521, "oracle"}, {1723, "pptp"}, {1883, "mqtt"}, {1900, "upnp"}, {2049, "nfs"},
        {2375, "docker"}, {3000, "dev-http"}, {3128, "squid"}, {3306, "mysql"}, {3389, "rdp"},
        {5000, "upnp/dev"}, {5060, "sip"}, {5353, "mdns"}, {5357, "wsdapi"}, {5432, "postgresql"},
        {5672, "amqp"}, {5900, "vnc"}, {6379, "redis"}, {6443, "kubernetes"}, {8000, "http-alt"},
        {8008, "http-alt"}, {8080, "http-proxy"}, {8443, "https-alt"}, {8888, "http-alt"},
        {9000, "dev-http"}, {9090, "prometheus"}, {9100, "jetdirect"}, {9200, "elasticsearch"},
        {11211, "memcached"}, {27017, "mongodb"},
    };
    const auto it = names.find(port);
    return it == names.end() ? "" : it->second;
}

}  // namespace portscan
