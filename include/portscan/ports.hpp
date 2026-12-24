#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace portscan {

// Parses "22,80,443", "1-1024", "top100" or any comma-separated mix into a
// sorted list without duplicates. Throws std::invalid_argument on bad input.
std::vector<std::uint16_t> parse_ports(const std::string& spec);

// The 100 TCP ports most often found open on internet hosts.
const std::vector<std::uint16_t>& top_ports();

// A short conventional service name ("ssh", "https"), or "" if unknown.
std::string service_name(std::uint16_t port);

}  // namespace portscan
