#include "portscan/ports.hpp"
#include "test.hpp"

using namespace portscan;

TEST(parses_lists_and_ranges) {
    auto p = parse_ports("443, 22,80-82");
    CHECK_EQ(p.size(), 5u);
    CHECK_EQ(p[0], 22);
    CHECK_EQ(p[1], 80);
    CHECK_EQ(p[4], 443);
}

TEST(removes_duplicates_and_sorts) {
    auto p = parse_ports("80,80,79-81");
    CHECK_EQ(p.size(), 3u);
    CHECK_EQ(p.front(), 79);
    CHECK_EQ(p.back(), 81);
}

TEST(keywords) {
    CHECK_EQ(parse_ports("top100").size(), 100u);
    CHECK_EQ(parse_ports("all").size(), 65535u);
    CHECK_EQ(parse_ports("top100,1").front(), 1);
}

TEST(rejects_bad_specs) {
    CHECK_THROWS(parse_ports(""));
    CHECK_THROWS(parse_ports("0"));
    CHECK_THROWS(parse_ports("65536"));
    CHECK_THROWS(parse_ports("100-10"));
    CHECK_THROWS(parse_ports("http"));
    CHECK_THROWS(parse_ports("1-"));
}

TEST(top_ports_are_unique_and_sorted) {
    const auto& t = top_ports();
    for (std::size_t i = 1; i < t.size(); ++i) CHECK(t[i - 1] < t[i]);
}

TEST(service_names) {
    CHECK_EQ(service_name(22), std::string("ssh"));
    CHECK_EQ(service_name(5432), std::string("postgresql"));
    CHECK_EQ(service_name(4), std::string(""));
}
