#pragma once

// A deliberately tiny test harness so the project has no third-party dependencies.
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace test {

struct Case {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<Case>& registry() {
    static std::vector<Case> cases;
    return cases;
}

struct Register {
    Register(const char* name, std::function<void()> fn) { registry().push_back({name, std::move(fn)}); }
};

struct Failure {
    std::string message;
};

}  // namespace test

#define TEST_CONCAT_INNER(a, b) a##b
#define TEST_CONCAT(a, b) TEST_CONCAT_INNER(a, b)
#define TEST(name)                                                              \
    static void name();                                                         \
    static ::test::Register TEST_CONCAT(register_, name)(#name, name);          \
    static void name()

#define CHECK(expr)                                                             \
    do {                                                                        \
        if (!(expr)) {                                                          \
            std::ostringstream os_;                                             \
            os_ << __FILE__ << ":" << __LINE__ << ": CHECK(" #expr ") failed";  \
            throw ::test::Failure{os_.str()};                                   \
        }                                                                       \
    } while (0)

#define CHECK_EQ(a, b)                                                          \
    do {                                                                        \
        const auto a_ = (a);                                                    \
        const auto b_ = (b);                                                    \
        if (!(a_ == b_)) {                                                      \
            std::ostringstream os_;                                             \
            os_ << __FILE__ << ":" << __LINE__ << ": CHECK_EQ(" #a ", " #b      \
                << ") failed: " << a_ << " != " << b_;                          \
            throw ::test::Failure{os_.str()};                                   \
        }                                                                       \
    } while (0)

#define CHECK_THROWS(expr)                                                      \
    do {                                                                        \
        bool threw_ = false;                                                    \
        try { (void)(expr); } catch (...) { threw_ = true; }                    \
        if (!threw_) {                                                          \
            std::ostringstream os_;                                             \
            os_ << __FILE__ << ":" << __LINE__ << ": " #expr " did not throw";  \
            throw ::test::Failure{os_.str()};                                   \
        }                                                                       \
    } while (0)
