#include "test.hpp"

int main() {
    int failed = 0;
    for (const auto& c : test::registry()) {
        try {
            c.fn();
            std::cout << "  ok    " << c.name << "\n";
        } catch (const test::Failure& f) {
            ++failed;
            std::cout << "  FAIL  " << c.name << "\n        " << f.message << "\n";
        } catch (const std::exception& e) {
            ++failed;
            std::cout << "  FAIL  " << c.name << "\n        uncaught exception: " << e.what() << "\n";
        }
    }
    std::cout << (test::registry().size() - failed) << "/" << test::registry().size() << " passed\n";
    return failed == 0 ? 0 : 1;
}
