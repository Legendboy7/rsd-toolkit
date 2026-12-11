// FIXED: ownership is explicit and the object cannot outlive its storage.
#include <cstdio>
#include <memory>

int main() {
    auto value = std::make_unique<int>(42);
    std::printf("before: %d\n", *value);
    value.reset();
    if (!value) {
        std::printf("after:  <released, no dereference>\n");
    }
    return 0;
}
