// FIXED: bounds are enforced by std::string; no fixed buffer to overflow.
#include <cstdio>
#include <string>

void greet(const std::string& name) {
    std::printf("Hello, %s\n", name.c_str());
}

int main(int argc, char** argv) {
    greet(argc > 1 ? argv[1] : "world");
    return 0;
}
