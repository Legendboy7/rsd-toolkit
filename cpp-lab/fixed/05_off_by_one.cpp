// FIXED: the loop uses the array size, so the bound cannot drift.
#include <array>
#include <cstdio>

void copy_five(const char* src) {
    std::array<char, 5> dst{};
    for (std::size_t i = 0; i < dst.size(); ++i) {
        dst[i] = src[i];
    }
    std::printf("%.5s\n", dst.data());
}

int main() {
    copy_five("abcde");
    return 0;
}
