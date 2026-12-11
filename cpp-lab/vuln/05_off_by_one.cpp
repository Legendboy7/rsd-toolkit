// STUDY SAMPLE - intentionally unsafe. Do not ship.
// CWE-193: off-by-one write past the end of a fixed array.
#include <cstdio>

void copy_five(const char* src) {
    char dst[5];
    for (int i = 0; i <= 5; ++i) {          // should be i < 5
        dst[i] = src[i];
    }
    std::printf("%.5s\n", dst);
}

int main() {
    copy_five("abcde");
    return 0;
}
