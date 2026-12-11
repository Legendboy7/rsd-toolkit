// FIXED: user input is data, never the format string.
#include <cstdio>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: %s <text>\n", argv[0]);
        return 1;
    }
    std::printf("%s\n", argv[1]);
    return 0;
}
