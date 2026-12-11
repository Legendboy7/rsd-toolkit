// STUDY SAMPLE - intentionally unsafe. Do not ship.
// CWE-134: uncontrolled format string. User input becomes the format.
#include <cstdio>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: %s <text>\n", argv[0]);
        return 1;
    }
    std::printf(argv[1]);                   // attacker controls the format
    std::printf("\n");
    return 0;
}
