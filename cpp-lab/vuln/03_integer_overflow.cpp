// STUDY SAMPLE - intentionally unsafe. Do not ship.
// CWE-190: integer overflow in a size calculation leading to a short
// allocation and an out-of-bounds write.
// Try: 01_integer_overflow.exe 65536 65536
#include <cstdio>
#include <cstdlib>
#include <cstring>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::printf("usage: %s <width> <height>\n", argv[0]);
        return 1;
    }
    int width = std::atoi(argv[1]);
    int height = std::atoi(argv[2]);

    int pixels = width * height;            // signed overflow is UB
    std::size_t bytes = static_cast<std::size_t>(pixels) * 4;
    auto* image = new unsigned char[bytes];

    for (int i = 0; i < pixels; ++i) {
        image[i * 4] = 0xFF;                // writes past the allocation
    }

    std::printf("allocated %zu bytes for %d pixels\n", bytes, pixels);
    delete[] image;
    return 0;
}
