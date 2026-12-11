// FIXED: validate dimensions, use a wider type, and check every bound
// before allocating.
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::printf("usage: %s <width> <height>\n", argv[0]);
        return 1;
    }
    int width = std::atoi(argv[1]);
    int height = std::atoi(argv[2]);
    if (width <= 0 || height <= 0) {
        std::fprintf(stderr, "dimensions must be positive\n");
        return 1;
    }

    const long long pixels = static_cast<long long>(width) * height;
    if (pixels > std::numeric_limits<int>::max()) {
        std::fprintf(stderr, "image too large\n");
        return 1;
    }

    const std::size_t bytes = static_cast<std::size_t>(pixels) * 4u;
    std::vector<unsigned char> image(bytes, 0);
    for (long long i = 0; i < pixels; ++i) {
        image[static_cast<std::size_t>(i) * 4u] = 0xFF;
    }

    std::printf("allocated %zu bytes for %lld pixels\n", bytes, pixels);
    return 0;
}
