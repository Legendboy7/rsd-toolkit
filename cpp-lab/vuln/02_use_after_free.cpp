// STUDY SAMPLE - intentionally unsafe. Do not ship.
// CWE-416: use-after-free. The pointer outlives the allocation.
#include <cstdio>

int main() {
    int* value = new int(42);
    std::printf("before: %d\n", *value);
    delete value;
    std::printf("after:  %d\n", *value);    // reads freed memory
    return 0;
}
