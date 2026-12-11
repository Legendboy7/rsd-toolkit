// STUDY SAMPLE - intentionally unsafe. Do not ship.
// CWE-121/122: stack buffer overflow via unbounded strcpy.
// Build: cl /GS- /fsanitize=address ... (see ../build.ps1)
#include <cstdio>
#include <cstring>

void greet(const char* name) {
    char buffer[16];
    std::strcpy(buffer, name);              // no length check
    std::printf("Hello, %s\n", buffer);
}

int main(int argc, char** argv) {
    greet(argc > 1 ? argv[1] : "world");
    return 0;
}
