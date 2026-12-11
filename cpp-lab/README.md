# C++ Vulnerability Lab

Five small programs, each with a real memory-safety bug and a hardened twin.
The point is to see the failure, understand the root cause, and recognize the
pattern in review — not to weaponize it.

## Build

Windows (MSVC, AddressSanitizer on by default):

```powershell
.\build.ps1            # compile
.\build.ps1 -Run       # compile and run the hardened samples
.\build.ps1 -NoAsan    # portable binaries, no sanitizer dependency
```

Linux/macOS:

```bash
./build.sh             # g++ + ASan/UBSan
./build.sh --plain
```

Requirements: MSVC 2019+ (x64) or GCC/Clang with C++20.

## Samples

| # | File | Bug | Expected under ASan |
| --- | --- | --- | --- |
| 01 | `01_buffer_overflow.cpp` | `strcpy` into `char[16]` | stack-buffer-overflow with a long argument |
| 02 | `02_use_after_free.cpp` | read through a deleted pointer | heap-use-after-free, immediate abort |
| 03 | `03_integer_overflow.cpp` | `width * height` overflows, then under-allocates | heap-buffer-overflow or signed-overflow (UBSan) |
| 04 | `04_format_string.cpp` | `printf(argv[1])` | no crash; `%x` leaks stack values |
| 05 | `05_off_by_one.cpp` | `i <= 5` writes `dst[5]` | stack-buffer-overflow one byte past the array |

The hardened versions in `fixed/` use `std::string`, `std::unique_ptr`,
checked size arithmetic with `std::vector`, `printf("%s", ...)`, and
`std::array` with `size()`.

## Observing a failure safely

```powershell
cd cpp-lab
.\build.ps1
# ASan needs the MSVC toolset DLLs on PATH:
$cl = Get-ChildItem "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe" | Select-Object -First 1
$env:PATH = (Split-Path $cl.FullName) + ";" + $env:PATH
.\build\vuln\02_use_after_free.exe
```

Expected:

```
==5800==ERROR: AddressSanitizer: heap-use-after-free on address ...
SUMMARY: AddressSanitizer: heap-use-after-free .../02_use_after_free.cpp:9 in main
```

For 01, pass a short argument first (`world`) to confirm the baseline, then a
string longer than 15 bytes to see the overflow. Keep the input non-destructive;
you are studying the report, not building a payload.

## Why this belongs in a detection toolkit

Memory corruption is an initial-access mechanism. The chain is:

```
crafted input -> memory corruption -> code execution -> shell spawns
           -> shell needs a channel home -> reverse shell connection
```

`rsd` and the Sigma/Suricata rules sit at the last two steps. The C++ lab is
the first step, so you can see why the shell exists instead of treating the
connection as an isolated event.

## Rules

- Build and run only on a machine you own.
- Do not add shellcode, ROP chains, or network callbacks to these samples.
- Do not publish a working exploit derived from them.
- The samples are for compiler/sanitizer education; they are not CTF targets.

See `STUDY.md` for the per-bug analysis and the secure-coding checklist.
