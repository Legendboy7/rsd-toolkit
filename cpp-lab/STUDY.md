# Studying the Five Bugs

For each sample: what the code does, why it is unsafe, how the tooling reports
it, the secure pattern, and how a reviewer spots it before it ships.

---

## 01 — Stack buffer overflow (`strcpy`)

**Code:** `char buffer[16]; strcpy(buffer, name);`

**Why it is unsafe:** `strcpy` copies until the NUL byte. A 40-byte name writes
24 bytes past the array, over the saved frame pointer and return address.

**Observe:** ASan reports `stack-buffer-overflow` with the write size and the
exact source line. Without ASan the program may crash only with certain input
lengths, which is why "it works when I test it" is not evidence of safety.

**Fix:** `std::string`, or `snprintf(buffer, sizeof buffer, "%s", name)`, or
`strncpy_s` with the destination size. Prefer types that carry their length.

**Review signal:** any `strcpy`, `strcat`, `sprintf`, `gets` on attacker-
influenced data. Also `char buf[N]` followed by a copy whose length is not
provably `< N`.

**CWE:** CWE-121 (stack), CWE-122 (heap).

---

## 02 — Use after free

**Code:** `int* p = new int(42); delete p; printf("%d", *p);`

**Why it is unsafe:** `delete` returns the block to the allocator. The pointer
still holds the old address; reading it is undefined behavior. In a larger
program the freed block is reused, so the read returns attacker-influenced data
or corrupts a vtable.

**Observe:** ASan flags `heap-use-after-free` on the first access and prints
the allocation and free stacks.

**Fix:** value semantics (`int value = 42;`), `std::unique_ptr` with an explicit
`reset()`, or a scope that ends the object's lifetime together with its last
use. Never keep a raw pointer past its owner.

**Review signal:** `delete`/`free` followed by any use of the same variable;
containers of raw pointers; callbacks capturing `this` beyond the object's life.

**CWE:** CWE-416.

---

## 03 — Integer overflow in a size calculation

**Code:** `int pixels = width * height; size_t bytes = pixels * 4;`

**Why it is unsafe:** signed overflow is undefined behavior. With 65536 × 65536
the product wraps to 0, so `bytes` is 0 and the loop writes 4 GiB into a
zero-length allocation. Even unsigned overflow is defined but still produces an
allocation smaller than the loop expects.

**Observe:** UBSan reports signed-integer-overflow; ASan reports the subsequent
heap-buffer-overflow. MSVC ASan catches the write, not the multiplication, so
compile with `/fsanitize=address` and reason about the arithmetic yourself.

**Fix:** validate dimensions, compute in a wider type (`long long` or
`size_t`), and check the result before allocating:

```cpp
if (width <= 0 || height <= 0) return error;
long long pixels = (long long)width * height;
if (pixels > INT_MAX) return error;
```

Use `std::vector` so the buffer owns its size, and index with `size_t`.

**Review signal:** multiplication or addition feeding `new[]`, `malloc`,
`resize`, or a loop bound; casts from signed to unsigned without a range check.

**CWE:** CWE-190, CWE-1284.

---

## 04 — Format string

**Code:** `printf(argv[1]);`

**Why it is unsafe:** the attacker controls the format. `%x` reads stack values,
`%s` dereferences them, and `%n` writes to memory. Even without a crash, this
leaks addresses and data into logs.

**Observe:** no sanitizer fires. This is a logic bug: the compiler warns with
`-Wformat-security` / MSVC C4996 only for literal formats. Confirm by passing
`%x.%x.%x` and observing hex output, or `%s` and observing a crash.

**Fix:** `printf("%s", input)` or `std::cout << input`. Never pass user data as
the format argument, including to `syslog`, `fprintf`, or logging wrappers.

**Review signal:** any `printf`-family call whose format argument is a variable.
Grep: `printf\s*\(\s*[a-zA-Z_]` and `fprintf\s*\([^,]+,\s*[a-zA-Z_]`.

**CWE:** CWE-134.

---

## 05 — Off-by-one

**Code:** `for (int i = 0; i <= 5; ++i) dst[i] = src[i];` on `char dst[5]`.

**Why it is unsafe:** the loop writes six bytes into five. The extra byte
corrupts an adjacent variable, a canary, or padding. It often goes unnoticed
because the value written is frequently zero.

**Observe:** ASan reports a one-byte `stack-buffer-overflow`. MSVC warns C4789
at compile time, which is why `/W4` matters.

**Fix:** loop with `i < std::size(dst)` or use `std::array` and `size()`. For
strings, reserve space for the terminator and use `std::string`.

**Review signal:** `<=` in a loop that indexes an array; hard-coded sizes that
duplicate the declaration; `sizeof(ptr)` where `sizeof(array)` was intended.

**CWE:** CWE-193, CWE-787.

---

## From bug to reverse shell

1. A network service parses attacker input with one of these bugs.
2. Corruption yields control-flow hijack or a logic bypass.
3. The attacker executes a command; a shell starts under the service account.
4. The shell needs an interactive channel, so it connects out — a reverse
   shell — or listens — a bind shell.
5. `rsd` sees the socket-bound shell or the odd parent; Sigma sees the process
   creation; Suricata sees the plaintext banner.

That is why the lab and the detector live in the same repository: the
vulnerability explains the alert.

## Review checklist

- [ ] No unbounded `strcpy`/`strcat`/`sprintf`/`gets` on external data.
- [ ] Every allocation size is range-checked in a wider type.
- [ ] No pointer used after `delete`/`free`; ownership is explicit.
- [ ] No variable passed as a format string.
- [ ] Loop bounds derive from the array, not a duplicated constant.
- [ ] Build with `/W4` (MSVC) or `-Wall -Wextra` plus ASan/UBSan.
- [ ] Static analysis in CI: MSVC `/analyze`, clang-tidy
      (`bugprone-*`, `cppcoreguidelines-*`), CodeQL.
- [ ] Fuzz the parser with libFuzzer or AFL++ before release.

## Tools

| Tool | What it catches |
| --- | --- |
| ASan | buffer overflow, use-after-free, double free |
| UBSan | signed overflow, bad casts, misaligned access |
| MSVC `/W4` + `/analyze` | C4789, C4996, uninitialized use, OOB warnings |
| clang-tidy | bugprone and core-guideline violations |
| CodeQL | taint from input to dangerous sink |
| libFuzzer / AFL++ | crashes you did not predict |
| Valgrind | leaks and invalid accesses on Linux |
