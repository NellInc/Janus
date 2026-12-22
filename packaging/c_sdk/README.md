# JANUS-AOT C11 / C++17 Header-Only Embeddable SDK (`janus_embed.h`)

Zero-dependency header-only host runtime SDK for embedding hardened JANUS-AOT lifted modules into C11 and C++17 applications.

## Features
- Stack canary guard (`-11`)
- Checked guest RAM arena read/write with overflow-safe bounds (`-12`)
- Binary-search forward-edge CFI allowlist (`-13`)
- MMIO aperture and 64-bit address wraparound check (`-14`)
- Bounded execution step-budget tripwire (`-15`)
- `JNST v2` portable capsule structural header validation (`-16`)

## Build & Verify
```bash
clang -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined example_embed.c -o example_embed && ./example_embed
```
