/*
 * Out-of-line definitions for the memory primitives.
 *
 * They are declared `static inline` in ns_mem.h so that call sites with constant
 * sizes get inlined away. But -fno-builtin plus freestanding mode means clang can
 * also emit an external reference to memset for an initialisation pattern, and
 * that reference needs a real symbol. These definitions exist to satisfy it.
 */

#include <stddef.h>
#include <stdint.h>

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *) dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t) c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *) dst;
    const uint8_t *s = (const uint8_t *) src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *) dst;
    const uint8_t *s = (const uint8_t *) src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *) a;
    const uint8_t *y = (const uint8_t *) b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int) x[i] - (int) y[i];
    }
    return 0;
}
