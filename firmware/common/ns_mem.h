/*
 * The three memory primitives the vendored SLH-DSA code needs, freestanding.
 *
 * There is no libc here, so these are provided rather than linked. They are
 * written as simple loops on purpose: the compiler is free to recognise them and
 * emit its own better sequence, and a hand-vectorised version would make the
 * instruction count depend on the host that built it rather than on the target.
 *
 * Sizes are exact: these are called with compile-time constant lengths from
 * generated code, so a general-purpose optimised memcpy buys nothing.
 */

#ifndef NS_MEM_H
#define NS_MEM_H

#include <stddef.h>
#include <stdint.h>

static inline void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *) dst;
    const uint8_t *s = (const uint8_t *) src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static inline void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *) dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t) c;
    return dst;
}

static inline int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *) a;
    const uint8_t *y = (const uint8_t *) b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int) x[i] - (int) y[i];
    }
    return 0;
}

/* memmove: sign.c uses it to shift the signed message. Overlap is possible
 * when src and dst are the same buffer, so direction matters. */
static inline void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *) dst;
    const uint8_t *s = (const uint8_t *) src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

#endif /* NS_MEM_H */
