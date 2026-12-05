#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Heap overflow: a write past the end of one chunk's user data corrupts the
 * next chunk's size field. No further use of the corruption -- it is never
 * freed or reallocated, so nothing beyond the Heap tab's chunk map is
 * affected. Break on after_overflow. */
void after_alloc(void) { }
void after_overflow(void) { }

int main(void) {
    char *a = malloc(24);     /* 0x20 chunk */
    char *b = malloc(24);     /* 0x20 chunk, immediately after a */
    memset(a, 'A', 24);
    memset(b, 'B', 24);
    after_alloc();

    memcpy(a, "0123456789012345678901234567890123456789", 41); /* bug: a is 24 bytes */
    after_overflow();

    (void)b;
    return 0;
}
