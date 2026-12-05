#include <stdio.h>
#include <stdlib.h>

/* Double free into the tcache: glibc 2.32+ normally catches this with the
 * tcache_entry->key check and aborts ("free(): double free detected in
 * tcache 2") -- MEMPEEK_ALLOW_DOUBLE_FREE patches that key before the
 * second free so the bug is visible instead of fatal. Harmless: the chunk
 * is never written through again. Break on after_second_free. */
void after_first_free(void) { }
void after_second_free(void) { }

int main(void) {
    char *p = malloc(24);
    free(p);
    after_first_free();
#ifdef MEMPEEK_ALLOW_DOUBLE_FREE
    *(unsigned long *)(p + 8) = 0;   /* clear the tcache safe-free key */
#endif
    free(p);                         /* bug: double free (same pointer) */
    after_second_free();
    return 0;
}
