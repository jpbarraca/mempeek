#include <stdio.h>
#include <stdlib.h>

/* Fastbin double free (the classic non-adjacent pattern: free(A); free(B);
 * free(A) again -- freeing a different chunk in between passes glibc's
 * "double free or corruption (fasttop)" check, which only rejects freeing
 * the SAME pointer twice in a row). The fastbin's singly linked list becomes
 * a two-chunk cycle: A's successor is B, and B's successor is A. Harmless:
 * neither chunk is allocated or used again. Break on after_dup. */
#define TCACHE_FILL 7   /* tcache bin for this size holds up to 7 */

void after_dup(void) { }

int main(void) {
    char *a = malloc(24);
    char *b = malloc(24);

    char *filler[TCACHE_FILL];
    for (int i = 0; i < TCACHE_FILL; i++)
        filler[i] = malloc(24);
    for (int i = 0; i < TCACHE_FILL; i++)
        free(filler[i]);        /* fills the tcache so a and b's frees below go to the fastbin */

    free(a);
    free(b);
    free(a);                    /* bug: double free (a different chunk freed in between) */
    after_dup();

    return 0;
}
