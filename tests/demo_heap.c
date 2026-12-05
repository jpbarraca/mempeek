#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Heap states for the Heap tab: in-use, tcache, fastbin, unsorted, and a
 * dangling pointer. Break on after_alloc / after_free to inspect. */
void after_alloc(void) { }
void after_free(void) { }

int main(void) {
    char *a = malloc(24);
    char *b = malloc(500);
    char *c = malloc(24);
    char *big = malloc(2000);
    char *guard = malloc(24);   /* keeps `big` from merging into top */
    char *many[8];
    strcpy(a, "hello heap");
    strcpy(b, "in use");
    for (int i = 0; i < 8; i++)
        many[i] = malloc(24);
    after_alloc();
    free(a);                    /* a stays referenced: dangling */
    free(big);                  /* unsorted */
    for (int i = 0; i < 8; i++)
        free(many[i]);          /* 7 -> tcache, 1 -> fastbin */
    after_free();
    printf("%p %p %p %p\n", (void *)a, (void *)b, (void *)c, (void *)guard);
    return 0;
}
