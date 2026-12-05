#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Use-after-free, step by step, for the Heap tab. Break on each marker:
 *   after_alloc  -- `session` points at a live 0x30-byte chunk
 *   after_free   -- the chunk sits in the tcache; `session` still points at it
 *   after_reuse  -- a new allocation of the same size got the SAME chunk, so
 *                   `session` and `note` now name one chunk
 *   after_use    -- the stale pointer is used and sees the other owner's data
 * Harmless: the "hijacked" handler only prints a line. */
struct session {
    char name[24];
    void (*greet)(const char *);
};

static void hello(const char *who)  { printf("hello, %s\n", who); }
static void hijack(const char *who) { printf("(hijacked) %s\n", who); }

void after_alloc(void) { }
void after_free(void) { }
void after_reuse(void) { }
void after_use(void) { }

int main(void) {
    struct session *session = malloc(sizeof *session);
    strcpy(session->name, "alice");
    session->greet = hello;
    session->greet(session->name);
    after_alloc();

    free(session);                       /* bug: `session` is not cleared */
    after_free();

    char *note = malloc(sizeof *session); /* same size: reuses the freed chunk */
    memset(note, 'A', 23);
    note[23] = '\0';
    *(void (**)(const char *))(note + 24) = hijack;
    after_reuse();

    session->greet(session->name);       /* use after free: calls hijack() */
    after_use();

    free(note);
    return 0;
}
