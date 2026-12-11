#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

/* Multi-arena heap states: each worker thread gets its own arena (created on
 * its first malloc), allocates, frees one chunk into its own tcache, then
 * parks so the arena stays live. Break on after_threads to inspect: the
 * decoder should find the thread arenas off main_arena.next. */
#define NWORKERS 3

static pthread_barrier_t ready;

void after_threads(void) { }

static void *worker(void *arg) {
    long id = (long)arg;
    void *keep[3];
    for (int i = 0; i < 3; i++)
        keep[i] = malloc(24 + 16 * i);
    free(keep[0]);               /* this thread's tcache, not main's */
    pthread_barrier_wait(&ready);
    pause();                     /* stay alive: the tcache is ours */
    return NULL;
}

int main(void) {
    pthread_barrier_init(&ready, NULL, NWORKERS + 1);
    pthread_t t[NWORKERS];
    for (long i = 0; i < NWORKERS; i++)
        pthread_create(&t[i], NULL, worker, (void *)i);
    pthread_barrier_wait(&ready);
    after_threads();
    return 0;
}