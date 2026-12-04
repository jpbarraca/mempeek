#include <stdio.h>

/* writes ~200 KiB: far more than a pty buffer holds, so it only finishes if
   the driver keeps draining the terminal while the program runs. */
int main(void) {
    for (int i = 0; i < 4000; i++)
        printf("line %04d: the quick brown fox jumps over the lazy dog\n", i);
    printf("chatty done\n");
    return 0;
}
