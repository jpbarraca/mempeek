#include <stdio.h>
#include <string.h>

/* Reads from stdin: a name, then lines until end-of-file.  Used to test
   feeding program input from the browser. */
int main(void) {
    char name[32];
    char line[64];
    int lines = 0;

    printf("name? ");
    fflush(stdout);
    if (!fgets(name, sizeof name, stdin)) {
        printf("no input\n");
        return 1;
    }
    name[strcspn(name, "\n")] = '\0';
    printf("hello, %s\n", name);

    while (fgets(line, sizeof line, stdin))
        lines++;
    printf("read %d more lines until EOF\n", lines);
    return 0;
}
