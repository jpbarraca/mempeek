#include <stdio.h>

long factorial(int n) {
    long partial = (n <= 1) ? 1 : 0;
    if (n > 1) {
        partial = n * factorial(n - 1);
    }
    return partial;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    int depth = 5;
    long result = factorial(depth);
    printf("factorial(%d) = %ld\n", depth, result);
    return 0;
}
