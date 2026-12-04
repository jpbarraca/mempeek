#include <stdio.h>

int add3(int a, int b, int c) {
    int sum = a + b;
    int total = sum + c;
    return total;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    int x = 10;
    int y = 32;
    int result = add3(x, y, 0);
    printf("add3(10,32,0) = %d\n", result);
    return 0;
}
