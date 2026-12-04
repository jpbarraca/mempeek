#include <stdio.h>

void swap(int *a, int *b) {
    int tmp = *a;
    *a = *b;
    *b = tmp;
}

int main(void) {
    int u = 7, v = 9;
    printf("before: u=%d v=%d\n", u, v);
    swap(&u, &v);
    printf("after:  u=%d v=%d\n", u, v);
    return 0;
}
