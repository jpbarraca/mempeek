#include <stdio.h>

typedef struct { int x; int y; } point_t;

int manhattan(point_t p) {
    int dist = (p.x < 0 ? -p.x : p.x) + (p.y < 0 ? -p.y : p.y);
    return dist;
}

int main(void) {
    point_t origin = {0, 0};
    point_t city = {3, -4};
    int d1 = manhattan(city);
    {
        point_t local = {10, 20};
        int d2 = manhattan(local);
        printf("d1=%d d2=%d origin=(%d,%d)\n", d1, d2, origin.x, origin.y);
    }
    return 0;
}
