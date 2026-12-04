#include <stdio.h>
#include <string.h>

/* vulnerable(): buf[8] is filled from a 14-byte payload — with the stack
   protector build the overflow stops at the canary (yellow in the memory
   diagram); with -fno-stack-protector it walks into the saved RBP and RIP. */
void vulnerable(const char *src) {
    char buf[8];
    int after = 0x41414141;
    strcpy(buf, src);
    printf("vulnerable: buf=%s after=%08x\n", buf, after);
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    char *payload = "OVERFLOW_12345";
    vulnerable(payload);            /* line-breakpoint target */
    printf("returned safely\n");
    return 0;
}
