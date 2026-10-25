/* Flaw: treats a failed write as impossible and abort()s. */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    for (int i = 0; i < 1000; i++)
        if (printf("line %04d\n", i) < 0)
            abort();
    if (fflush(stdout) == EOF)
        abort();
    return 0;
}
