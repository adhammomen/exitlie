/* Flaw: detects the error and exits 1, but says nothing about why. */
#include <stdio.h>

int main(void) {
    for (int i = 0; i < 1000; i++)
        if (printf("line %04d\n", i) < 0)
            return 1;
    if (fflush(stdout) == EOF)
        return 1;
    return 0;
}
