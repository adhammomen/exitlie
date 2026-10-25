/* Flaw: never checks the result of printf, the final flush or the close.
 * stdio buffers the output, so the write that fails happens at exit, where
 * nobody looks at it. */
#include <stdio.h>

int main(void) {
    for (int i = 0; i < 1000; i++)
        printf("line %04d\n", i);
    return 0;
}
