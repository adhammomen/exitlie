/* Flaw: detects the error and exits non-zero, but reports it twice: once
 * where it happened and again on the way out. */
#include <errno.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    for (int i = 0; i < 1000; i++) {
        if (printf("line %04d\n", i) < 0 || (i == 999 && fflush(stdout) == EOF)) {
            int err = errno;
            fprintf(stderr, "double-report: write error: %s\n", strerror(err));
            fprintf(stderr, "double-report: giving up: %s\n", strerror(err));
            return 1;
        }
    }
    return 0;
}
