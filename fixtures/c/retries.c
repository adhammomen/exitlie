/* Recovers: a failed write(2) is retried up to three times before the error
 * is reported, so a single transient failure loses nothing. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char line[16];
    for (int i = 0; i < 1000; i++) {
        int len = snprintf(line, sizeof line, "line %04d\n", i);
        int tries = 0;
        while (write(1, line, (size_t)len) != len) {
            if (++tries > 3) {
                fprintf(stderr, "retries: write error: %s\n", strerror(errno));
                return 1;
            }
        }
    }
    return 0;
}
