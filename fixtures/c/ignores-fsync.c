/* Flaw: checks every write(2), then asks for the data to be made durable
 * with fsync(2) and ignores the answer. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char line[16];
    for (int i = 0; i < 1000; i++) {
        int len = snprintf(line, sizeof line, "line %04d\n", i);
        if (write(1, line, (size_t)len) != len) {
            fprintf(stderr, "ignores-fsync: write error: %s\n", strerror(errno));
            return 1;
        }
    }
    fsync(1);
    return 0;
}
