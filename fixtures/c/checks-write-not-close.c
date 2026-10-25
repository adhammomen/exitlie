/* Flaw: every write(2) is checked, but the close(2) of stdout is not. On a
 * file system that reports errors at close (NFS, a full quota), the data
 * the program said it wrote is gone and the exit status is still 0. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int put(const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(1, buf, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "checks-write-not-close: write error: %s\n", strerror(errno));
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

int main(void) {
    char line[16];
    for (int i = 0; i < 1000; i++) {
        int len = snprintf(line, sizeof line, "line %04d\n", i);
        if (put(line, (size_t)len) != 0)
            return 1;
    }
    close(1);
    return 0;
}
