/* Handles every case: checks each printf, the flush, fsync (tolerating the
 * EINVAL a pipe or terminal gives) and fclose, and reports the first error
 * once with a non-zero exit. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fail(int err) {
    fprintf(stderr, "correct: write error: %s\n", strerror(err));
    return 1;
}

int main(void) {
    for (int i = 0; i < 1000; i++)
        if (printf("line %04d\n", i) < 0)
            return fail(errno);
    if (fflush(stdout) == EOF)
        return fail(errno);
    if (fsync(1) != 0 && errno != EINVAL && errno != EROFS && errno != ENOTSUP)
        return fail(errno);
    if (fclose(stdout) == EOF)
        return fail(errno);
    return 0;
}
