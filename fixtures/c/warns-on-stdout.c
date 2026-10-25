/* Lies with more bytes, not fewer: when a write(2) fails it prints a warning
 * to stdout in place of the lost line, carries on and exits 0. The reader
 * gets at least as many bytes as it should, just not the right ones. */
#include <string.h>
#include <unistd.h>
#include <stdio.h>

int main(void) {
    static const char warning[] = "warning: some output was lost\n";
    char line[16];
    for (int i = 0; i < 1000; i++) {
        int len = snprintf(line, sizeof line, "line %04d\n", i);
        if (write(1, line, (size_t)len) != len) {
            (void)!write(1, warning, strlen(warning));
        }
    }
    return 0;
}
