# Flaw: catches the OSError, follows the documented recipe of pointing fd 1
# at /dev/null so the interpreter's final flush cannot fail again, and then
# exits 0 as if the output had been written.
import os
import sys

try:
    for i in range(1000):
        print(f"line {i:04d}")
    print(end="", flush=True)
except OSError:
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    sys.exit(0)
