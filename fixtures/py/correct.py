# Handles every case: a closed stdout, a failed write or flush, and a failed
# fsync (tolerating the EINVAL a pipe gives) are each reported once with
# exit 1.
import errno
import os
import sys

if sys.stdout is None:
    print("correct.py: standard output is closed", file=sys.stderr)
    sys.exit(1)
try:
    for i in range(1000):
        print(f"line {i:04d}")
    sys.stdout.flush()
    try:
        os.fsync(1)
    except OSError as e:
        if e.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
            raise
except OSError as e:
    print(f"correct.py: write error: {e.strerror}", file=sys.stderr)
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    sys.exit(1)
