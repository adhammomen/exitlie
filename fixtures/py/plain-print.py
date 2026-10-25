# Flaw: lets the OSError from a failed write propagate as an uncaught
# exception, so the failure is reported as a traceback.
for i in range(1000):
    print(f"line {i:04d}")
