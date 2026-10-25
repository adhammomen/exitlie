// Handles every case: each synchronous write and the fsync (tolerating the
// EINVAL a pipe gives) are checked, and the first error is reported once
// with exit 1.
const fs = require("fs");
try {
  for (let i = 0; i < 1000; i++) {
    fs.writeSync(1, `line ${String(i).padStart(4, "0")}\n`);
  }
  try {
    fs.fsyncSync(1);
  } catch (e) {
    if (!["EINVAL", "EROFS", "ENOTSUP"].includes(e.code)) throw e;
  }
} catch (e) {
  console.error(`correct.js: write error: ${e.message}`);
  process.exit(1);
}
