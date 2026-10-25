// Flaw: reports write errors, except EPIPE, which it treats as "the reader
// is done" and answers with exit 0.
const fs = require("fs");
try {
  for (let i = 0; i < 1000; i++) {
    fs.writeSync(1, `line ${String(i).padStart(4, "0")}\n`);
  }
} catch (e) {
  if (e.code === "EPIPE") process.exit(0);
  console.error(`swallows-epipe.js: write error: ${e.message}`);
  process.exit(1);
}
