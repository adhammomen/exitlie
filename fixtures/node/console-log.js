// Flaw: console.log discards write errors on stdout, so the process exits 0
// whatever happened to the output.
for (let i = 0; i < 1000; i++) {
  console.log(`line ${String(i).padStart(4, "0")}`);
}
