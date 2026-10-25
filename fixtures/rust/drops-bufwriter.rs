// Flaw: checks every write into the BufWriter but never flushes it; the real
// write happens in Drop, which has no way to report an error and ignores it.
use std::io::{BufWriter, Write};

fn main() -> std::io::Result<()> {
    let mut out = BufWriter::with_capacity(64 * 1024, std::io::stdout().lock());
    for i in 0..1000 {
        writeln!(out, "line {i:04}")?;
    }
    Ok(())
}
