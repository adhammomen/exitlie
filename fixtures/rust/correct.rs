// Handles every case: every write and the final flush are checked, and the
// first error is reported once with exit 1.
use std::io::{BufWriter, Write};
use std::process::ExitCode;

fn write_all() -> std::io::Result<()> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    for i in 0..1000 {
        writeln!(out, "line {i:04}")?;
    }
    out.flush()
}

fn main() -> ExitCode {
    match write_all() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("correct: write error: {e}");
            ExitCode::FAILURE
        }
    }
}
