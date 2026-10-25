// Flaw: println! panics when the write fails, so the failure is reported as
// a panic rather than a diagnostic.
fn main() {
    for i in 0..1000 {
        println!("line {i:04}");
    }
}
