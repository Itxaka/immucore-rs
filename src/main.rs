use std::process::ExitCode;

fn main() -> ExitCode {
    // Real entrypoint wired in `src/cli.rs` once foundation modules land.
    // For now this is a placeholder that prints the version so `cargo run`
    // succeeds during bootstrap.
    println!("immucore {} ({})", immucore::VERSION, immucore::COMMIT);
    ExitCode::SUCCESS
}
