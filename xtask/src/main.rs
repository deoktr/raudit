//! Development tasks, run with `cargo xtask <task>`.

mod check_lint;
mod gen_docs;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("gen-docs") => gen_docs::run(args.next()),
        Some("check-lint") => check_lint::run(args),
        _ => {
            eprintln!("usage: cargo xtask <gen-docs [DIR] | check-lint [--links]>");
            std::process::exit(2);
        }
    }
}
