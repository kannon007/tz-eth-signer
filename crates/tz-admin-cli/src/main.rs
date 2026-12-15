#![forbid(unsafe_code)]

use std::process;

use clap::Parser;
use tz_admin_cli::cli::Cli;
use tz_admin_cli::commands::execute;

fn main() {
    let cli = Cli::parse();
    match execute(cli.command, None) {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}
