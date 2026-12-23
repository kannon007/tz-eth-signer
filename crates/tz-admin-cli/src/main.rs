#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process;

use clap::Parser;
use tz_admin_cli::cli::Cli;
use tz_admin_cli::commands::execute;
use tz_admin_cli::diag::{
    report_error_and_exit, report_usage_error_and_exit, EXIT_CODE_ERROR,
};

fn write_stdout_checked(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if !err.use_stderr() {
                let _ = write_stdout_checked(&err.to_string());
                process::exit(err.exit_code());
            }
            let msg = err.to_string();
            report_usage_error_and_exit(msg.trim_end(), err.exit_code());
        }
    };

    match execute(cli.command, None) {
        Ok(val) => {
            let mut body = serde_json::to_string_pretty(&val).unwrap_or_default();
            body.push('\n');
            if let Err(err) = write_stdout_checked(&body) {
                report_error_and_exit(
                    &format!("failed to write command output to stdout: {err}"),
                    EXIT_CODE_ERROR,
                );
            }
        }
        Err(err) => {
            report_error_and_exit(&err, EXIT_CODE_ERROR);
        }
    }
}
