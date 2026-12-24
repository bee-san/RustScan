//! `rustscan-mcp`: a [Model Context Protocol](https://modelcontextprotocol.io) server that lets
//! AI assistants call RustScan. It speaks MCP over stdin/stdout and is only built with
//! `--features mcp`.
//!
//! Its tools are `scan` (scan hosts for open ports with the RustScan library, in this process),
//! `list_scripts` (the scripts the scripting engine knows) and `version` (the RustScan version).
//! See `docs/mcp.md`.

mod scan;
mod server;

use std::process::ExitCode;

fn main() -> ExitCode {
    match server::serve_stdio() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // stdout belongs to the protocol, so diagnostics go to stderr.
            eprintln!("rustscan-mcp: {error}");
            ExitCode::FAILURE
        }
    }
}
