//! The MCP server: its tools (`scan`, `list_scripts` and `version`), and the limits they share.

use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use rustscan::scripts::{list_known_scripts, ScriptListing};
use schemars::JsonSchema;
use serde_derive::Serialize;

use crate::scan::{run_scan, ScanParams, ScanReport};

/// Runs the MCP server on stdin/stdout until the client disconnects.
pub fn serve_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let server = RustscanMcp;
    // One thread is plenty: the server only moves JSON around and waits on scans.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let service = server.serve(rmcp::transport::stdio()).await?;
        service.waiting().await?;
        Ok(())
    })
}

/// The MCP server.
#[derive(Clone)]
pub struct RustscanMcp;

/// The `version` tool's answer.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct VersionInfo {
    /// The program the version is of.
    pub name: String,
    /// The version of the `rustscan` crate this server was built from.
    pub version: String,
}

#[tool_router]
impl RustscanMcp {
    #[tool(
        title = "Scan ports",
        description = "Scan hosts for open ports with RustScan, in this process. Returns the \
            hosts with at least one open port, their open ports in ascending order, and the \
            options used. `hosts` takes IP addresses, CIDR blocks or host names (at most 256 \
            addresses once resolved); `ports` takes ports and ranges such as `1-1000` or \
            `80,443` (default `1-1000`). The port scan stops after `scan_timeout_secs` (default \
            30, at most 120) and returns the hosts that finished, with `timed_out: true`. With \
            `scripts` set to `default` (Nmap) or `custom` (the scripts from \
            `~/.rustscan_scripts.toml`), the selected scripts run on each host with open ports, \
            one host at a time, and their output is in `scripts`; `greppable: true` returns \
            only the ports and runs no scripts. Hosts you do not own may log the scan.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn scan(
        &self,
        Parameters(params): Parameters<ScanParams>,
    ) -> Result<Json<ScanReport>, String> {
        let request = params.into_request()?;
        // Resolving host names and running the scan block, and hickory's resolver
        // builds a Tokio runtime of its own, which can't be dropped inside an async
        // context.
        tokio::task::spawn_blocking(move || run_scan(&request))
            .await
            .map_err(|error| format!("the scan did not finish: {error}"))?
            .map(Json)
    }

    #[tool(
        title = "List scripts",
        description = "List the scripts the scripting engine knows, without running any: the \
            built-in Nmap call that `scripts: \"default\"` runs, and the scripts in the folder \
            named by `~/.rustscan_scripts.toml` (which `scripts: \"custom\"` runs), with their \
            tags, ports, commands, and why each is or isn't selected.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn list_scripts(&self) -> Json<ScriptListing> {
        Json(list_known_scripts(None))
    }

    #[tool(
        title = "Version",
        description = "The version of RustScan this server runs on.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn version(&self) -> Json<VersionInfo> {
        Json(VersionInfo {
            name: "rustscan".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        })
    }
}

/// What the server tells clients about using its tools.
const INSTRUCTIONS: &str = "rustscan scans hosts for open ports. Call `scan` with `hosts` (IP \
    addresses, CIDR blocks or host names) and `ports` (such as `1-1000` or `80,443`); it returns \
    each host with open ports, its open ports and the options used. Set `scripts` to `default` \
    to run Nmap on the ports found, or `custom` for your own scripts from \
    `~/.rustscan_scripts.toml`; `list_scripts` shows which scripts those are. `version` says \
    which RustScan this server runs on.";

#[tool_handler]
impl ServerHandler for RustscanMcp {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("rustscan", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }
}
