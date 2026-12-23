//! Reads the XML that Nmap prints with `-oX -`.

use anyhow::Result;
use roxmltree::{Document, Node, ParsingOptions};
use serde_derive::Serialize;
use serde_json::{json, Map, Value};
use std::net::IpAddr;

/// What one NSE script reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NseResult {
    /// The name of the script, such as `http-title`.
    pub id: String,
    /// `None` if the result is about the host and not about one port.
    pub port: Option<u16>,
    /// `tcp` or `udp`, if there is a port.
    pub protocol: Option<String>,
    /// The text that Nmap shows.
    pub output: String,
    /// The same as data, for scripts that provide it.
    pub elements: Option<Value>,
}

/// The results of an Nmap scan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NmapScan {
    /// The addresses that were scanned.
    pub addresses: Vec<IpAddr>,
    pub results: Vec<NseResult>,
}

/// The scripts that `nmap --script-help` shows.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScriptList {
    /// The folder with the scripts that come with Nmap.
    pub directory: String,
    pub scripts: Vec<NseScript>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NseScript {
    pub path: String,
    pub categories: Vec<String>,
}

fn parse(xml: &str) -> Result<Document<'_>> {
    let options = ParsingOptions {
        // Nmap prints a `<!DOCTYPE nmaprun>`.
        allow_dtd: true,
        ..ParsingOptions::default()
    };
    Ok(Document::parse_with_options(xml, options)?)
}

/// Reads the results of the scripts in a scan.
///
/// # Errors
///
/// Returns an error if `xml` is not complete, valid XML.
pub fn parse_scan(xml: &str) -> Result<NmapScan> {
    let document = parse(xml)?;
    let nodes = |name| document.descendants().filter(move |n| n.has_tag_name(name));

    let mut results: Vec<NseResult> = nodes("script")
        .map(|script| {
            let port = script.parent().filter(|node| node.has_tag_name("port"));
            NseResult {
                id: attribute(script, "id"),
                port: port.and_then(|port| port.attribute("portid")?.parse().ok()),
                protocol: port.map(|port| attribute(port, "protocol")),
                output: attribute(script, "output"),
                elements: script
                    .children()
                    .any(|child| child.is_element())
                    .then(|| elements(script)),
            }
        })
        .collect();
    // Nmap prints the scripts of a port in any order.
    results.sort_by(|a, b| (a.port, &a.id).cmp(&(b.port, &b.id)));
    Ok(NmapScan {
        // There can also be a MAC address.
        addresses: nodes("address")
            .filter_map(|address| address.attribute("addr")?.parse().ok())
            .collect(),
        results,
    })
}

/// Reads the output of `nmap --script-help`.
///
/// # Errors
///
/// Returns an error if `xml` is not complete, valid XML.
pub fn parse_script_list(xml: &str) -> Result<ScriptList> {
    let document = parse(xml)?;
    let nodes = |name| document.descendants().filter(move |n| n.has_tag_name(name));

    let scripts = nodes("script").map(|script| NseScript {
        path: attribute(script, "filename"),
        categories: script
            .descendants()
            .filter(|node| node.has_tag_name("category"))
            .filter_map(|category| category.text())
            .map(str::to_lowercase)
            .collect(),
    });
    Ok(ScriptList {
        directory: nodes("directory")
            .find(|directory| directory.attribute("name") == Some("scripts"))
            .map(|directory| attribute(directory, "path"))
            .unwrap_or_default(),
        scripts: scripts.collect(),
    })
}

fn attribute(node: Node, name: &str) -> String {
    node.attribute(name).unwrap_or_default().to_owned()
}

/// Turns the `<table>` and `<elem>` elements in `node` into an object if they
/// all have a key, and into a list otherwise. In a list, `{"key": value}`
/// stands for one that has a key.
fn elements(node: Node) -> Value {
    let children: Vec<(Option<&str>, Value)> = node
        .children()
        .filter(Node::is_element)
        .map(|child| {
            let value = if child.has_tag_name("table") {
                elements(child)
            } else {
                Value::from(child.text().unwrap_or_default())
            };
            (child.attribute("key"), value)
        })
        .collect();

    let object: Map<String, Value> = children
        .iter()
        .filter_map(|(key, value)| Some(((*key)?.to_owned(), value.clone())))
        .collect();
    if !children.is_empty() && object.len() == children.len() {
        return Value::Object(object);
    }
    children
        .into_iter()
        .map(|(key, value)| match key {
            Some(key) => json!({ key: value }),
            None => value,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From Nmap 7.95, with scripts written for this test.
    const SCAN: &str = include_str!("../../fixtures/nse/scan.xml");
    const SCRIPT_HELP: &str = include_str!("../../fixtures/nse/script-help.xml");

    #[test]
    fn results_have_their_port_and_elements() {
        let scan = parse_scan(SCAN).unwrap();

        assert_eq!(scan.addresses, ["127.0.0.1".parse::<IpAddr>().unwrap()]);
        let ids: Vec<(&str, Option<u16>)> = scan
            .results
            .iter()
            .map(|result| (result.id.as_str(), result.port))
            .collect();
        assert_eq!(
            ids,
            [
                ("test-before", None),
                ("test-host", None),
                ("test-tables", Some(18080)),
                ("test-text", Some(18080)),
                ("test-tables", Some(18081)),
                ("test-text", Some(18081)),
            ]
        );

        assert_eq!(scan.results[1].protocol, None);

        let text = &scan.results[3];
        assert_eq!(text.protocol.as_deref(), Some("tcp"));
        assert_eq!(text.output, "two lines,\n<b>\"quoted\"</b> & more");
        assert_eq!(text.elements, None);

        assert_eq!(
            scan.results[2].elements,
            Some(json!({
                "empty": [],
                "list": ["a", "b"],
                "mixed": ["x", {"key": "value"}],
                "port": "18080",
                "rows": [{"name": "first"}, {"name": "second"}],
            }))
        );
    }

    #[test]
    fn script_list_has_paths_and_categories() {
        let list = parse_script_list(SCRIPT_HELP).unwrap();

        assert_eq!(list.directory, "/usr/share/nmap/scripts/");
        assert_eq!(
            list.scripts,
            [
                NseScript {
                    path: "./mine//test-text.nse".to_owned(),
                    categories: vec!["intrusive".to_owned()],
                },
                NseScript {
                    path: "test-tables.nse".to_owned(),
                    categories: vec!["safe".to_owned(), "discovery".to_owned()],
                },
            ]
        );
    }

    #[test]
    fn incomplete_and_other_output_is_an_error() {
        let half = &SCAN[..SCAN.len() / 2];
        for output in ["", "Starting Nmap 7.95 ( https://nmap.org )\n", half] {
            assert!(parse_scan(output).is_err());
        }
    }
}
