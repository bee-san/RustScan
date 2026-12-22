//! Names for well-known ports, so that a script can ask for `http` instead of
//! listing ports.
//!
//! RustScan does not probe what listens on a port: the name is a guess from
//! the port number alone.

/// Service names and the ports they usually listen on. A port belongs to one
/// service only, so that it has one name.
const SERVICES: &[(&str, &[u16])] = &[
    ("amqp", &[5671, 5672]),
    ("bgp", &[179]),
    ("cassandra", &[9042]),
    ("couchdb", &[5984]),
    ("dns", &[53]),
    ("docker", &[2375, 2376]),
    ("elasticsearch", &[9200]),
    ("etcd", &[2379]),
    ("ftp", &[21]),
    ("ftps", &[990]),
    ("http", &[80, 8000, 8008, 8080, 8888]),
    ("https", &[443, 8443]),
    ("imap", &[143]),
    ("imaps", &[993]),
    ("ipp", &[631]),
    ("irc", &[6667]),
    ("kafka", &[9092]),
    ("kerberos", &[88]),
    ("kubernetes", &[6443]),
    ("ldap", &[389]),
    ("ldaps", &[636]),
    ("memcached", &[11211]),
    ("mongodb", &[27017]),
    ("mqtt", &[1883]),
    ("msrpc", &[135]),
    ("mssql", &[1433]),
    ("mysql", &[3306]),
    ("netbios", &[137, 138, 139]),
    ("nfs", &[2049]),
    ("ntp", &[123]),
    ("oracle", &[1521]),
    ("pop3", &[110]),
    ("pop3s", &[995]),
    ("postgresql", &[5432]),
    ("rdp", &[3389]),
    ("redis", &[6379]),
    ("rpcbind", &[111]),
    ("rsync", &[873]),
    ("sip", &[5060]),
    ("smb", &[445]),
    ("smtp", &[25, 587]),
    ("smtps", &[465]),
    ("snmp", &[161]),
    ("socks", &[1080]),
    ("ssh", &[22, 2222]),
    ("syslog", &[514]),
    ("telnet", &[23]),
    ("tftp", &[69]),
    ("vnc", &[5900, 5901]),
    ("winrm", &[5985, 5986]),
    ("x11", &[6000]),
    ("zookeeper", &[2181]),
];

/// The ports a service usually listens on, or `None` for an unknown name.
pub fn ports_of(service: &str) -> Option<&'static [u16]> {
    SERVICES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(service))
        .map(|(_, ports)| *ports)
}

/// The service that usually listens on `port`.
pub fn name_of(port: u16) -> Option<&'static str> {
    SERVICES
        .iter()
        .find(|(_, ports)| ports.contains(&port))
        .map(|(name, _)| *name)
}

/// Every known service name, separated by commas.
pub fn known_names() -> String {
    let names: Vec<&str> = SERVICES.iter().map(|(name, _)| *name).collect();
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn looks_services_up_both_ways() {
        assert_eq!(ports_of("https"), Some([443, 8443].as_slice()));
        assert_eq!(ports_of("HTTPS"), ports_of("https"));
        assert_eq!(ports_of("gopher"), None);
        assert_eq!(name_of(8443), Some("https"));
        assert_eq!(name_of(1), None);
    }

    #[test]
    fn names_are_sorted_and_no_port_has_two() {
        assert!(SERVICES.windows(2).all(|pair| pair[0].0 < pair[1].0));

        let ports: Vec<u16> = SERVICES
            .iter()
            .flat_map(|(_, ports)| ports.iter().copied())
            .collect();
        let unique: HashSet<u16> = ports.iter().copied().collect();
        assert_eq!(ports.len(), unique.len());
    }
}
