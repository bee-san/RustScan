//! Connecting to targets through a SOCKS5 proxy: [RFC 1928], with the user
//! name and password logins of [RFC 1929].
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929
use super::errors::is_descriptor_exhaustion;
use super::timed_out;
use percent_encoding::percent_decode_str;
use serde_derive::Deserialize;
use std::convert::TryFrom;
use std::net::{SocketAddr, ToSocketAddrs};
use std::str::FromStr;
use std::time::Duration;
use std::{fmt, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use url::Url;

const DEFAULT_PORT: u16 = 1080;

const SOCKS_VERSION: u8 = 5;
const LOGIN_VERSION: u8 = 1;
const COMMAND_CONNECT: u8 = 1;
const ADDRESS_IPV4: u8 = 1;
const ADDRESS_IPV6: u8 = 4;
const METHOD_NONE: u8 = 0;
const METHOD_PASSWORD: u8 = 2;

/// A proxy as written by the user: `socks5://[user:password@]host[:port]`.
///
/// Special characters in the user name and password can be percent-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ProxyUrl {
    host: String,
    port: u16,
    login: Option<Login>,
}

/// A proxy that accepted a connection, as returned by [`ProxyUrl::find`].
#[derive(Debug, Clone)]
pub struct Proxy {
    address: SocketAddr,
    login: Option<Login>,
}

/// Both fields are 1 to 255 bytes long, which is what the protocol allows.
#[derive(Clone, PartialEq, Eq)]
struct Login {
    user: Vec<u8>,
    password: Vec<u8>,
}

// The options are written to the debug log, which people paste into issues.
impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(hidden)")
    }
}

impl FromStr for ProxyUrl {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let url = Url::parse(text)
            .map_err(|e| format!("{e}, expected something like socks5://127.0.0.1:1080"))?;
        if url.scheme() != "socks5" {
            return Err("only socks5:// proxies are supported".to_owned());
        }
        let host = url.host_str().unwrap_or_default();
        if host.is_empty() {
            return Err("the host of the proxy is missing".to_owned());
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err("unexpected text after the address of the proxy".to_owned());
        }

        let login = match (url.username(), url.password()) {
            ("", None) => None,
            (user, password) => {
                let login = Login {
                    user: percent_decode_str(user).collect(),
                    password: percent_decode_str(password.unwrap_or_default()).collect(),
                };
                if [&login.user, &login.password]
                    .iter()
                    .any(|field| !(1..=255).contains(&field.len()))
                {
                    return Err(
                        "the user name and password must both be 1 to 255 bytes long".to_owned(),
                    );
                }
                Some(login)
            }
        };

        Ok(Self {
            // IPv6 addresses are in brackets, which the resolver doesn't take.
            host: host.trim_matches(|c| matches!(c, '[' | ']')).to_owned(),
            port: url.port().unwrap_or(DEFAULT_PORT),
            login,
        })
    }
}

impl TryFrom<String> for ProxyUrl {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl ProxyUrl {
    /// Looks up the proxy and logs in to it, waiting up to `wait` for each of
    /// its addresses.
    ///
    /// Doing this before a scan tells a proxy that is down or refuses the
    /// login apart from a target without open ports. A name can have more than
    /// one address: `localhost` is often both `::1` and `127.0.0.1`, while the
    /// proxy listens on one of them. The first address that works is used.
    ///
    /// # Errors
    ///
    /// Returns the last error if the name can't be resolved or none of the
    /// addresses has a SOCKS5 proxy that accepts the login.
    pub async fn find(&self, wait: Duration) -> io::Result<Proxy> {
        let mut last_error = io::Error::other("its name has no addresses");
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            let proxy = Proxy {
                address,
                login: self.login.clone(),
            };
            match timeout(wait, proxy.log_in()).await {
                Ok(Ok(_)) => return Ok(proxy),
                Ok(Err(e)) => last_error = e,
                Err(_elapsed) => last_error = timed_out(),
            }
        }
        Err(last_error)
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl Proxy {
    /// Asks the proxy to connect to `target`.
    ///
    /// The error kind is `ConnectionRefused` only if the target refused the
    /// connection, never if the proxy itself did.
    pub(super) async fn connect(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let mut stream = self.log_in().await?;
        request_connection(&mut stream, target).await?;
        Ok(stream)
    }

    /// Opens a connection to the proxy that is ready for a request.
    async fn log_in(&self) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(self.address).await.map_err(|e| {
            if is_descriptor_exhaustion(&e) {
                e
            } else {
                io::Error::other(format!("no connection to the proxy: {e}"))
            }
        })?;
        negotiate(&mut stream, self.login.as_ref()).await?;
        Ok(stream)
    }
}

/// Agrees on a login method with the proxy and logs in if it asks for that.
async fn negotiate<S>(stream: &mut S, login: Option<&Login>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting: &[u8] = match login {
        Some(_) => &[SOCKS_VERSION, 2, METHOD_NONE, METHOD_PASSWORD],
        None => &[SOCKS_VERSION, 1, METHOD_NONE],
    };
    stream.write_all(greeting).await?;

    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    let [version, method] = reply;
    check_version(version)?;

    match (method, login) {
        (METHOD_NONE, _) => Ok(()),
        (METHOD_PASSWORD, Some(login)) => send_login(stream, login).await,
        (_, None) => Err(io::Error::other("the proxy needs a user name and password")),
        (_, Some(_)) => Err(io::Error::other(
            "the proxy doesn't accept a user name and password",
        )),
    }
}

async fn send_login<S>(stream: &mut S, login: &Login) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = vec![LOGIN_VERSION];
    for field in [&login.user, &login.password] {
        // `ProxyUrl` only takes fields of up to 255 bytes.
        request.push(u8::try_from(field.len()).map_err(io::Error::other)?);
        request.extend_from_slice(field);
    }
    stream.write_all(&request).await?;

    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    if reply[1] == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            "the proxy rejected the user name or password",
        ))
    }
}

/// Requests a connection to `target` and waits until the proxy has made it.
async fn request_connection<S>(stream: &mut S, target: SocketAddr) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = vec![SOCKS_VERSION, COMMAND_CONNECT, 0];
    match target {
        SocketAddr::V4(target) => {
            request.push(ADDRESS_IPV4);
            request.extend_from_slice(&target.ip().octets());
        }
        SocketAddr::V6(target) => {
            request.push(ADDRESS_IPV6);
            request.extend_from_slice(&target.ip().octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;

    // The address that follows is not needed: a scan never sends anything
    // over the connection.
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    let [version, status] = reply;
    check_version(version)?;

    let problem = match status {
        0 => return Ok(()),
        5 => return Err(io::ErrorKind::ConnectionRefused.into()),
        2 => "connection not allowed by its rules",
        3 => "network unreachable",
        4 => "host unreachable",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "general failure",
    };
    Err(io::Error::other(format!("error from the proxy: {problem}")))
}

fn check_version(version: u8) -> io::Result<()> {
    if version == SOCKS_VERSION {
        Ok(())
    } else {
        Err(io::Error::other("the server is not a SOCKS5 proxy"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use tokio::io::DuplexStream;

    // Like the other unit tests, these never open sockets: the proxy is the
    // other end of an in-memory stream.

    /// Runs `client` against a proxy that reads each request in `script`,
    /// sends the reply next to it, and hangs up at the end.
    fn with_proxy<C, F>(script: &[(&[u8], &[u8])], client: C) -> io::Result<()>
    where
        C: FnOnce(DuplexStream) -> F,
        F: Future<Output = io::Result<()>>,
    {
        let (stream, mut proxy) = tokio::io::duplex(1024);
        let proxy = async move {
            for (request, reply) in script {
                let mut received = vec![0; request.len()];
                proxy.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, request);
                proxy.write_all(reply).await.unwrap();
            }
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime
            .block_on(futures::future::join(client(stream), proxy))
            .0
    }

    fn login() -> Login {
        Login {
            user: b"bee".to_vec(),
            password: b"hunter2".to_vec(),
        }
    }

    #[test]
    fn parses_proxy_urls() {
        for (text, host, port, has_login) in [
            ("socks5://127.0.0.1:9050", "127.0.0.1", 9050, false),
            ("socks5://proxy.example", "proxy.example", 1080, false),
            ("SOCKS5://localhost:1080/", "localhost", 1080, false),
            ("socks5://[::1]:1081", "::1", 1081, false),
            ("socks5://bee:hunter2@[::1]", "::1", 1080, true),
        ] {
            let expected = ProxyUrl {
                host: host.to_owned(),
                port,
                login: has_login.then(login),
            };
            assert_eq!(text.parse(), Ok(expected), "{}", text);
        }
    }

    #[test]
    fn decodes_special_characters_in_the_login() {
        let url: ProxyUrl = "socks5://b%3Ae:p%40ss%2F@localhost".parse().unwrap();
        let login = url.login.unwrap();

        assert_eq!(login.user, b"b:e");
        assert_eq!(login.password, b"p@ss/");
    }

    #[test]
    fn rejects_other_proxy_urls() {
        let long_password = format!("socks5://bee:{}@localhost", "a".repeat(256));
        for text in [
            "",
            "127.0.0.1:1080",
            "localhost:1080",
            "http://127.0.0.1:8080",
            "socks4://127.0.0.1:1080",
            "socks5://",
            "socks5://:1080",
            "socks5://localhost:99999",
            "socks5://localhost/path",
            "socks5://bee@localhost",
            "socks5://:hunter2@localhost",
            long_password.as_str(),
        ] {
            assert!(text.parse::<ProxyUrl>().is_err(), "{}", text);
        }
    }

    #[test]
    fn login_is_hidden_from_debug_output() {
        let url: ProxyUrl = "socks5://bee:hunter2@localhost".parse().unwrap();
        let debug = format!("{url:?}");

        assert!(debug.contains("localhost"));
        assert!(!debug.contains("bee") && !debug.contains("hunter2"));
        assert!(!debug.contains(&format!("{:?}", login().password)));
    }

    #[test]
    fn negotiates_without_a_login() {
        let script: &[(&[u8], &[u8])] = &[(&[5, 1, 0], &[5, 0])];

        with_proxy(script, |mut s| async move { negotiate(&mut s, None).await }).unwrap();
    }

    #[test]
    fn logs_in_when_the_proxy_asks_for_it() {
        for (status, accepted) in [(0, true), (1, false)] {
            let script: &[(&[u8], &[u8])] = &[
                (&[5, 2, 0, 2], &[5, 2]),
                (b"\x01\x03bee\x07hunter2", &[1, status]),
            ];
            let result = with_proxy(script, |mut s| async move {
                negotiate(&mut s, Some(&login())).await
            });

            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[test]
    fn reports_missing_logins_and_other_servers() {
        for (reply, message) in [
            ([5, 0xff], "the proxy needs a user name and password"),
            (*b"HT", "the server is not a SOCKS5 proxy"),
        ] {
            let script: &[(&[u8], &[u8])] = &[(&[5, 1, 0], &reply)];
            let error = with_proxy(script, |mut s| async move { negotiate(&mut s, None).await })
                .unwrap_err();

            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn requests_ipv4_and_ipv6_targets() {
        let mut ipv6_request = vec![5, 1, 0, 4];
        ipv6_request.extend([0; 15]);
        ipv6_request.extend([1, 0x01, 0xbb]);

        for (target, request) in [
            ("192.0.2.7:80", vec![5, 1, 0, 1, 192, 0, 2, 7, 0, 80]),
            ("[::1]:443", ipv6_request),
        ] {
            let target = target.parse().unwrap();
            let reply = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

            with_proxy(&[(&request, &reply)], |mut s| async move {
                request_connection(&mut s, target).await
            })
            .unwrap();
        }
    }

    #[test]
    fn only_a_refusal_by_the_target_counts_as_closed() {
        let target = SocketAddr::from(([192, 0, 2, 7], 80));
        let request = [5, 1, 0, 1, 192, 0, 2, 7, 0, 80];
        let kind = |reply: &[u8]| {
            with_proxy(&[(&request, reply)], |mut s| async move {
                request_connection(&mut s, target).await
            })
            .unwrap_err()
            .kind()
        };

        assert_eq!(kind(&[5, 5]), io::ErrorKind::ConnectionRefused);
        for status in [1, 2, 3, 4, 6, 7, 8, 200] {
            assert_eq!(kind(&[5, status]), io::ErrorKind::Other);
        }
        // OpenSSH hangs up when it can't connect to the target.
        assert_eq!(kind(&[]), io::ErrorKind::UnexpectedEof);
    }
}
