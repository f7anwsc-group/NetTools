use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::json;
use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use url::Url;

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

const MAX_REQ_BODY: usize = 1024 * 1024;
const MAX_UPSTREAM_BODY: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_TIMEOUT: Duration = Duration::from_secs(40);

type BoxError = Box<dyn Error + Send + Sync>;

struct State {
    tls: TlsConnector,
}

fn plain(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .expect("response")
}

fn json_body(body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(body)))
        .expect("response")
}

fn json_error(code: &str) -> Response<Full<Bytes>> {
    json_body(format!("{{\"error\":\"{}\"}}", code))
}

fn host_allowed(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "check-host.net"
        || h.ends_with(".check-host.net")
        || h == "speedtest-ru.ru"
        || h.ends_with(".speedtest-ru.ru")
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if k == name {
            return Some(v.into_owned());
        }
    }
    None
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false)
}

fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    inm.trim() == "*" || inm.split(',').any(|t| t.trim() == etag)
}

fn find_asset(path: &str) -> Option<&'static Asset> {
    let clean = path.trim_start_matches('/');
    let key = if clean.is_empty() { "index.html" } else { clean };
    ASSETS.iter().find(|a| a.path == key)
}

fn serve_static(method: &Method, path: &str, headers: &HeaderMap) -> Response<Full<Bytes>> {
    if *method != Method::GET && *method != Method::HEAD {
        return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let Some(asset) = find_asset(path) else {
        return plain(StatusCode::NOT_FOUND, "not found");
    };
    if etag_matches(headers, asset.etag) {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, asset.etag)
            .header(header::CACHE_CONTROL, "no-cache")
            .header(header::VARY, "Accept-Encoding")
            .body(Full::new(Bytes::new()))
            .expect("response");
    }
    let use_gz = !asset.gz.is_empty() && accepts_gzip(headers);
    let (body, len) = if use_gz {
        (Bytes::from_static(asset.gz), asset.gz.len())
    } else {
        (Bytes::from_static(asset.raw), asset.raw.len())
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, asset.mime)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ETAG, asset.etag)
        .header(header::VARY, "Accept-Encoding")
        .header("x-content-type-options", "nosniff")
        .header(header::CONTENT_LENGTH, len);
    if use_gz {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
    }
    let out_body = if *method == Method::HEAD {
        Bytes::new()
    } else {
        body
    };
    builder.body(Full::new(out_body)).expect("response")
}

async fn proxy_upstream(
    state: &State,
    host: String,
    port: u16,
    path_and_query: String,
    method: Method,
    content_type: Option<String>,
    body: Bytes,
) -> Result<(Option<String>, Bytes), BoxError> {
    let host_header = if port == 443 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    let mut rb = Request::builder()
        .method(method.clone())
        .uri(path_and_query)
        .header(header::HOST, host_header)
        .header(header::ACCEPT, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::USER_AGENT, "NetTools Rust/2.0");
    if method == Method::POST {
        rb = rb.header(
            header::CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/json".to_string()),
        );
    }
    let up_req = rb.body(Full::new(body))?;

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "connect timeout")??;
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(host)?;
    let tls = state.tls.connect(server_name, tcp).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(up_req).await?;
    let (parts, up_body) = resp.into_parts();
    let bytes = Limited::new(up_body, MAX_UPSTREAM_BODY)
        .collect()
        .await?
        .to_bytes();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    Ok((content_type, bytes))
}

async fn handle_proxy(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Incoming,
    state: &State,
) -> Response<Full<Bytes>> {
    let Some(target) = query_param(uri.query().unwrap_or(""), "url") else {
        return json_error("bad_url");
    };
    let Ok(parsed) = Url::parse(&target) else {
        return json_error("bad_url");
    };
    if parsed.scheme() != "https" {
        return json_error("host_not_allowed");
    }
    let Some(host) = parsed.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()) else {
        return json_error("bad_url");
    };
    if !host_allowed(&host) {
        return json_error("host_not_allowed");
    }
    let port = parsed.port_or_known_default().unwrap_or(443);

    let up_method = if method == Method::POST {
        Method::POST
    } else {
        Method::GET
    };
    let body_bytes = if up_method == Method::POST {
        match Limited::new(body, MAX_REQ_BODY).collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => Bytes::new(),
        }
    } else {
        Bytes::new()
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };

    let fut = proxy_upstream(
        state,
        host,
        port,
        path_and_query,
        up_method,
        content_type,
        body_bytes,
    );
    match tokio::time::timeout(PROXY_TIMEOUT, fut).await {
        Ok(Ok((ctype, bytes))) => Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_TYPE,
                ctype.unwrap_or_else(|| "application/json; charset=utf-8".to_string()),
            )
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(bytes))
            .expect("response"),
        _ => json_error("network"),
    }
}

const MAX_SCAN_PORTS: usize = 1500;
const SCAN_CONCURRENCY: usize = 128;
const PORT_TIMEOUT: Duration = Duration::from_millis(1200);

fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        119 => "nntp",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 => "imap",
        161 | 162 => "snmp",
        179 => "bgp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        514 => "syslog",
        587 => "submission",
        631 => "ipp",
        636 => "ldaps",
        873 => "rsync",
        990 => "ftps",
        993 => "imaps",
        995 => "pop3s",
        1080 => "socks",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        1883 => "mqtt",
        2049 => "nfs",
        2181 => "zookeeper",
        2375 | 2376 => "docker",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "rdp",
        4443 => "https-alt",
        4567 => "http-alt",
        5000 => "http-alt",
        5060 | 5061 => "sip",
        5353 => "mdns",
        5432 => "postgres",
        5672 => "amqp",
        5900 => "vnc",
        5984 => "couchdb",
        6379 => "redis",
        6443 => "kubernetes",
        7001 => "http-alt",
        8000 => "http-alt",
        8008 => "http-alt",
        8080 => "http-proxy",
        8081 => "http-alt",
        8086 => "influxdb",
        8443 => "https-alt",
        8883 => "mqtt-tls",
        8888 => "http-alt",
        9000 => "http-alt",
        9042 => "cassandra",
        9090 => "prometheus",
        9092 => "kafka",
        9200 | 9300 => "elasticsearch",
        9418 => "git",
        9443 => "https-alt",
        10000 => "webmin",
        11211 => "memcached",
        15672 => "rabbitmq",
        27017 => "mongodb",
        50051 => "grpc",
        _ => "",
    }
}

fn is_http_plain(port: u16) -> bool {
    matches!(
        port,
        80 | 3000 | 5000 | 7001 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000 | 9090
    )
}

fn is_tls_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 853 | 990 | 993 | 995 | 8443 | 8883 | 9443 | 4443 | 5061
    )
}

fn clean_banner(buf: &[u8]) -> String {
    let raw: String = buf
        .iter()
        .take(512)
        .map(|&b| {
            if b == b'\r' || b == b'\n' || b == b'\t' {
                ' '
            } else if (32..=126).contains(&b) {
                b as char
            } else {
                ' '
            }
        })
        .collect();
    raw.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(120).collect()
}

fn parse_http_banner(buf: &[u8]) -> String {
    let s = String::from_utf8_lossy(buf);
    let mut parts: Vec<String> = Vec::new();
    let mut lines = s.split("\r\n");
    if let Some(status) = lines.next() {
        let st = status.trim();
        if st.starts_with("HTTP/") {
            parts.push(st.chars().take(60).collect());
        }
    }
    for l in lines {
        if l.is_empty() {
            break;
        }
        let low = l.to_ascii_lowercase();
        if low.starts_with("server:") || low.starts_with("location:") {
            parts.push(l.trim().chars().take(70).collect());
        }
        if parts.len() >= 3 {
            break;
        }
    }
    parts.join(" · ")
}

async fn scan_one(ip: IpAddr, port: u16, host: String) -> serde_json::Value {
    let sa = SocketAddr::new(ip, port);
    let t0 = Instant::now();
    match tokio::time::timeout(PORT_TIMEOUT, TcpStream::connect(sa)).await {
        Ok(Ok(mut stream)) => {
            let ms = t0.elapsed().as_millis();
            let _ = stream.set_nodelay(true);
            let mut banner = String::new();
            if is_http_plain(port) {
                let req = format!(
                    "HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: NetTools/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                    host
                );
                if stream.write_all(req.as_bytes()).await.is_ok() {
                    let mut buf = vec![0u8; 2048];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(900), stream.read(&mut buf)).await
                    {
                        if n > 0 {
                            banner = parse_http_banner(&buf[..n]);
                        }
                    }
                }
            } else if !is_tls_port(port) {
                let mut buf = vec![0u8; 512];
                let mut got = 0usize;
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await
                {
                    got = n;
                }
                if got > 0 {
                    banner = clean_banner(&buf[..got]);
                } else {
                    let req = format!(
                        "HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: NetTools/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                        host
                    );
                    if stream.write_all(req.as_bytes()).await.is_ok() {
                        let mut hb = vec![0u8; 2048];
                        if let Ok(Ok(n)) =
                            tokio::time::timeout(Duration::from_millis(900), stream.read(&mut hb)).await
                        {
                            if n > 0 {
                                banner = parse_http_banner(&hb[..n]);
                            }
                        }
                    }
                }
            }
            let mut svc = service_name(port).to_string();
            if svc.is_empty() && banner.starts_with("HTTP/") {
                svc = "http".to_string();
            }
            json!({"port": port, "state": "open", "ms": ms, "service": svc, "banner": banner})
        }
        Ok(Err(e)) => {
            let state = if e.kind() == std::io::ErrorKind::ConnectionRefused {
                "closed"
            } else {
                "filtered"
            };
            json!({"port": port, "state": state, "ms": t0.elapsed().as_millis(), "service": service_name(port)})
        }
        Err(_) => json!({"port": port, "state": "filtered", "ms": PORT_TIMEOUT.as_millis(), "service": service_name(port)}),
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 300 {
        return None;
    }
    let candidate = if s.contains("://") {
        Url::parse(s).ok().and_then(|u| u.host_str().map(|h| h.to_string()))?
    } else {
        let cut = s.split(['/', '?', '#']).next().unwrap_or(s);
        let cut = cut.rsplit('@').next().unwrap_or(cut);
        if cut.starts_with('[') {
            cut.trim_start_matches('[').trim_end_matches(']').to_string()
        } else if cut.matches(':').count() == 1 {
            let (h, p) = cut.split_once(':').unwrap();
            if p.chars().all(|c| c.is_ascii_digit()) {
                h.to_string()
            } else {
                cut.to_string()
            }
        } else {
            cut.to_string()
        }
    };
    let h = candidate.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 {
        return None;
    }
    if !h
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ':')
    {
        return None;
    }
    Some(h)
}

async fn resolve_host(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    let res = tokio::time::timeout(Duration::from_secs(6), tokio::net::lookup_host((host, 0))).await;
    let mut v4: Vec<IpAddr> = Vec::new();
    let mut v6: Vec<IpAddr> = Vec::new();
    if let Ok(Ok(it)) = res {
        for sa in it {
            let ip = sa.ip();
            if ip.is_ipv4() {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            } else if !v6.contains(&ip) {
                v6.push(ip);
            }
        }
    }
    v4.extend(v6);
    v4.truncate(4);
    v4
}

fn same_origin_only(headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(o) => {
            o == "null"
                || o.starts_with("http://localhost")
                || o.starts_with("http://127.0.0.1")
                || o.starts_with("https://localhost")
                || o.starts_with("https://127.0.0.1")
        }
    }
}

async fn handle_resolve(uri: Uri) -> Response<Full<Bytes>> {
    let Some(host) = query_param(uri.query().unwrap_or(""), "host").and_then(|h| normalize_host(&h)) else {
        return json_error("bad_host");
    };
    let t0 = Instant::now();
    let ips = resolve_host(&host).await;
    if ips.is_empty() {
        return json_body(json!({"error": "dns_failed", "host": host}).to_string());
    }
    json_body(
        json!({
            "host": host,
            "ips": ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            "dns_ms": t0.elapsed().as_millis(),
        })
        .to_string(),
    )
}

async fn handle_scan(body: Incoming, headers: &HeaderMap) -> Response<Full<Bytes>> {
    if !same_origin_only(headers) {
        return plain(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(collected) = Limited::new(body, 64 * 1024).collect().await else {
        return json_error("bad_request");
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&collected.to_bytes()) else {
        return json_error("bad_request");
    };
    let Some(host) = v.get("host").and_then(|h| h.as_str()).and_then(normalize_host) else {
        return json_error("bad_host");
    };
    let mut ports: Vec<u16> = v
        .get("ports")
        .and_then(|p| p.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|n| n.as_u64())
                .filter(|n| (1..=65535).contains(n))
                .map(|n| n as u16)
                .collect()
        })
        .unwrap_or_default();
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return json_error("bad_ports");
    }
    if ports.len() > MAX_SCAN_PORTS {
        return json_error("too_many_ports");
    }

    let t0 = Instant::now();
    let ips = resolve_host(&host).await;
    let dns_ms = t0.elapsed().as_millis();
    let Some(&primary) = ips.first() else {
        return json_body(json!({"error": "dns_failed", "host": host}).to_string());
    };

    let mut set: JoinSet<serde_json::Value> = JoinSet::new();
    let mut it = ports.into_iter();
    let mut results: Vec<serde_json::Value> = Vec::new();
    let scan_fut = async {
        loop {
            while set.len() < SCAN_CONCURRENCY {
                match it.next() {
                    Some(p) => {
                        set.spawn(scan_one(primary, p, host.clone()));
                    }
                    None => break,
                }
            }
            match set.join_next().await {
                Some(Ok(v)) => results.push(v),
                Some(Err(_)) => {}
                None => break,
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(40), scan_fut).await.is_err() {
        return json_body(json!({"error": "scan_timeout", "host": host, "ip": primary.to_string()}).to_string());
    }
    results.sort_by_key(|r| r.get("port").and_then(|p| p.as_u64()).unwrap_or(0));
    let open = results
        .iter()
        .filter(|r| r.get("state").and_then(|s| s.as_str()) == Some("open"))
        .count();
    json_body(
        json!({
            "host": host,
            "ips": ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            "ip": primary.to_string(),
            "dns_ms": dns_ms,
            "scanned": results.len(),
            "open": open,
            "elapsed_ms": t0.elapsed().as_millis(),
            "results": results,
        })
        .to_string(),
    )
}

async fn handle(req: Request<Incoming>, state: Arc<State>) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    if path == "/proxy" {
        return handle_proxy(parts.method, parts.uri, parts.headers, body, &state).await;
    }
    if path == "/health" {
        return json_body("{\"ok\":true}".to_string());
    }
    if path == "/scan" {
        if parts.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return handle_scan(body, &parts.headers).await;
    }
    if path == "/resolve" {
        if parts.method != Method::GET {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return handle_resolve(parts.uri).await;
    }
    serve_static(&parts.method, path, &parts.headers)
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let state = Arc::new(State {
        tls: TlsConnector::from(Arc::new(cfg)),
    });

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await.expect("bind");
    println!("NetTools (Rust): http://localhost:{}", port);
    println!("API-прокси: /proxy?url=... (check-host.net, speedtest-ru.ru)");
    println!("Статика встроена в бинарник: {} файлов, gzip + ETag", ASSETS.len());

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("Остановлено.");
                break;
            }
            res = listener.accept() => {
                let Ok((stream, _peer)) = res else { continue };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(handle(req, state).await) }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        }
    }
}
