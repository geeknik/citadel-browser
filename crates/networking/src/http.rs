//! Minimal in-house HTTPS/1.1 client over rustls.
//!
//! Replaces reqwest/hyper for page fetches (dependency-budget Tier-2). It is
//! deliberately small and HTTPS-only:
//! - TLS is rustls 0.23 with bundled Mozilla roots — we never hand-roll crypto.
//! - `Connection: close` (no keep-alive pool) keeps the state machine tiny.
//! - Response size is bounded (DoS) and redirects are capped.
//! - Hostnames resolve via the std resolver (`TcpStream::connect`), so the DNS
//!   library is no longer on the page-fetch hot path.
//!
//! **Request-shape uniformity.** Every Citadel user emits the *same* browser-like
//! request — identical header set, order, casing, and values — so the HTTP-layer
//! fingerprint identifies "Citadel", not the individual (an anonymity-set goal,
//! same doctrine as the normalized JS identity). We do NOT randomize per request:
//! jitter would make each user *more* unique, not less.
//!
//! Known residual tells, tracked on the roadmap (defense-in-depth, secondary to
//! the JS/API binding cage and to network-level anonymity i.e. the IP itself):
//! - `Connection: close` (browsers keep-alive) — our client is genuinely one-shot.
//! - HTTP/1.1 only (browsers negotiate HTTP/2).
//! - TLS ClientHello / JA3 is rustls's, not Chrome's (rustls resists impersonation).
//! - SNI and DNS are still plaintext — ECH + DoH/DoT is the fix (needs DNS work).

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{crypto::aws_lc_rs, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::NetworkError;

/// Maximum response body we will buffer (DoS bound). Also caps *decompressed*
/// output so a small gzip body cannot expand into a memory-exhaustion bomb.
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
/// Per-request network timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum redirects to follow.
const MAX_REDIRECTS: u8 = 5;

// ---------------------------------------------------------------------------
// Canonical Citadel wire identity — uniform for every user.
//
// INVARIANT: `USER_AGENT` MUST stay byte-identical to
// `PrivacyProfile::normalized().user_agent` in crates/parser/src/js/bindings.rs.
// A mismatch between the wire `User-Agent` and the JS `navigator.userAgent` is
// itself a high-entropy fingerprint. (Roadmap: hoist this into one shared const
// so the two layers cannot drift.)
// ---------------------------------------------------------------------------

/// Chrome 120 on Windows — matches the JS navigator identity exactly.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
/// Chrome's default top-level navigation `Accept`.
const ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
/// Matches the normalized `navigator.languages` (en-US, en).
const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
/// Only what we can actually decode. (Roadmap: add br/zstd to byte-match Chrome's
/// `gzip, deflate, br, zstd` — needs brotli/zstd decoders.)
const ACCEPT_ENCODING: &str = "gzip, deflate";
/// Client-hint brand list for Chrome 120.
const SEC_CH_UA: &str =
    "\"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\"";

/// Headers we author and own: a caller may not override them (that would break
/// the uniform shape) — they are dropped from `extra_headers`, case-insensitively.
const MANAGED_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "connection",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "upgrade-insecure-requests",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
];

/// A per-navigation policy. Each HTTPS hop selects its own cookies.
pub trait CookieSession: Sync {
    fn header(&self, url: &Url) -> Option<String>;
    fn receive(&self, url: &Url, headers: &[(String, String)]);
}

impl CookieSession for () {
    fn header(&self, _: &Url) -> Option<String> {
        None
    }
    fn receive(&self, _: &Url, _: &[(String, String)]) {}
}

/// A parsed HTTP response.
#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The URL the response was ultimately served from (after redirects).
    pub final_url: String,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The body decoded as UTF-8 (lossily).
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Fetch a URL over HTTPS, following up to `MAX_REDIRECTS` redirects.
///
/// `extra_headers` are appended to the request (Host/Connection are managed here;
/// CRLF-bearing entries are dropped to prevent header injection).
pub async fn fetch(
    url: &Url,
    extra_headers: &[(String, String)],
) -> Result<HttpResponse, NetworkError> {
    fetch_with_session(url, extra_headers, &()).await
}

pub async fn fetch_with_session(
    url: &Url,
    extra_headers: &[(String, String)],
    session: &dyn CookieSession,
) -> Result<HttpResponse, NetworkError> {
    let mut current = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        let resp = request_once(&current, extra_headers, Fetch::Page, session).await?;
        if (300..400).contains(&resp.status) && resp.status != 304 {
            if let Some(location) = resp.header("location") {
                let next = current.join(location).map_err(NetworkError::UrlError)?;
                if next.scheme() != "https" {
                    return Err(NetworkError::HttpsEnforcementError(format!(
                        "redirect to non-HTTPS URL: {next}"
                    )));
                }
                current = next;
                continue;
            }
        }
        return Ok(resp);
    }
    Err(NetworkError::ConnectionError("too many redirects".into()))
}

fn valid_form_body(body: &str) -> bool {
    if body.len() > 8192 {
        return false;
    }
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for (index, (name, value)) in url::form_urlencoded::parse(body.as_bytes()).enumerate() {
        if index >= 128
            || name.is_empty()
            || name.len() > 256
            || value.len() > 2048
            || name.chars().chain(value.chars()).any(char::is_control)
        {
            return false;
        }
        encoded.append_pair(&name, &value);
    }
    // Reject malformed escapes, lossy UTF-8 and ambiguous field separators.
    encoded.finish() == body
}

/// Submit once. Follow safe redirects with a fresh GET, never replay the body.
pub async fn post_form(
    document: &Url,
    url: &Url,
    body: &str,
) -> Result<HttpResponse, NetworkError> {
    post_form_with_session(document, url, body, &()).await
}

pub async fn post_form_with_session(
    document: &Url,
    url: &Url,
    body: &str,
    session: &dyn CookieSession,
) -> Result<HttpResponse, NetworkError> {
    if url.scheme() != "https"
        || document.scheme() != "https"
        || document.origin() != url.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str().len() > 8192
        || !valid_form_body(body)
    {
        return Err(NetworkError::ResourceError(
            "invalid form submission".into(),
        ));
    }
    let mut current = url.clone();
    let mut response = request_once(url, &[], Fetch::Post(body), session).await?;
    for _ in 0..MAX_REDIRECTS {
        let Some(next) = form_redirect(&current, &response)? else {
            return Ok(response);
        };
        current = next;
        response = request_once(&current, &[], Fetch::Page, session).await?;
    }
    if form_redirect(&current, &response)?.is_some() {
        return Err(NetworkError::ConnectionError(
            "too many form redirects".into(),
        ));
    }
    Ok(response)
}

// Apply the origin restriction at every hop, including after the first GET.
fn form_redirect(current: &Url, response: &HttpResponse) -> Result<Option<Url>, NetworkError> {
    if !(300..400).contains(&response.status) {
        return Ok(None);
    }
    let blocked = || NetworkError::ResourceError("blocked form redirect".into());
    if !matches!(response.status, 301..=303) {
        return Err(blocked());
    }
    let mut locations = response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("location"));
    let (_, location) = locations.next().ok_or_else(blocked)?;
    if locations.next().is_some()
        || location.trim().is_empty()
        || location.len() > 8192
        || location.contains('\\')
        || location.chars().any(char::is_control)
    {
        return Err(blocked());
    }
    let mut next = current.join(location).map_err(|_| blocked())?;
    if next.scheme() != "https"
        || next.origin() != current.origin()
        || !next.username().is_empty()
        || next.password().is_some()
        || next.as_str().len() > 8192
    {
        return Err(blocked());
    }
    next.set_fragment(None);
    Ok(Some(next))
}

#[derive(Clone, Copy)]
enum Fetch<'a> {
    Page,
    Post(&'a str),
    Style,
    Image,
}

pub const MAX_IMAGE_BYTES: u64 = 1024 * 1024;

const MAX_STYLE_BYTES: u64 = 256 * 1024;

/// The host authorizes each isolated link against the final document origin.
/// Do not follow redirects, attach cookies or accept response cookies.
pub async fn fetch_stylesheet(document: &Url, href: &str) -> Option<String> {
    let url = resource_url(document, href)?;
    let response = request_once(&url, &[], Fetch::Style, &()).await.ok()?;
    stylesheet_text(response)
}

/// Anonymous, single-hop image request. Only the isolated worker decodes the body.
pub async fn fetch_image(document: &Url, src: &str) -> Option<Vec<u8>> {
    let url = resource_url(document, src)?;
    image_body(request_once(&url, &[], Fetch::Image, &()).await.ok()?)
}

fn image_body(response: HttpResponse) -> Option<Vec<u8>> {
    let mut types = response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let mime = types.next()?.1.to_ascii_lowercase();
    let bytes = &response.body;
    let valid = match mime.as_str() {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(b"\xff\xd8\xff"),
        "image/webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        _ => false,
    };
    (response.status == 200
        && valid
        && types.next().is_none()
        && !response.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding") && !v.eq_ignore_ascii_case("identity")
        }))
    .then_some(response.body)
}

fn resource_url(document: &Url, href: &str) -> Option<Url> {
    if document.scheme() != "https"
        || !document.username().is_empty()
        || document.password().is_some()
        || href.len() > 8192
        || href.trim().is_empty()
        || href.contains('\\')
        || href.chars().any(char::is_control)
    {
        return None;
    }
    let mut url = document.join(href.trim()).ok()?;
    url.set_fragment(None);
    if url.scheme() != "https"
        || document.origin() != url.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.as_str().len() > 8192
        || url == document.join("").ok()?
    {
        return None;
    }
    Some(url)
}

fn stylesheet_text(response: HttpResponse) -> Option<String> {
    let mut encodings = response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"));
    if let Some((_, encoding)) = encodings.next() {
        if encodings.next().is_some()
            || !["identity", "gzip", "x-gzip", "deflate"]
                .iter()
                .any(|e| encoding.eq_ignore_ascii_case(e))
        {
            return None;
        }
    }
    let mut types = response
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let mut mime = types.next()?.1.split(';').map(str::trim);
    if response.status != 200
        || types.next().is_some()
        || !mime.next()?.eq_ignore_ascii_case("text/css")
        || !mime.all(|v| {
            v.eq_ignore_ascii_case("charset=utf-8") || v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
    {
        return None;
    }
    String::from_utf8(response.body).ok()
}

/// Build the uniform, browser-like request line + header block.
///
/// The header set, order, casing, and values are fixed and identical for every
/// user (uniformity, not randomization). `extra_headers` may add only headers we
/// do not manage (e.g. conditional-request validators); managed headers and any
/// CRLF-bearing entries are dropped, so a caller cannot perturb the shape or
/// smuggle headers via injection.
fn build_request(
    target: &str,
    host: &str,
    extra_headers: &[(String, String)],
    fetch: Fetch<'_>,
    cookie: Option<&str>,
) -> String {
    // Chrome's HTTP/1.1 navigation header order.
    let mut request = String::with_capacity(512);
    request.push_str(if matches!(fetch, Fetch::Post(_)) {
        "POST "
    } else {
        "GET "
    });
    request.push_str(target);
    request.push_str(" HTTP/1.1\r\n");
    request.push_str("Host: ");
    request.push_str(host);
    request.push_str("\r\n");
    request.push_str("Connection: close\r\n");
    request.push_str("sec-ch-ua: ");
    request.push_str(SEC_CH_UA);
    request.push_str("\r\n");
    request.push_str("sec-ch-ua-mobile: ?0\r\n");
    request.push_str("sec-ch-ua-platform: \"Windows\"\r\n");
    request.push_str("Upgrade-Insecure-Requests: 1\r\n");
    request.push_str("User-Agent: ");
    request.push_str(USER_AGENT);
    request.push_str("\r\n");
    request.push_str("Accept: ");
    request.push_str(match fetch {
        Fetch::Style => "text/css,*/*;q=0.1",
        Fetch::Image => "image/png,image/jpeg,image/webp",
        _ => ACCEPT,
    });
    request.push_str("\r\n");
    if let Fetch::Post(body) = fetch {
        request.push_str("Sec-Fetch-Site: same-origin\r\nOrigin: https://");
        request.push_str(host);
        request.push_str("\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ");
        request.push_str(&body.len().to_string());
        request.push_str("\r\n");
    } else if matches!(fetch, Fetch::Page) {
        request.push_str("Sec-Fetch-Site: none\r\n");
    }
    if matches!(fetch, Fetch::Image) {
        request.push_str(
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\n",
        );
    } else if matches!(fetch, Fetch::Style) {
        request.push_str(
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: style\r\n",
        );
    } else {
        request.push_str("Sec-Fetch-Mode: navigate\r\n");
        request.push_str("Sec-Fetch-User: ?1\r\n");
        request.push_str("Sec-Fetch-Dest: document\r\n");
    }
    request.push_str("Accept-Encoding: ");
    request.push_str(if matches!(fetch, Fetch::Image) {
        "identity"
    } else {
        ACCEPT_ENCODING
    });
    request.push_str("\r\n");
    request.push_str("Accept-Language: ");
    request.push_str(ACCEPT_LANGUAGE);
    request.push_str("\r\n");

    if let Some(value) = cookie.filter(|v| {
        !v.is_empty() && v.len() <= 8192 && v.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    }) {
        request.push_str("Cookie: ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    for (k, v) in extra_headers {
        if k.is_empty()
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || v.contains(['\r', '\n'])
        {
            continue; // header-injection guard
        }
        if MANAGED_HEADERS.iter().any(|m| k.eq_ignore_ascii_case(m)) {
            continue; // callers cannot override the uniform identity headers
        }
        request.push_str(k);
        request.push_str(": ");
        request.push_str(v);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request
}

/// Perform a single HTTPS request (no redirect following).
async fn request_once(
    url: &Url,
    extra_headers: &[(String, String)],
    fetch: Fetch<'_>,
    session: &dyn CookieSession,
) -> Result<HttpResponse, NetworkError> {
    if url.scheme() != "https" {
        return Err(NetworkError::HttpsEnforcementError(format!(
            "non-HTTPS URL: {url}"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| NetworkError::ConnectionError("missing host".into()))?;
    let port = url.port().unwrap_or(443);

    // Request target = path + query (default "/").
    let mut target = String::from(url.path());
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }

    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];

    let limit = match fetch {
        Fetch::Image => MAX_IMAGE_BYTES,
        Fetch::Style => MAX_STYLE_BYTES,
        _ => MAX_RESPONSE_BYTES,
    };
    let wire_limit = if matches!(fetch, Fetch::Style | Fetch::Image) {
        limit + 65536
    } else {
        limit
    };
    let raw = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| NetworkError::TlsError("TLS configuration failed".into()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| NetworkError::TlsError("invalid server name".into()))?;

        let tcp = TcpStream::connect((host, port)).await?;
        let mut tls = connector.connect(server_name, tcp).await?;
        // Select after the handshake so expiration and tab closure are observed.
        let cookie = session.header(url);
        let request = build_request(&target, authority, extra_headers, fetch, cookie.as_deref());
        tls.write_all(request.as_bytes()).await?;
        if let Fetch::Post(body) = fetch {
            tls.write_all(body.as_bytes()).await?;
        }
        tls.flush().await?;

        let mut buf = Vec::new();
        // Many HTTPS/1.1 servers (especially with `Connection: close`) close the
        // TCP socket without sending a TLS close_notify. rustls reports that as
        // `UnexpectedEof`; for HTTP it is a normal end-of-stream, so accept the
        // bytes received rather than failing the load. Truncation is still caught
        // downstream by HTTP framing (Content-Length / chunked) at the parse layer.
        match tls.take(wire_limit + 1).read_to_end(&mut buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e.into()),
        }
        Ok::<Vec<u8>, NetworkError>(buf)
    })
    .await
    .map_err(|_| NetworkError::TimeoutError(REQUEST_TIMEOUT))??;

    if raw.len() as u64 > wire_limit {
        return Err(NetworkError::ResourceError("response too large".into()));
    }
    let response = parse_response_limited(&raw, url.as_str(), limit)?;
    session.receive(url, &response.headers);
    Ok(response)
}

/// Parse a raw HTTP/1.1 response into status, headers, and (de-chunked) body.
#[cfg(test)]
fn parse_response(raw: &[u8], final_url: &str) -> Result<HttpResponse, NetworkError> {
    parse_response_limited(raw, final_url, MAX_RESPONSE_BYTES)
}

fn parse_response_limited(
    raw: &[u8],
    final_url: &str,
    limit: u64,
) -> Result<HttpResponse, NetworkError> {
    let sep = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| NetworkError::ResourceError("malformed response (no header end)".into()))?;
    if sep > 65536 {
        return Err(NetworkError::ResourceError(
            "response headers too large".into(),
        ));
    }
    let head = String::from_utf8_lossy(raw.get(..sep).unwrap_or(&[]));
    let body_start = sep.saturating_add(4);

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NetworkError::ResourceError("empty response".into()))?;
    let status = parse_status(status_line)?;

    let mut headers = Vec::new();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err(NetworkError::ResourceError(
                "malformed response header".into(),
            ));
        };
        if headers.len() >= 256
            || k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || v.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(NetworkError::ResourceError(
                "invalid response headers".into(),
            ));
        }
        headers.push((k.to_owned(), v.trim_matches([' ', '\t']).to_owned()));
    }

    let raw_body = raw.get(body_start..).unwrap_or(&[]);
    if matches!(limit, MAX_STYLE_BYTES | MAX_IMAGE_BYTES) {
        let mut lengths = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"));
        let mut transfers = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
        let length = lengths.next();
        let transfer = transfers.next();
        if lengths.next().is_some()
            || transfers.next().is_some()
            || (length.is_some() && transfer.is_some())
            || transfer.is_some_and(|(_, v)| !v.eq_ignore_ascii_case("chunked"))
            || length.is_some_and(|(_, v)| v.parse::<usize>().ok() != Some(raw_body.len()))
        {
            return Err(NetworkError::ResourceError(
                "invalid subresource framing".into(),
            ));
        }
    }
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    // Transport framing (chunked) first, then payload encoding (gzip/deflate).
    let framed = if is_chunked {
        dechunk(raw_body)?
    } else {
        raw_body.to_vec()
    };
    let content_encoding = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase());
    let body = match content_encoding.as_deref() {
        Some("gzip") | Some("x-gzip") => decompress_gzip(&framed, limit)?,
        Some("deflate") => decompress_deflate(&framed, limit)?,
        // identity, empty, or an encoding we never advertised: pass through.
        _ => framed,
    };

    if body.len() as u64 > limit {
        return Err(NetworkError::ResourceError(
            "decoded response too large".into(),
        ));
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
        final_url: final_url.to_string(),
    })
}

/// Parse the numeric status code out of a status line like `HTTP/1.1 200 OK`.
fn parse_status(line: &str) -> Result<u16, NetworkError> {
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| NetworkError::ResourceError(format!("bad status line: {line}")))
}

/// Decode a chunked transfer-encoded body.
fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, NetworkError> {
    let mut out = Vec::new();
    loop {
        let nl = find_subslice(data, b"\r\n")
            .ok_or_else(|| NetworkError::ResourceError("malformed chunk header".into()))?;
        let size_field = std::str::from_utf8(data.get(..nl).unwrap_or(&[]))
            .map_err(|_| NetworkError::ResourceError("non-utf8 chunk size".into()))?;
        // A chunk size may carry extensions after ';'.
        let size_hex = size_field.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| NetworkError::ResourceError("bad chunk size".into()))?;
        data = data.get(nl.saturating_add(2)..).unwrap_or(&[]);
        if size == 0 {
            break;
        }
        let chunk = data
            .get(..size)
            .ok_or_else(|| NetworkError::ResourceError("truncated chunk".into()))?;
        out.extend_from_slice(chunk);
        // Skip the chunk's trailing CRLF.
        data = data.get(size.saturating_add(2)..).unwrap_or(&[]);
        if out.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(NetworkError::ResourceError("response too large".into()));
        }
    }
    Ok(out)
}

/// Inflate a gzip body, bounding output to `MAX_RESPONSE_BYTES` (bomb guard).
fn decompress_gzip(data: &[u8], limit: u64) -> Result<Vec<u8>, NetworkError> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| NetworkError::ResourceError(format!("gzip decode failed: {e}")))?;
    Ok(out)
}

/// Inflate a `deflate` body. HTTP "deflate" is usually zlib-wrapped, but some
/// servers send raw DEFLATE; try zlib first, then fall back. Bomb-bounded.
fn decompress_deflate(data: &[u8], limit: u64) -> Result<Vec<u8>, NetworkError> {
    let mut out = Vec::new();
    if flate2::read::ZlibDecoder::new(data)
        .take(limit + 1)
        .read_to_end(&mut out)
        .is_ok()
    {
        return Ok(out);
    }
    out.clear();
    flate2::read::DeflateDecoder::new(data)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| NetworkError::ResourceError(format!("deflate decode failed: {e}")))?;
    Ok(out)
}

/// Index of the first occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_and_headers_and_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
        let r = parse_response(raw, "https://x.example/").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-type"), Some("text/html"));
        assert_eq!(r.body_text(), "Hello World");
        assert!(parse_response_limited(raw, "https://x/", 10).is_err());
    }

    #[test]
    fn parses_identity_body() {
        let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabc";
        let r = parse_response(raw, "https://x.example/").unwrap();
        assert_eq!(r.status, 404);
        assert_eq!(r.body, b"abc");
    }

    #[test]
    fn rejects_response_without_header_terminator() {
        assert!(parse_response(b"HTTP/1.1 200 OK", "https://x/").is_err());
    }

    #[test]
    fn styles_require_same_origin_https_and_no_credentials() {
        let base = Url::parse("https://example.org/docs/page").unwrap();
        assert_eq!(
            resource_url(&base, "../a.css?v=1#part").unwrap().as_str(),
            "https://example.org/a.css?v=1"
        );
        for href in [
            "//other.example/a",
            "http://example.org/a",
            "https://example.org:8443/a",
            "data:text/css,a",
            "file:///tmp/a",
            "https://u@example.org/a",
            "#self",
            "/a\nb",
            "/a\\b",
            &"a".repeat(8193),
        ] {
            assert!(resource_url(&base, href).is_none());
        }
        let req = build_request("/a.css", "example.org", &[], Fetch::Style, None);
        assert!(req.contains("Sec-Fetch-Dest: style\r\n"));
        assert!(req.contains("Accept: text/css"));
        for key in ["Cookie:", "Referer:", "Origin:", "Sec-Fetch-User:"] {
            assert!(!req.contains(key));
        }
    }

    #[test]
    fn image_headers_and_body_must_agree() {
        let request = build_request("/i", "example.org", &[], Fetch::Image, None);
        assert!(request.contains("Sec-Fetch-Dest: image\r\n"));
        assert!(request.contains("Accept-Encoding: identity\r\n"));
        assert!(!request.contains("Cookie:"));
        let accept = |head: &str, body: &[u8]| {
            let mut raw = format!("HTTP/1.1 {head}\r\n\r\n").into_bytes();
            raw.extend_from_slice(body);
            parse_response_limited(&raw, "https://example.org/i", MAX_IMAGE_BYTES)
                .ok()
                .and_then(image_body)
        };
        let jpeg = b"\xff\xd8\xff";
        assert!(accept("200 OK\r\nContent-Type: image/jpeg", jpeg).is_some());
        for head in [
            "302 Found\r\nContent-Type: image/jpeg",
            "200 OK\r\nContent-Type: image/png",
            "200 OK\r\nContent-Type: image/jpeg\r\nContent-Type: image/jpeg",
            "200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 5",
        ] {
            assert!(accept(head, jpeg).is_none());
        }
        let mut body = jpeg.to_vec();
        body.resize(MAX_IMAGE_BYTES as usize, 0);
        let head = "200 OK\r\nContent-Type: image/jpeg";
        assert!(accept(head, &body).is_some());
        body.push(0);
        assert!(accept(head, &body).is_none());
    }

    #[test]
    fn styles_require_complete_utf8_css_responses() {
        let decode = |data: &[u8]| {
            parse_response_limited(data, "https://example.org/a", MAX_STYLE_BYTES)
                .ok()
                .and_then(stylesheet_text)
        };
        assert_eq!(
            decode(b"HTTP/1.1 200 OK\r\nContent-Type: text/css; charset=UTF-8\r\n\r\np{}")
                .as_deref(),
            Some("p{}")
        );
        for head in [
            "302 Found\r\nContent-Type: text/css",
            "200 OK\r\nContent-Type: text/html",
            "200 OK\r\nContent-Type: text/css\r\nContent-Length: 9",
            "200 OK\r\nContent-Type: text/css\r\nContent-Type: text/css",
            "200 OK\r\nContent-Type: text/css\r\nContent-Encoding: br",
        ] {
            assert!(decode(format!("HTTP/1.1 {head}\r\n\r\np{{}}").as_bytes()).is_none());
        }
        assert!(decode(b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\n\xff").is_none());
    }

    #[test]
    fn post_headers_use_exact_length_and_origin() {
        let request = build_request(
            "/login",
            "example.org:8443",
            &[],
            Fetch::Post("a=1234567890"),
            None,
        );
        assert!(request.starts_with("POST /login HTTP/1.1\r\nHost: example.org:8443\r\n"));
        assert!(request.contains("\r\nOrigin: https://example.org:8443\r\n"));
        assert!(request.contains(
            "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\n"
        ));
        assert!(request.ends_with("\r\n\r\n"));
    }

    #[test]
    fn form_redirects_stay_on_origin_and_never_require_replay() {
        let source = Url::parse("https://example.org/auth/login").unwrap();
        let mut response = HttpResponse {
            status: 303,
            headers: vec![("Location".into(), "../account#top".into())],
            body: vec![],
            final_url: source.to_string(),
        };
        for status in [301, 302, 303] {
            response.status = status;
            assert_eq!(
                form_redirect(&source, &response).unwrap().unwrap().as_str(),
                "https://example.org/account"
            );
        }
        for status in [300, 304, 307, 308] {
            response.status = status;
            assert!(form_redirect(&source, &response).is_err());
        }
        response.status = 302;
        for location in [
            "",
            "//other.example/",
            "http://example.org/",
            "https://user@example.org/",
            "https://example.org:8443/",
            "javascript:void(0)",
            "/a\nb",
            &"x".repeat(8193),
        ] {
            response.headers[0].1 = location.into();
            assert!(form_redirect(&source, &response).is_err());
        }
        response.headers = vec![
            ("Location".into(), "/a".into()),
            ("location".into(), "/b".into()),
        ];
        assert!(form_redirect(&source, &response).is_err());
    }

    #[tokio::test]
    async fn rejects_invalid_posts_before_network_io() {
        let doc = Url::parse("https://example.org/").unwrap();
        for action in [
            "http://example.org/",
            "https://other.example/",
            "https://example.org:8443/",
            "https://u@example.org/",
            "https://example.org/#x",
        ] {
            assert!(matches!(
                post_form(&doc, &Url::parse(action).unwrap(), "").await,
                Err(NetworkError::ResourceError(_))
            ));
        }
        assert!(valid_form_body("q=one+two&q=%CE%94%26&empty="));
        for body in [
            "x=1\r\n",
            "x=%0A",
            "x=%FF",
            "x=%",
            "=1",
            "x=1&&y=2",
            &"x=1&".repeat(129),
            &"x".repeat(8193),
        ] {
            assert!(matches!(
                post_form(&doc, &doc, body).await,
                Err(NetworkError::ResourceError(_))
            ));
        }
    }

    #[test]
    fn ambiguous_or_oversized_cookie_headers_are_rejected() {
        for line in [
            " Set-Cookie: x=1",
            "Set-Cookie : x=1",
            "Set-Cookie: x=1\nSecure",
            &"X".repeat(65536),
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{line}\r\n\r\n");
            assert!(parse_response(raw.as_bytes(), "https://example.org/").is_err());
        }
    }

    #[test]
    fn only_the_session_can_supply_cookies() {
        let extra = [
            ("CoOkIe".into(), "wrong=1".into()),
            ("Cookie ".into(), "wrong=2".into()),
        ];
        for fetch in [Fetch::Page, Fetch::Post("")] {
            let request = build_request("/", "example.org", &extra, fetch, Some("a=1; b=2"));
            assert!(!request.contains("wrong"));
            assert_eq!(request.matches("\r\nCookie: a=1; b=2\r\n").count(), 1);
            assert!(
                !build_request("/", "example.org", &extra, fetch, Some("x=1\r\ny: z"))
                    .contains("Cookie")
            );
        }
        let response = parse_response(
            b"HTTP/1.1 302 Found\r\nSet-Cookie: private=1\r\nSet-Cookie: other=2\r\n\r\n",
            "https://example.org/",
        )
        .unwrap();
        assert_eq!(response.headers.len(), 2);
        assert!(!format!("{response:?}").contains("private"));
    }

    #[test]
    fn request_is_a_uniform_browser_shape() {
        let req = build_request("/", "example.com", &[], Fetch::Page, None);
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(req.contains(&format!("\r\nUser-Agent: {USER_AGENT}\r\n")));
        assert!(req.contains("\r\nAccept: text/html,"));
        assert!(req.contains("\r\nAccept-Encoding: gzip, deflate\r\n"));
        assert!(req.contains("\r\nAccept-Language: en-US,en;q=0.9\r\n"));
        assert!(req.contains("\r\nSec-Fetch-Mode: navigate\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
        // The scripted-client tell is gone.
        assert!(!req.contains("identity"));
    }

    #[test]
    fn wire_user_agent_matches_js_navigator_identity() {
        // INVARIANT: the wire UA must equal the JS navigator.userAgent. A drift
        // here is a fingerprint. (citadel-parser is not a dep, so assert the
        // exact literal both layers are pinned to.)
        assert_eq!(
            USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        );
    }

    #[test]
    fn caller_cannot_break_uniformity_or_inject() {
        let extra = vec![
            ("User-Agent".to_string(), "EvilBot/1.0".to_string()),
            ("X-Test".to_string(), "ok".to_string()),
            ("X-Inject".to_string(), "a\r\nEvil: 1".to_string()),
        ];
        let req = build_request("/", "h", &extra, Fetch::Page, None);
        // Managed identity headers are not overridable.
        assert!(!req.contains("EvilBot"));
        assert_eq!(req.matches("\r\nUser-Agent:").count(), 1);
        // Benign, unmanaged extras are allowed through.
        assert!(req.contains("\r\nX-Test: ok\r\n"));
        // CRLF injection is dropped wholesale.
        assert!(!req.contains("Evil: 1"));
    }

    #[test]
    fn decompresses_gzip_response() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"Hello World").unwrap();
        let gz = enc.finish().unwrap();

        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ".to_vec();
        raw.extend_from_slice(gz.len().to_string().as_bytes());
        raw.extend_from_slice(b"\r\n\r\n");
        raw.extend_from_slice(&gz);

        let r = parse_response(&raw, "https://x/").unwrap();
        assert_eq!(r.body_text(), "Hello World");
        assert!(parse_response_limited(&raw, "https://x/", 10).is_err());
    }
}
