//! In-memory, single-origin cookie storage. Only the tab owns the jar.
//! All cookies are network-only, including those without HttpOnly.
use chrono::{NaiveDateTime, Utc};
use citadel_networking::http::CookieSession;
use std::sync::{Arc, Mutex, Weak};
use url::{Origin, Url};
use uuid::Uuid;

#[derive(Default)]
pub(crate) struct TabSession(Arc<Mutex<Jar>>);

#[derive(Clone, Debug, Default)]
pub(crate) struct Navigation {
    jar: Weak<Mutex<Jar>>,
    id: Uuid,
}

#[derive(Default)]
struct Jar {
    current: Option<Uuid>,
    origin: Option<Origin>,
    cookies: Vec<Cookie>,
}

struct Cookie {
    name: String,
    value: String,
    path: String,
    expires: Option<i64>,
}

impl TabSession {
    pub(crate) fn begin(&self, id: Uuid, url: &Url) -> Navigation {
        if let Ok(mut jar) = self.0.lock() {
            jar.current = Some(id);
            jar.select(url);
        }
        Navigation {
            jar: Arc::downgrade(&self.0),
            id,
        }
    }

    pub(crate) fn stop(&self) {
        if let Ok(mut jar) = self.0.lock() {
            jar.current = None;
        }
    }
}

impl Navigation {
    fn access<T>(&self, url: &Url, operation: impl FnOnce(&mut Jar, i64) -> T) -> Option<T> {
        let owner = self.jar.upgrade()?;
        let mut jar = owner.lock().ok()?;
        if jar.current != Some(self.id) || !jar.select(url) {
            return None;
        }
        let now = Utc::now().timestamp();
        jar.purge(now);
        Some(operation(&mut jar, now))
    }
}

impl CookieSession for Navigation {
    fn header(&self, url: &Url) -> Option<String> {
        self.access(url, |jar, _| jar.header(url.path())).flatten()
    }

    fn receive(&self, url: &Url, headers: &[(String, String)]) {
        self.access(url, |jar, now| {
            for (_, value) in headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
                .take(64)
            {
                jar.store(url.path(), value, now);
            }
        });
    }
}

impl Jar {
    fn select(&mut self, url: &Url) -> bool {
        let allowed = url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none();
        let origin = allowed.then(|| url.origin());
        if self.origin != origin {
            self.cookies.clear();
            self.origin = origin;
        }
        allowed
    }

    fn purge(&mut self, now: i64) {
        self.cookies
            .retain(|c| c.expires.is_none_or(|end| end > now));
    }

    fn store(&mut self, path: &str, raw: &str, now: i64) {
        let Some(cookie) = Cookie::parse(path, raw, now) else {
            return;
        };
        let existing = self
            .cookies
            .iter()
            .position(|c| c.name == cookie.name && c.path == cookie.path);
        if cookie.expires.is_some_and(|end| end <= now) {
            if let Some(index) = existing {
                self.cookies.remove(index);
            }
        } else if let Some(index) = existing {
            self.cookies[index] = cookie;
        } else if self.cookies.len() < 64 {
            self.cookies.push(cookie);
        }
    }

    fn header(&self, path: &str) -> Option<String> {
        let mut matches: Vec<_> = self
            .cookies
            .iter()
            .filter(|c| {
                path.strip_prefix(&c.path).is_some_and(|tail| {
                    tail.is_empty() || c.path.ends_with('/') || tail.starts_with('/')
                })
            })
            .collect();
        matches.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        let mut result = String::new();
        for cookie in matches {
            if !result.is_empty() {
                result.push_str("; ");
            }
            result.push_str(&cookie.name);
            result.push('=');
            result.push_str(&cookie.value);
            if result.len() > 8192 {
                return None;
            }
        }
        (!result.is_empty()).then_some(result)
    }
}

impl Cookie {
    // Strict host-only subset. Reject Domain, ambiguous duplicates, unsupported
    // attributes and insecure cookies. All SameSite policies use exact origins.
    fn parse(request_path: &str, raw: &str, now: i64) -> Option<Self> {
        if raw.len() > 4096 || !raw.is_ascii() || raw.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        let mut parts = raw.split(';').map(str::trim);
        let (name, value) = parts.next()?.split_once('=')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value
                .bytes()
                .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
        {
            return None;
        }
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = false;
        let mut path = None;
        let mut age = None;
        let mut expires = None;
        for part in parts {
            let (key, arg) = part
                .split_once('=')
                .map_or((part, None), |(k, v)| (k, Some(v)));
            match (key.to_ascii_lowercase().as_str(), arg) {
                ("secure", None) if !secure => secure = true,
                ("httponly", None) if !http_only => http_only = true,
                ("samesite", Some(v))
                    if !same_site
                        && ["strict", "lax", "none"]
                            .iter()
                            .any(|x| v.eq_ignore_ascii_case(x)) =>
                {
                    same_site = true
                }
                ("path", Some(v)) if path.is_none() && v.starts_with('/') => path = Some(v),
                ("max-age", Some(v)) if age.is_none() && !v.starts_with('+') => {
                    age = Some(now.checked_add(v.parse::<i64>().ok()?)?);
                }
                ("expires", Some(v)) if expires.is_none() => {
                    expires = Some(
                        NaiveDateTime::parse_from_str(v, "%a, %d %b %Y %H:%M:%S GMT")
                            .ok()?
                            .and_utc()
                            .timestamp(),
                    );
                }
                _ => return None,
            }
        }
        let lower = name.to_ascii_lowercase();
        if !secure
            || (lower.starts_with("__host-") && path != Some("/"))
            || ((lower.starts_with("__http-") || lower.starts_with("__host-http-")) && !http_only)
        {
            return None;
        }
        let path = path.unwrap_or_else(|| {
            request_path
                .rsplit_once('/')
                .map(|(p, _)| p)
                .filter(|p| !p.is_empty())
                .unwrap_or("/")
        });
        if path.len() > 4096 {
            return None;
        }
        Some(Self {
            name: name.into(),
            value: value.into(),
            path: path.into(),
            expires: age.or(expires),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiration_deletion_replacement_and_path_boundaries() {
        let mut jar = Jar::default();
        jar.store(
            "/docs/page",
            "id=one; Secure; HttpOnly; Max-Age=5; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            100,
        );
        jar.store("/", "id=two; Secure; Path=/; SameSite=Lax", 100);
        jar.purge(104);
        assert_eq!(jar.header("/docs").as_deref(), Some("id=one; id=two"));
        assert_eq!(jar.header("/docs2").as_deref(), Some("id=two"));
        jar.purge(105);
        assert_eq!(jar.header("/docs/a").as_deref(), Some("id=two"));
        jar.store(
            "/",
            "id=three; Secure; Expires=Thu, 01 Jan 1970 00:02:00 GMT",
            105,
        );
        assert_eq!(jar.header("/").as_deref(), Some("id=three"));
        jar.purge(120);
        assert!(jar.header("/").is_none());
        jar.store("/", "a=1; Secure", 120);
        jar.store("/", "a=; Secure; Max-Age=0", 120);
        assert!(jar.header("/").is_none());
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_cookies_and_bounds_storage() {
        for raw in [
            "a=1",
            "a=1; Secure; Domain=example.org",
            "a=1; Secure; Path=x",
            "__Host-a=1; Secure",
            "__Http-a=1; Secure",
            "a=1; Secure; SameSite=bad",
            "a=1; Secure; Max-Age=bad",
            "a=1; Secure; Expires=bad",
            "a=1; Secure; Secure",
            "a=1\r\nX: bad; Secure",
            "a=1; Secure; Partitioned",
            "a=1; Secure; Path=/; Path=/b",
        ] {
            assert!(Cookie::parse("/", raw, 0).is_none());
        }
        let mut jar = Jar::default();
        jar.store("/", &format!("a={}; Secure", "a".repeat(4096)), 0);
        assert!(jar.cookies.is_empty());
        for n in 0..70 {
            jar.store("/", &format!("a{n}={}; Secure", "x".repeat(160)), 0);
        }
        assert_eq!(jar.cookies.len(), 64);
        assert!(jar.header("/").is_none());
    }

    #[test]
    fn redirect_hops_and_navigation_lifetimes_are_isolated() {
        let tab = TabSession::default();
        let url = Url::parse("https://example.org/login").unwrap();
        let old = tab.begin(Uuid::new_v4(), &url);
        let headers = [
            (
                "Set-Cookie".into(),
                "__Host-id=1; Secure; Path=/; HttpOnly".into(),
            ),
            ("set-cookie".into(), "theme=dark; Secure".into()),
        ];
        old.receive(&url, &headers);
        let next = tab.begin(Uuid::new_v4(), &url);
        old.receive(&url, &[("Set-Cookie".into(), "theme=wrong; Secure".into())]);
        assert!(old.header(&url).is_none());
        assert_eq!(
            next.header(&url).as_deref(),
            Some("__Host-id=1; theme=dark")
        );
        for other in [
            "https://sub.example.org/",
            "https://example.org:8443/",
            "http://example.org/",
        ] {
            next.receive(&url, &headers);
            assert!(next.header(&Url::parse(other).unwrap()).is_none());
            assert!(next.header(&url).is_none());
        }
        tab.stop();
        next.receive(&url, &headers);
        let last = tab.begin(Uuid::new_v4(), &url);
        assert!(last.header(&url).is_none());
        last.receive(&url, &headers);
        drop(tab);
        assert!(last.header(&url).is_none());
    }
}
