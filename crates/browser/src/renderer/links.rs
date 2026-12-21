//! Turn untrusted display-list references into desktop navigation targets.
use citadel_tabs::{zkvm_renderer::MAX_LINK_BYTES, DisplayKind, RenderedContent};
use url::Url;

// A long base path repeated across many short relative references can amplify
// the size of the display list. Leave excess links as inert text.
const MAX_TARGET_BYTES: usize = 1024 * 1024;

fn resolve(base: &Url, href: &str) -> Option<String> {
    if href.len() > MAX_LINK_BYTES || href.contains('\\') || href.chars().any(char::is_control) {
        return None;
    }
    let href = href.trim();
    if href.is_empty() {
        return None;
    }
    let mut target = base.join(href).ok()?;
    if target.scheme() == "http" {
        target.set_scheme("https").ok()?;
    }
    if target.scheme() != "https"
        || target.host().is_none()
        || !target.username().is_empty()
        || target.password().is_some()
        || target.as_str().len() > MAX_LINK_BYTES
    {
        return None;
    }
    Some(target.into())
}

/// Resolve once on installation. The same canonical value is displayed and followed.
pub(super) fn prepare(content: &mut RenderedContent) {
    let base = (content.url.len() <= MAX_LINK_BYTES)
        .then(|| Url::parse(&content.url).ok())
        .flatten()
        .filter(|url| matches!(url.scheme(), "https" | "http" | "file"));
    let mut remaining = MAX_TARGET_BYTES;
    for item in &mut content.display_list {
        let Some(href) = item.href.take() else {
            continue;
        };
        if item.kind != DisplayKind::Link || remaining == 0 {
            continue;
        }
        if let Some(target) = base.as_ref().and_then(|url| resolve(url, &href)) {
            if target.len() <= remaining {
                remaining -= target.len();
                item.href = Some(target);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_references_use_the_document_url() {
        let base = Url::parse("https://example.org/docs/chapter/page?q=1").unwrap();
        for (href, expected) in [
            ("../index", "https://example.org/docs/index"),
            ("/about", "https://example.org/about"),
            ("?q=2", "https://example.org/docs/chapter/page?q=2"),
            ("//other.example/path", "https://other.example/path"),
            ("http://other.example/a b", "https://other.example/a%20b"),
            ("next#intro", "https://example.org/docs/chapter/next#intro"),
        ] {
            assert_eq!(resolve(&base, href).as_deref(), Some(expected));
        }
    }

    #[test]
    fn unsafe_or_oversized_targets_are_inert_even_if_the_boundary_missed_them() {
        let base = Url::parse("https://example.org/docs/").unwrap();
        for href in [
            "",
            "  ",
            "data:text/plain,hi",
            "jAvAsCrIpT:void(0)",
            "java\nscript:void(0)",
            "file:///tmp/test",
            "about:blank",
            "mailto:test@example.org",
            "ftp://example.org/",
            "https://user:pass@example.org/",
            "//user@host.example/",
            "https://[",
            "/a\\b",
            &"x".repeat(MAX_LINK_BYTES),
            &"x".repeat(MAX_LINK_BYTES + 1),
        ] {
            assert!(resolve(&base, href).is_none());
        }
        let local = Url::parse("file:///tmp/test.html").unwrap();
        assert!(resolve(&local, "../other.html").is_none());
        assert_eq!(
            resolve(&local, "https://example.org/").as_deref(),
            Some("https://example.org/")
        );
    }

    #[test]
    fn clicks_are_bound_to_an_installed_page_and_link_item() {
        use super::super::CitadelRenderer;
        use citadel_tabs::{render_in_isolation, RenderRequest};
        let content = render_in_isolation(&RenderRequest {
            url: "https://example.org/docs/chapter/".into(),
            html: r#"<p>Before <span><em><a href="../next"><b>Next</b></a></em></span> after</p>
                <a href="javascript:void(0)">Blocked</a>"#
                .into(),
            viewport_width: 640.0,
            enable_scripts: false,
        });
        let mut renderer = CitadelRenderer::new();
        renderer.set_zkvm_content(content.clone());
        let (id, page) = renderer.zkvm_content.as_ref().unwrap();
        let id = *id;
        assert_eq!(
            page.display_list
                .iter()
                .map(|item| item.text.as_str())
                .collect::<Vec<_>>(),
            ["Before", "Next", "after", "Blocked"]
        );
        assert_eq!(
            renderer.link_target(id, 1),
            Some("https://example.org/docs/next")
        );
        for index in [0, 2, 3, usize::MAX] {
            assert_eq!(renderer.link_target(id, index), None);
        }
        renderer.set_zkvm_content(content);
        assert_eq!(renderer.link_target(id, 1), None);
        renderer.clear_zkvm_content();
        assert_eq!(renderer.link_target(id, 1), None);
    }
}
