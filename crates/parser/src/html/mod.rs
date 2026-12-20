//! HTML parsing implementation for Citadel, focusing on security and privacy.

mod tree_sink;

// Re-export necessary types from html5ever
use html5ever::{parse_document, tendril::TendrilSink};

use crate::dom::Dom;
use crate::error::ParserError;
use crate::metrics::DocumentMetrics;
use crate::security::SecurityContext;
use std::default::Default;
use std::io::Cursor;
use std::sync::Arc;

/// Parse an HTML string into a DOM tree
pub fn parse_html(html: &str, security_context: Arc<SecurityContext>) -> Result<Dom, ParserError> {
    parse_string(html, security_context, false)
}

/// For isolated layout only. Retained form metadata is untrusted, including
/// action URLs. Never serialize the resulting DOM as sanitized HTML.
pub fn parse_for_display(
    html: &str,
    security_context: Arc<SecurityContext>,
) -> Result<Dom, ParserError> {
    parse_string(html, security_context, true)
}

fn parse_string(
    html: &str,
    security_context: Arc<SecurityContext>,
    display_forms: bool,
) -> Result<Dom, ParserError> {
    let metrics = Arc::new(DocumentMetrics::new());
    let mut html_sink = tree_sink::create_html_sink(security_context, metrics);
    html_sink.display_forms = display_forms;

    // Use TendrilSink trait to parse HTML
    let parser = parse_document(html_sink, Default::default());

    // Parse the HTML - parser.one() returns (Dom, QuirksMode) directly, not a Result
    let (dom, _quirks_mode) = parser.one(html);
    Ok(dom)
}

/// Parses an HTML document from a reader
pub fn parse_html_from_reader<R: std::io::Read>(
    mut input: R,
    security_context: Arc<SecurityContext>,
) -> Result<Dom, ParserError> {
    let metrics = Arc::new(DocumentMetrics::new());
    let html_sink = tree_sink::create_html_sink(security_context, metrics);

    // Read input into a buffer first
    let mut buffer = Vec::new();
    if let Err(e) = input.read_to_end(&mut buffer) {
        return Err(ParserError::IoError(e.to_string()));
    }
    let mut cursor = Cursor::new(buffer);

    // Use parse_document from html5ever, providing our custom sink
    let dom_result = parse_document(html_sink, Default::default())
        .from_utf8()
        .read_from(&mut cursor);

    // Handle potential errors from read_from
    match dom_result {
        Ok((dom, _)) => Ok(dom),
        Err(e) => Err(ParserError::HtmlParseError(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_metadata_is_scoped_to_isolated_layout() {
        let html = r#"<form method="post" enctype="multipart/form-data" target="_blank"><input type="password" value="discard" onclick="bad"></form>"#;
        let context = Arc::new(SecurityContext::new(15));
        let ordinary = parse_html(html, context.clone()).unwrap();
        let display = parse_for_display(html, context).unwrap();
        let attr = |dom: &Dom, tag: &str, key: &str| {
            let node = dom.query_selector(tag).unwrap();
            let guard = node.read().unwrap();
            guard.as_element().unwrap().get_attribute(key)
        };
        assert_eq!(attr(&ordinary, "form", "method"), None);
        assert_eq!(attr(&ordinary, "form", "enctype"), None);
        assert_eq!(
            attr(&display, "form", "enctype").as_deref(),
            Some("multipart/form-data")
        );
        assert_eq!(attr(&display, "form", "target").as_deref(), Some("_blank"));
        assert_eq!(attr(&ordinary, "input", "type"), None);
        assert_eq!(attr(&display, "form", "method").as_deref(), Some("post"));
        assert_eq!(attr(&display, "input", "type").as_deref(), Some("password"));
        assert_eq!(attr(&display, "input", "value"), None);
        assert_eq!(attr(&display, "input", "onclick"), None);
    }
}
