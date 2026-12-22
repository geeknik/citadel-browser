//! HTML parsing implementation for Citadel, focusing on security and privacy.

mod tree_sink;

// Re-export necessary types from html5ever
use html5ever::{parse_document, tendril::TendrilSink};

use crate::dom::Dom;
use crate::error::ParserError;
use crate::security::SecurityContext;
use std::default::Default;
use std::io::{ErrorKind, Read};
use std::sync::Arc;

/// Parse an HTML string into a DOM tree. The document is at depth zero.
/// All elements, including implicit html5ever wrappers, count toward the limit.
pub fn parse_html(html: &str, security_context: Arc<SecurityContext>) -> Result<Dom, ParserError> {
    parse_reader(html.as_bytes(), security_context, false)
}

/// For isolated layout only. Retained form metadata is untrusted, including
/// action URLs. Never serialize the resulting DOM as sanitized HTML.
pub fn parse_for_display(
    html: &str,
    security_context: Arc<SecurityContext>,
) -> Result<Dom, ParserError> {
    parse_reader(html.as_bytes(), security_context, true)
}

/// Parses an HTML document from a reader.
pub fn parse_html_from_reader<R: Read>(
    input: R,
    security_context: Arc<SecurityContext>,
) -> Result<Dom, ParserError> {
    parse_reader(input, security_context, false)
}

fn parse_reader(
    mut input: impl Read,
    security_context: Arc<SecurityContext>,
    for_display: bool,
) -> Result<Dom, ParserError> {
    let mut sink = tree_sink::HtmlTreeSink::new(security_context);
    sink.for_display = for_display;
    let mut parser = parse_document(sink, Default::default()).from_utf8();

    // Limit work after a rejected insertion to the remainder of this chunk.
    // Keep the decoder alive across reads for split UTF-8 sequences.
    let mut buffer = [0; 8192];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return parser.finish(),
            Ok(n) => parser.process(buffer[..n].into()),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(ParserError::IoError(e.to_string())),
        }
        if let Some(error) = parser.inner_sink.tokenizer.sink.sink.error.take() {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_stops_after_depth_error() {
        let input = "<div>".repeat(10_000);
        let mut remaining = input.as_bytes();
        let result = parse_html_from_reader(&mut remaining, Arc::new(SecurityContext::new(4)));
        assert!(matches!(result, Err(ParserError::NestingTooDeep(4))));
        assert!(!remaining.is_empty());
    }

    #[test]
    fn reader_decodes_utf8_across_reads() {
        let bytes = "<p>café</p>".as_bytes();
        let input = bytes[..7].chain(&bytes[7..]);
        let dom = parse_html_from_reader(input, Arc::new(SecurityContext::new(3))).unwrap();
        assert_eq!(dom.get_text_content(), "café");
    }

    #[test]
    fn form_metadata_is_scoped_to_isolated_layout() {
        let html = r#"<p hidden="discard" style="background:url(/discard); display:none">text</p><form method="post" enctype="multipart/form-data" target="_blank"><input type="password" value="discard" onclick="bad"></form>"#;
        let context = Arc::new(SecurityContext::new(15));
        let ordinary = parse_html(html, context.clone()).unwrap();
        let display = parse_for_display(html, context).unwrap();
        let attr = |dom: &Dom, tag: &str, key: &str| {
            let node = dom.query_selector(tag).unwrap();
            let guard = node.read().unwrap();
            guard.as_element().unwrap().get_attribute(key)
        };
        assert_eq!(attr(&ordinary, "p", "hidden"), None);
        assert_eq!(attr(&ordinary, "p", "style"), None);
        assert_eq!(attr(&display, "p", "hidden").as_deref(), Some(""));
        assert_eq!(
            attr(&display, "p", "style").as_deref(),
            Some("display:none")
        );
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
