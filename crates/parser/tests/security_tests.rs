//! Security-focused unit tests for Citadel HTML parser
//!
//! These tests specifically target security vulnerabilities and edge cases
//! that could be exploited by malicious web content.

use citadel_parser::{parse_html, security::SecurityContext, ParserError};
use std::sync::Arc;

/// Create a test security context with reasonable defaults
fn create_test_security_context() -> Arc<SecurityContext> {
    Arc::new(SecurityContext::new(10)) // 10 max nesting depth
}

/// Create a strict security context for testing edge cases
fn create_strict_security_context() -> Arc<SecurityContext> {
    Arc::new(SecurityContext::new(5)) // Very low nesting limit
}

#[test]
fn test_basic_html_parsing() {
    let html = r#"<!DOCTYPE html>
<html>
<head>
    <title>Test Page</title>
</head>
<body>
    <h1>Hello World</h1>
    <p>This is a test.</p>
</body>
</html>"#;

    let security_context = create_test_security_context();
    let dom = parse_html(html, security_context).unwrap();
    assert_eq!(dom.get_title(), "Test Page");
    assert!(dom.get_text_content().contains("Hello World"));
}

#[test]
fn test_empty_html_document() {
    let dom = parse_html("", create_test_security_context()).unwrap();
    assert!(dom.get_text_content().is_empty());
}

#[test]
fn test_malformed_html_resilience() {
    let test_cases = [
        "<html><head><title>Test</title><body><p>Unclosed paragraph<div>Nested div</html>",
        "<html><body><p>Missing head</p></body></html>",
        "<p>Just a paragraph",
        "<",
        "<html",
        "<!DOCTYPE html><html><head></head><body></body></html>",
    ];

    let security_context = create_test_security_context();

    for html in test_cases {
        parse_html(html, security_context.clone()).expect("HTML recovery should succeed");
    }
}

#[test]
fn nesting_counts_elements_including_implicit_wrappers() {
    use citadel_parser::html::{parse_for_display, parse_html_from_reader};

    let context = create_strict_security_context();
    let parse_all = |html: &str| {
        [
            parse_html(html, context.clone()),
            parse_for_display(html, context.clone()),
            parse_html_from_reader(html.as_bytes(), context.clone()),
        ]
    };
    for result in parse_all("<div><p><b>one<!--comment--></b><i>two</i></p></div>") {
        let dom = result.unwrap();
        assert!(Arc::ptr_eq(&dom.security_context, &context));
        assert!(dom.get_text_content().contains("two"));
    }
    for html in [
        "<div><p><b><br></b></p></div>",
        "<table><tr><td>implicit tbody",
        "<body><template><div><p><b>nested",
    ] {
        for result in parse_all(html) {
            assert!(
                matches!(result, Err(ParserError::NestingTooDeep(5))),
                "{html}"
            );
        }
    }
    assert!(matches!(
        parse_html("", Arc::new(SecurityContext::new(0))),
        Err(ParserError::NestingTooDeep(0))
    ));
}

#[test]
fn test_script_and_style_handling() {
    let html = r#"<!DOCTYPE html>
<html>
<head>
    <title>Security Test</title>
    <script>
        // This should be handled securely
        alert('potential xss');
        document.location = 'http://evil.com';
    </script>
    <style>
        body { background: url('javascript:alert("xss")'); }
        @import "evil.css";
    </style>
</head>
<body>
    <h1>Safe Content</h1>
    <script src="malicious.js"></script>
    <p onclick="alert('xss')">Interactive content</p>
</body>
</html>"#;

    let security_context = create_test_security_context();
    let dom = parse_html(html, security_context).unwrap();
    let text = dom.get_text_content();
    assert!(text.contains("Safe Content"));
    assert!(text.contains("Interactive content"));
    assert!(!text.contains("alert"));
    assert!(!text.contains("evil.css"));
    let paragraph = dom.query_selector("p").unwrap();
    assert!(!paragraph
        .read()
        .unwrap()
        .as_element()
        .unwrap()
        .has_attribute("onclick"));
}

#[test]
fn test_html_entities_handling() {
    let html = r#"<!DOCTYPE html>
<html>
<head>
    <title>Entity &amp; Test</title>
</head>
<body>
    <p>&lt;script&gt;alert('encoded');&lt;/script&gt;</p>
    <p>&quot;Quotes&quot; and &apos;apostrophes&apos;</p>
    <p>&#60;&#115;&#99;&#114;&#105;&#112;&#116;&#62;</p>
    <p>&#x3C;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3E;</p>
</body>
</html>"#;

    let security_context = create_test_security_context();
    let result = parse_html(html, security_context);
    assert!(result.is_ok(), "HTML entities should be handled correctly");
}

#[test]
fn test_large_document_limits() {
    // Generate a large HTML document to test resource limits
    let mut html =
        String::from("<!DOCTYPE html><html><head><title>Large Document</title></head><body>");

    // Add 10,000 paragraphs
    for i in 0..10_000 {
        html.push_str(&format!(
            "<p>Paragraph number {} with some content to make it realistic.</p>\n",
            i
        ));
    }
    html.push_str("</body></html>");

    let security_context = create_test_security_context();
    let result = parse_html(&html, security_context);

    match result {
        Ok(dom) => assert_eq!(dom.get_elements_by_tag_name("p").len(), 10_000),
        Err(ParserError::ResourceLimitExceeded(_)) => {}
        Err(e) => panic!("Unexpected large document error: {e}"),
    }
}

#[test]
fn test_unicode_and_encoding_edge_cases() {
    let test_cases = [
        "<!DOCTYPE html><html><body><p>Unicode: 🦀 Rust</p></body></html>",
        "<!DOCTYPE html><html><body><p>中文测试</p></body></html>",
        "<!DOCTYPE html><html><body><p>العربية</p></body></html>",
        "<!DOCTYPE html><html><body><p>🚀🛡️🔒</p></body></html>",
        // Potentially problematic Unicode sequences
        "<!DOCTYPE html><html><body><p>\u{200B}\u{200C}\u{200D}</p></body></html>", // Zero-width chars
        "<!DOCTYPE html><html><body><p>\u{FEFF}</p></body></html>",                 // BOM
    ];

    let security_context = create_test_security_context();

    for (i, html) in test_cases.iter().enumerate() {
        let result = parse_html(html, security_context.clone());
        assert!(
            result.is_ok(),
            "Unicode test case {} should parse successfully",
            i
        );
    }
}

#[test]
fn test_attribute_limits() {
    // Test HTML with many attributes
    let mut html = String::from("<!DOCTYPE html><html><body><div ");

    // Add 1000 attributes
    for i in 0..1000 {
        html.push_str(&format!("attr{}='value{}' ", i, i));
    }
    html.push_str(">Content</div></body></html>");

    let security_context = create_test_security_context();
    let result = parse_html(&html, security_context);

    match result {
        Ok(dom) => {
            let div = dom.query_selector("div").unwrap();
            assert!(div.read().unwrap().element_attributes().unwrap().is_empty());
            assert_eq!(dom.get_text_content(), "Content");
        }
        Err(ParserError::ResourceLimitExceeded(_)) => {}
        Err(e) => panic!("Unexpected attribute error: {e}"),
    }
}

#[test]
fn test_concurrent_parsing() {
    use std::thread;

    let html = r#"<!DOCTYPE html>
<html>
<head><title>Concurrent Test</title></head>
<body>
    <h1>Test Content</h1>
    <p>This is being parsed concurrently.</p>
</body>
</html>"#;

    let handles: Vec<_> = (0..10)
        .map(|i| {
            let html = html.to_string();
            thread::spawn(move || {
                let security_context = create_test_security_context();
                let result = parse_html(&html, security_context);
                (i, result.is_ok())
            })
        })
        .collect();

    for handle in handles {
        let (thread_id, success) = handle.join().unwrap();
        assert!(success, "Thread {} should parse successfully", thread_id);
    }
}

#[test]
fn test_memory_safety_edge_cases() {
    // Test various edge cases that could cause memory issues
    let edge_cases = [
        "", // Empty
        "<", // Incomplete tag
        "<html", // Incomplete tag
        "<!--", // Incomplete comment
        "<![CDATA[", // Incomplete CDATA
        "<!DOCTYPE", // Incomplete doctype
        "&", // Incomplete entity
        "&#", // Incomplete numeric entity
        "&#x", // Incomplete hex entity
        "<html><body><p>Normal</p></body></html>", // Valid baseline
        // Null bytes and control characters
        "<html>\0<body>\x01<p>\x02</p></body></html>",
        // Very long tag names and attribute names  
        "<aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa></aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa><body></body></html>",
    ];

    let security_context = create_test_security_context();

    for html in edge_cases {
        parse_html(html, security_context.clone()).expect("HTML recovery should succeed");
    }
}

#[test]
fn test_child_context_cannot_raise_nesting_limit() {
    let parent = SecurityContext::new(5);
    for limit in [3, 5, 7, 10] {
        assert_eq!(
            parent.can_append_child(&SecurityContext::new(limit)),
            limit <= 5
        );
    }
}

#[test]
fn test_comment_and_processing_instruction_handling() {
    let html = r#"<!DOCTYPE html>
<!-- This is a comment with potential <script>alert('xss')</script> -->
<?xml version="1.0"?>
<html>
<head>
    <!-- Another comment -->
    <title>Comment Test</title>
</head>
<body>
    <!-- Comment in body -->
    <p>Visible content</p>
    <!-- Final comment -->
</body>
</html>"#;

    let security_context = create_test_security_context();
    let result = parse_html(html, security_context);
    assert!(result.is_ok(), "Comments and PIs should be handled safely");
}
