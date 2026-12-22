//! Phase 2: Rendering Reality Check
//!
//! Checks HTML parsing and layout on a fixed set of public pages.
//! Reports what works, what breaks, and categorizes gaps.
//!
//! Run: cargo run -p citadel-parser --example rendering_audit

use citadel_parser::html::parse_for_display;
use citadel_parser::security::SecurityContext;
use citadel_parser::{compute_layout, parse_css, CitadelStylesheet};
use std::sync::Arc;
use std::time::Instant;

struct SiteResult {
    url: String,
    fetch_ok: bool,
    fetch_size: usize,
    parse_ok: bool,
    elements_count: usize,
    element_depth: usize,
    text_content_len: usize,
    css_rules: usize,
    layout_ok: bool,
    layout_nodes: usize,
    js_scripts_found: usize,
    errors: Vec<String>,
    duration_ms: u128,
}

fn main() {
    println!("=== Citadel Browser Rendering Reality Check ===");
    println!("Testing pipeline: fetch -> parse HTML -> parse CSS -> compute layout\n");

    let sites = vec![
        ("https://example.com", "Tier 1"),
        ("https://motherfuckingwebsite.com", "Tier 1"),
        ("https://lite.cnn.com", "Tier 1"),
        ("https://news.ycombinator.com", "Tier 2"),
        (
            "https://en.wikipedia.org/wiki/Rust_(programming_language)",
            "Tier 2",
        ),
        ("https://www.nytimes.com", "Tier 3"),
        ("https://old.reddit.com", "Tier 3"),
        ("https://coveryourtracks.eff.org", "Tier 4"),
        ("https://browserleaks.com", "Tier 4"),
    ];

    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");

    let mut results: Vec<SiteResult> = Vec::new();

    for (url, tier) in &sites {
        print!("[{}] {} ... ", tier, url);
        let start = Instant::now();
        let result = rt.block_on(test_site(url));
        let duration = start.elapsed().as_millis();

        let mut result = result;
        result.duration_ms = duration;

        if result.parse_ok && result.layout_ok {
            let status = if result.errors.is_empty()
                && result.layout_nodes > 0
                && result.text_content_len > 0
            {
                "OK"
            } else {
                "PARTIAL"
            };
            println!(
                "{status} ({} elements, depth {}, {} layout nodes, {}ms)",
                result.elements_count, result.element_depth, result.layout_nodes, duration
            );
        } else if result.fetch_ok && result.parse_ok {
            println!(
                "PARTIAL (parsed {} elements, layout failed, {}ms)",
                result.elements_count, duration
            );
        } else if result.fetch_ok {
            println!("PARSE FAIL ({}ms)", duration);
        } else {
            println!("FETCH FAIL ({}ms)", duration);
        }

        for err in &result.errors {
            println!("  ERROR: {}", err);
        }
        results.push(result);
    }

    println!("\n{}", "=".repeat(80));
    print_summary(&results);
    print_gap_analysis(&results);
}

async fn test_site(url: &str) -> SiteResult {
    let mut result = SiteResult {
        url: url.to_string(),
        fetch_ok: false,
        fetch_size: 0,
        parse_ok: false,
        elements_count: 0,
        element_depth: 0,
        text_content_len: 0,
        css_rules: 0,
        layout_ok: false,
        layout_nodes: 0,
        js_scripts_found: 0,
        errors: Vec::new(),
        duration_ms: 0,
    };

    // Step 1: Fetch via the in-house HTTPS client (no reqwest).
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(e) => {
            result.errors.push(format!("URL parse error: {}", e));
            return result;
        }
    };
    let html = match citadel_networking::https_fetch(&parsed, &[]).await {
        Ok(response) => {
            if !(200..300).contains(&response.status) {
                result.errors.push(format!("HTTP {}", response.status));
                return result;
            }
            result.fetch_ok = true;
            let text = response.body_text();
            result.fetch_size = text.len();
            text
        }
        Err(e) => {
            result.errors.push(format!("Fetch error: {}", e));
            return result;
        }
    };

    // Step 2: Parse HTML
    let dom = match parse_for_display(&html, Arc::new(SecurityContext::for_web_page())) {
        Ok(dom) => {
            result.parse_ok = true;
            result.text_content_len = dom.get_text_content().len();

            // Count actual elements and their depth, excluding text and comments.
            let mut stack = vec![(dom.root(), 0)];
            while let Some((handle, depth)) = stack.pop() {
                let node = handle.read().expect("parsed DOM node");
                let depth = if node.is_element() {
                    result.elements_count += 1;
                    result.element_depth = result.element_depth.max(depth + 1);
                    depth + 1
                } else {
                    depth
                };
                stack.extend(node.children().iter().map(|child| (child.clone(), depth)));
            }

            // Count script tags
            let scripts = dom.get_elements_by_tag_name("script");
            result.js_scripts_found = scripts.len();

            dom
        }
        Err(e) => {
            result.errors.push(format!("Parse error: {}", e));
            return result;
        }
    };

    // Step 3: Extract and parse inline CSS
    let security_context = Arc::new(SecurityContext::new(10));
    let mut combined_css = String::new();
    let style_elements = dom.get_elements_by_tag_name("style");
    for style_handle in &style_elements {
        if let Ok(node) = style_handle.read() {
            combined_css.push_str(&node.text_content());
            combined_css.push('\n');
        }
    }

    let stylesheet = if !combined_css.is_empty() {
        match parse_css(&combined_css, security_context.clone()) {
            Ok(ss) => {
                result.css_rules = ss.rules.len();
                ss
            }
            Err(e) => {
                result.errors.push(format!("CSS parse error: {}", e));
                CitadelStylesheet::new(security_context.clone())
            }
        }
    } else {
        CitadelStylesheet::new(security_context.clone())
    };

    // Step 4: Compute layout
    match compute_layout(&dom, &stylesheet, 1280.0, 800.0) {
        Ok(layout) => {
            result.layout_ok = true;
            result.layout_nodes = layout.node_layouts.len();
        }
        Err(e) => {
            result.errors.push(format!("Layout error: {}", e));
        }
    }

    result
}

fn print_summary(results: &[SiteResult]) {
    println!("\nSUMMARY");
    println!("{}", "-".repeat(80));
    println!(
        "{:<45} {:>6} {:>6} {:>6} {:>6} {:>6}",
        "URL", "Fetch", "Parse", "CSS", "Layout", "Time"
    );
    println!("{}", "-".repeat(80));

    let mut pass_count = 0;
    for r in results {
        let fetch = if r.fetch_ok { "OK" } else { "FAIL" };
        let parse = if r.parse_ok {
            format!("{}", r.elements_count)
        } else {
            "FAIL".to_string()
        };
        let css = format!("{}", r.css_rules);
        let layout = if r.layout_ok {
            format!("{}", r.layout_nodes)
        } else {
            "FAIL".to_string()
        };

        let short_url = if r.url.len() > 43 {
            format!("{}...", &r.url[..40])
        } else {
            r.url.clone()
        };
        println!(
            "{:<45} {:>6} {:>6} {:>6} {:>6} {:>4}ms",
            short_url, fetch, parse, css, layout, r.duration_ms
        );

        if r.parse_ok && r.layout_nodes > 0 && r.text_content_len > 0 {
            pass_count += 1;
        }
    }

    println!("{}", "-".repeat(80));
    println!(
        "\nPages with text and nonempty layout: {}/{} (visual fidelity untested)",
        pass_count,
        results.len()
    );
}

fn print_gap_analysis(results: &[SiteResult]) {
    println!("\nGAP ANALYSIS");
    println!("{}", "-".repeat(80));

    // Collect all errors by category
    let mut layout_gaps = Vec::new();
    let mut css_gaps = Vec::new();
    let mut fetch_gaps = Vec::new();
    let mut js_heavy_sites = Vec::new();

    for r in results {
        if !r.fetch_ok {
            fetch_gaps.push(format!(
                "{}: {}",
                r.url,
                r.errors.first().map(|s| s.as_str()).unwrap_or("unknown")
            ));
        }
        if r.parse_ok && !r.layout_ok {
            layout_gaps.push(format!(
                "{}: {}",
                r.url,
                r.errors
                    .iter()
                    .find(|e| e.contains("Layout"))
                    .map(|s| s.as_str())
                    .unwrap_or("unknown layout error")
            ));
        }
        if r.css_rules == 0 && r.parse_ok {
            css_gaps.push(format!(
                "{}: No inline CSS parsed (external stylesheets not loaded)",
                r.url
            ));
        }
        if r.js_scripts_found > 10 {
            js_heavy_sites.push(format!(
                "{}: {} script tags (JS-heavy, may render blank without execution)",
                r.url, r.js_scripts_found
            ));
        }
    }

    if !fetch_gaps.is_empty() {
        println!("\nNetwork gaps:");
        for g in &fetch_gaps {
            println!("  - {}", g);
        }
    }
    if !layout_gaps.is_empty() {
        println!("\nLayout gaps:");
        for g in &layout_gaps {
            println!("  - {}", g);
        }
    }
    if !css_gaps.is_empty() {
        println!("\nCSS gaps:");
        for g in &css_gaps {
            println!("  - {}", g);
        }
    }
    if !js_heavy_sites.is_empty() {
        println!("\nJS-heavy sites (content may require JS execution):");
        for g in &js_heavy_sites {
            println!("  - {}", g);
        }
    }

    // Summary stats
    let total_elements: usize = results.iter().map(|r| r.elements_count).sum();
    let total_text: usize = results.iter().map(|r| r.text_content_len).sum();
    let total_scripts: usize = results.iter().map(|r| r.js_scripts_found).sum();
    println!("\nAggregate stats:");
    println!("  Total elements parsed: {}", total_elements);
    println!("  Total text content: {} bytes", total_text);
    println!("  Total script tags found: {}", total_scripts);
}
