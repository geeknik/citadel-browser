use citadel_tabs::{render_in_isolation, DisplayItem, RenderRequest};

fn render(html: &str) -> Vec<DisplayItem> {
    render_in_isolation(&RenderRequest {
        url: "https://example.org/".into(),
        html: html.into(),
        viewport_width: 1024.0,
        enable_scripts: false,
    })
    .display_list
}

#[test]
fn reading_flow_preserves_typography_and_indentation() {
    let items = render(include_str!("../../../tests/rendering_flow.html"));
    let find = |text: &str| items.iter().find(|item| item.text == text).unwrap();
    assert!(find("bold").bold);
    assert!(find("italics").italic);
    assert!(find("monospace").monospace);
    assert_eq!(find("bold").y, find("together.").y);
    assert_eq!(find(",").inline_space, Some(false));
    assert!(find("1. First stop").y < find("2. Second stop").y);
    let pre = find("North\n    East\nSouth");
    assert!(pre.monospace);
    assert!(pre.height > 3.0 * pre.font_size);
}

#[test]
fn nested_styles_apply_only_inside_their_wrappers() {
    let items = render(r#"<p><b>A<i><a href="/next">B</a></i>C</b>D</p>"#);
    assert_eq!(items.len(), 4);
    assert!(items[0].bold && !items[0].italic);
    assert!(items[1].bold && items[1].italic);
    assert_eq!(items[1].href.as_deref(), Some("/next"));
    assert!(items[2].bold && !items[2].italic);
    assert!(!items[3].bold && !items[3].italic);
}

#[test]
fn nested_lists_count_visible_siblings_independently() {
    let items = render(
        "<ol><li>A<ul><li>B</li></ul></li><li hidden>C</li><li>D</li></ol><ol><li>E</li></ol>",
    );
    let labels: Vec<_> = items.iter().map(|item| item.text.as_str()).collect();
    assert_eq!(labels, ["1. A", "• B", "2. D", "1. E"]);
}
