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

#[test]
fn original_fixture_preserves_container_scope_and_heading_rule() {
    let items = render(include_str!("../../../test_rendering.html"));
    let index = |label: &str| items.iter().position(|i| i.text == label).unwrap();
    let heading = &items[index("Citadel Browser Rendering Test")];
    assert!(heading
        .boxes
        .iter()
        .any(|b| b.bottom_rule == Some((2.0, [0, 122, 204]))));
    let features = &items[index("Features Being Tested:")];
    let highlight = features
        .boxes
        .iter()
        .find(|b| b.background == Some([255, 255, 153]))
        .unwrap();
    assert_eq!(highlight.end, index("Browser Information"));
    assert_eq!(highlight.padding, 10.0);
    assert!(items[index("HTML parsing")].x > features.x);
    assert!(items[index("Browser Information")].x < features.x);
}

#[test]
fn nested_ranges_share_first_run_without_changing_link_indices() {
    let items = render(
        r#"<style>.outer {border: 3px solid #123456} .inner {padding: 5px}</style>
        <div class="outer"><p hidden>skip</p><div class="inner"><a href="/next">A</a></div><p>B</p></div><p>C</p>"#,
    );
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].href.as_deref(), Some("/next"));
    let boxes = &items[0].boxes;
    assert_eq!(boxes.len(), 2);
    assert_eq!(boxes[0].end, 1);
    assert_eq!(boxes[1].end, 2);
    assert_eq!(boxes[1].border_color, Some([18, 52, 86]));
    assert_eq!([items[0].x, items[1].x, items[2].x], [8.0, 3.0, 0.0]);
}

#[test]
fn malformed_rules_and_empty_boxes_do_not_spill_onto_siblings() {
    let items = render("<style>div {padding:12px} p {border-bottom:2px solid red extra; border: -5px solid blue}</style><div hidden>X</div><div></div><p>Y</p>");
    assert_eq!(items.len(), 1);
    assert!(items[0].boxes.is_empty());
}
