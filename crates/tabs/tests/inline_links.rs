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
fn reading_flow_keeps_two_distinct_targets_and_attached_punctuation() {
    let items = render(include_str!("../../../tests/rendering_flow.html"));
    let sentence = &items[1..6];
    let runs: Vec<_> = sentence
        .iter()
        .map(|run| (run.text.as_str(), run.inline_space, run.href.as_deref()))
        .collect();
    assert_eq!(
        runs,
        [
            ("Read the", None, None),
            ("field notes", Some(true), Some("#notes")),
            ("before the", Some(true), None),
            ("route map", Some(true), Some("#route")),
            (".", Some(false), None),
        ]
    );
    assert!(sentence
        .windows(2)
        .all(|w| w[0].y == w[1].y && w[0].x < w[1].x));
    assert!(items[6].y > sentence[0].y);
    assert_eq!(items[6].inline_space, None);
}

#[test]
fn whitespace_crosses_wrappers_but_stops_at_block_boundaries() {
    let items = render(
        r#"<p><a href="/a">A</a><span hidden> </span><span><a href="/b">B </a></span>C<a href="/c"> D</a>
        <a href="/e">E</a>!</p><p><a href="/f">F</a></p>"#,
    );
    let runs: Vec<_> = items
        .iter()
        .map(|item| (item.text.as_str(), item.inline_space))
        .collect();
    assert_eq!(
        runs,
        [
            ("A", None),
            ("B", Some(false)),
            ("C", Some(true)),
            ("D", Some(true)),
            ("E", Some(true)),
            ("!", Some(false)),
            ("F", None)
        ]
    );
}
