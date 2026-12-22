use citadel_tabs::{render_in_isolation, RenderRequest, RenderedContent};

fn render(html: &str) -> RenderedContent {
    render_in_isolation(&RenderRequest {
        url: "https://example.org/".into(),
        html: html.into(),
        viewport_width: 1024.0,
        enable_scripts: false,
    })
}

#[test]
fn reading_flow_hides_both_paragraphs_without_losing_visible_content() {
    let page = render(include_str!("../../../tests/rendering_flow.html"));
    assert!(page
        .display_list
        .iter()
        .any(|item| item.text == "Reading flow"));
    assert!(page
        .display_list
        .iter()
        .any(|item| item.text == "Route map"));
    assert!(!page
        .display_list
        .iter()
        .any(|item| item.text.contains("should be hidden")));
}

#[test]
fn suppressed_subtrees_leave_no_runs_targets_or_spacing() {
    let page = render(
        r#"<style>.off {display:none} #on {display:block}</style>
        <p>One<span hidden="false">omit</span><div-hidden hidden>omit</div-hidden>Two</p>
        <div class="off"><a href="/omit">omit</a><img src="/omit" alt="omit"></div>
        <span class="off"><img src="/omit"></span>
        <a href="/keep">Link<b class="off">omit</b></a>
        <p class="off" id="on">Three</p>"#,
    );
    let expected = render(r#"<p>OneTwo</p><a href="/keep">Link</a><p>Three</p>"#);
    assert_eq!(
        serde_json::to_value(&page.display_list).unwrap(),
        serde_json::to_value(&expected.display_list).unwrap()
    );
    assert!(page.images.is_empty());
    assert_eq!(page.height, expected.height);
}

#[test]
fn hidden_form_sections_preserve_only_supported_post_fields() {
    let page = render(
        r#"<style>.off {display:none}</style>
        <form method="post"><input name="visible">
        <div hidden><input type="hidden" name="first" value="one">
        <input name="omit" value="omit"><button>omit</button>
        <fieldset disabled><input type="hidden" name="omit"></fieldset></div>
        <input class="off" type="hidden" name="second" value="two">
        <button class="off">omit</button><button>Send<span hidden>omit</span></button></form>
        <form><div hidden><input type="hidden" name="omit"></div></form>"#,
    );
    assert_eq!(page.display_list.len(), 2);
    assert_eq!(page.display_list[1].text, "Send");
    assert_eq!(page.hidden_fields.len(), 2);
    assert_eq!(page.hidden_fields[0].name, "first");
    assert_eq!(page.hidden_fields[1].name, "second");
    assert!(page.hidden_fields.iter().all(|f| f.before == 1));
    assert!(!serde_json::to_string(&page).unwrap().contains("omit"));
}

#[test]
fn inline_display_does_not_confuse_quoted_values_with_declarations() {
    let page = render(
        r#"<p style="color:red; DISPLAY: none !important; display:block">omit</p>
        <p style="content:';display:none;'; color:red">keep</p>
        <p style="display:none;display:block">also keep</p>"#,
    );
    assert_eq!(
        page.display_list
            .iter()
            .map(|item| item.text.as_str())
            .collect::<Vec<_>>(),
        ["keep", "also keep"]
    );
}

#[test]
fn display_respects_source_order_and_important() {
    let page = render(
        r#"<style>
        .long-name { display:none } .on { display:block }
        .off { display:none !important }
        </style>
        <p class="long-name on">later rule</p>
        <p class="off" style="display:block">omit</p>
        <p class="off" style="display:block !important">inline override</p>"#,
    );
    assert_eq!(
        page.display_list
            .iter()
            .map(|item| item.text.as_str())
            .collect::<Vec<_>>(),
        ["later rule", "inline override"]
    );
}
