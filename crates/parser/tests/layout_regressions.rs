use citadel_parser::{security::SecurityContext, CitadelLayoutEngine, CssParser, Dom, LayoutSize};
use std::sync::Arc;

fn engine() -> CitadelLayoutEngine {
    CitadelLayoutEngine::new(Arc::new(SecurityContext::new(10)))
}

#[test]
fn siblings_flow_from_the_document_root_using_current_viewport_units() {
    let mut dom = Dom::new();
    let first = dom.create_element("section");
    let second = dom.create_element("section");
    dom.append_child(&dom.root(), first.clone());
    dom.append_child(&dom.root(), second.clone());
    let first_id = first.read().unwrap().id();
    let second_id = second.read().unwrap().id();
    let css = CssParser::new(Default::default(), Default::default())
        .parse_stylesheet("section { display: block; width: 50vw; height: 10vh; }")
        .unwrap();
    let mut engine = engine();
    for (width, height) in [(1200.0, 900.0), (500.0, 400.0)] {
        let result = engine
            .compute_layout(&dom, &css, LayoutSize::new(width, height))
            .unwrap();
        let a = &result.node_layouts[&first_id];
        let b = &result.node_layouts[&second_id];
        assert_eq!(a.width, width / 2.0);
        assert_eq!(a.height, height / 10.0);
        assert_eq!(b.y, a.height);
    }
}

#[test]
fn cache_tracks_declaration_values_and_class_changes() {
    let mut dom = Dom::new();
    let node = dom.create_element("section");
    node.write()
        .unwrap()
        .set_attribute("class", "wide")
        .unwrap();
    let id = node.read().unwrap().id();
    dom.append_child(&dom.root(), node.clone());
    let mut css = CssParser::new(Default::default(), Default::default())
        .parse_stylesheet(".wide { width: 300px; } .narrow { width: 80px; }")
        .unwrap();
    let mut engine = engine();
    let viewport = LayoutSize::new(800.0, 600.0);
    let initial = engine.compute_layout(&dom, &css, viewport.clone()).unwrap();
    assert_eq!(initial.node_layouts[&id].width, 300.0);
    css.rules[0].declarations[0].value = "240px".into();
    let changed = engine.compute_layout(&dom, &css, viewport.clone()).unwrap();
    assert_eq!(changed.node_layouts[&id].width, 240.0);
    node.write()
        .unwrap()
        .set_attribute("class", "narrow")
        .unwrap();
    let narrow = engine.compute_layout(&dom, &css, viewport.clone()).unwrap();
    assert_eq!(narrow.node_layouts[&id].width, 80.0);
    let repeated = engine.compute_layout(&dom, &css, viewport).unwrap();
    assert_eq!(repeated.cache_key, narrow.cache_key);
    assert_eq!(engine.get_performance_stats().total_layouts, 3);
}

#[test]
fn selectors_preserve_document_order_and_class_boundaries() {
    let mut dom = Dom::new();
    let first = dom.create_element("span");
    let last = dom.create_element("span");
    let section = dom.create_element("section");
    first.write().unwrap().set_attribute("id", "café").unwrap();
    first
        .write()
        .unwrap()
        .set_attribute("class", "a\tb")
        .unwrap();
    last.write().unwrap().set_attribute("class", "b").unwrap();
    dom.append_child(&dom.root(), section.clone());
    dom.append_child(&section, first.clone());
    dom.append_child(&dom.root(), last.clone());

    for selector in ["SPAN", ".b", "#café"] {
        assert!(Arc::ptr_eq(&dom.query_selector(selector).unwrap(), &first));
    }
    assert!(dom.query_selector(".a b").is_none());
    let matches = dom.query_selector_all(".b");
    assert_eq!(matches.len(), 2);
    assert!(Arc::ptr_eq(&matches[0], &first));
    assert!(Arc::ptr_eq(&matches[1], &last));
}

#[test]
fn fractional_viewports_and_cache_limits_are_respected() {
    let dom = Dom::default();
    let mut engine = engine();
    let sheet = citadel_parser::CitadelStylesheet::new(Arc::new(SecurityContext::new(10)));
    for width in [800.0, 800.25, 800.5, 800.75] {
        let result = engine
            .compute_layout(&dom, &sheet, LayoutSize::new(width, 600.0))
            .unwrap();
        let fresh = citadel_parser::compute_layout(&dom, &sheet, width, 600.0).unwrap();
        assert_eq!(result.document_size.width, fresh.document_size.width);
        assert_eq!(result.cache_key, fresh.cache_key);
    }
    assert_eq!(engine.get_performance_stats().cache_entries, 4);
    engine.set_max_cache_size(1);
    assert_eq!(engine.get_performance_stats().cache_entries, 1);
    engine.set_max_cache_size(0);
    engine
        .compute_layout(&dom, &sheet, LayoutSize::new(800.0, 600.0))
        .unwrap();
    assert_eq!(engine.get_performance_stats().cache_entries, 0);
}

#[test]
fn hidden_text_does_not_set_parent_height() {
    let mut dom = Dom::new();
    let parent = dom.create_element("section");
    let hidden = dom.create_element("span");
    dom.append_text(&hidden, "Hidden text".into());
    dom.append_child(&parent, hidden);
    dom.append_child(&dom.root(), parent.clone());
    let id = parent.read().unwrap().id();
    let css = CssParser::new(Default::default(), Default::default())
        .parse_stylesheet("section { display: block; } span { display: none; }")
        .unwrap();
    let result = citadel_parser::compute_layout(&dom, &css, 800.0, 600.0).unwrap();
    assert_eq!(result.node_layouts[&id].height, 0.0);
}
