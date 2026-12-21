//! Exercise parser diagnostics with a thread-local subscriber, including debug events.
use citadel_parser::{parse_html, security::SecurityContext, CssParser, ParserMetrics};
use std::sync::Arc;
use tracing::{span, Event, Metadata, Subscriber};

struct CheckEvents;

impl Subscriber for CheckEvents {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn event(&self, event: &Event<'_>) {
        event.record(
            &mut |_: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                assert!(
                    !format!("{value:?}").contains("private-marker"),
                    "parser emitted page data in a tracing event"
                );
            },
        );
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[test]
fn page_text_stays_out_of_tracing() {
    tracing::subscriber::with_default(CheckEvents, || {
        let dom = parse_html(
            "<p>private-marker   café</p><p>第二</p>",
            Arc::new(SecurityContext::new(10)),
        )
        .unwrap();
        assert_eq!(dom.get_text_content(), "private-marker café 第二");
    });
}

#[test]
fn unsupported_css_stays_out_of_tracing() {
    tracing::subscriber::with_default(CheckEvents, || {
        let parser = CssParser::new(Default::default(), Arc::new(ParserMetrics::new()));
        let sheet = parser
            .parse_stylesheet("p { unknown: private-marker; }")
            .unwrap();
        assert_eq!(sheet.rules[0].declarations[0].value, "private-marker");
        sheet.compute_styles("p", &[], None);
    });
}

#[test]
fn blocked_css_is_counted_without_logging_its_value() {
    tracing::subscriber::with_default(CheckEvents, || {
        let metrics = Arc::new(ParserMetrics::new());
        let parser = CssParser::new(Default::default(), metrics.clone());
        let sheet = parser
            .parse_stylesheet("p { -moz-binding-test: private-marker; color: red; }")
            .unwrap();
        let declarations = &sheet.rules[0].declarations;
        assert_eq!(declarations.len(), 1);
        assert_eq!(declarations[0].property, "color");
        assert_eq!(
            metrics
                .sanitization_actions
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    });
}
