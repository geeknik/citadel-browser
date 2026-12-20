//! GET controls on isolated display lists. Edits never enter the serialized list.
use super::CitadelRenderer;
use crate::app::Message;
use citadel_tabs::zkvm_renderer::{
    ControlKind, FormControl, MAX_CONTROLS, MAX_LINK_BYTES, MAX_VALUE_BYTES,
};
use citadel_tabs::RenderedContent;
use iced::{
    widget::{button, checkbox, text, text_input},
    Element,
};
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
enum Change {
    Input(String),
    Toggle(bool),
    Submit,
}

#[derive(Clone)]
pub struct ControlEvent {
    page: Uuid,
    index: usize,
    change: Change,
}

impl std::fmt::Debug for ControlEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlEvent(redacted)")
    }
}

#[derive(Default)]
pub(crate) struct Edits {
    text: HashMap<usize, String>,
    checked: HashMap<usize, bool>,
    invalid: Option<usize>,
}

fn target(document: &str, action: &str) -> Option<Url> {
    if document.len() > MAX_LINK_BYTES
        || action.len() > MAX_LINK_BYTES
        || action.contains('\\')
        || action.chars().any(char::is_control)
    {
        return None;
    }
    let base = Url::parse(document).ok()?;
    let mut url = base.join(action.trim()).ok()?;
    // Local fixtures can explicitly target HTTPS. Web forms stay on their origin.
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || (base.scheme() != "file" && base.origin() != url.origin())
    {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    (url.as_str().len() <= MAX_LINK_BYTES).then_some(url)
}

impl Edits {
    fn submission(&self, content: &RenderedContent, index: usize) -> Option<Url> {
        let submit = content.display_list.get(index)?.control.as_ref()?;
        let ControlKind::Submit { action } = &submit.kind else {
            return None;
        };
        let mut url = target(&content.url, action)?;
        let mut count = 0;
        for (i, item) in content.display_list.iter().enumerate() {
            let Some(field) = item.control.as_deref() else {
                continue;
            };
            if field.form != submit.form {
                continue;
            }
            count += 1;
            if count > MAX_CONTROLS
                || field.name.len() > 256
                || field.name.chars().any(char::is_control)
            {
                return None;
            }
            let value = match field.kind {
                ControlKind::Text => self.text.get(&i).unwrap_or(&field.value),
                ControlKind::Checkbox { checked } => {
                    if !self.checked.get(&i).copied().unwrap_or(checked) {
                        if field.required {
                            return None;
                        }
                        continue;
                    }
                    &field.value
                }
                ControlKind::Submit { .. } if i == index => &field.value,
                ControlKind::Submit { .. } => continue,
            };
            if value.len() > MAX_VALUE_BYTES
                || value.chars().any(char::is_control)
                || (field.required && value.is_empty())
            {
                return None;
            }
            if !field.name.is_empty() {
                url.query_pairs_mut().append_pair(&field.name, value);
                if url.as_str().len() > MAX_LINK_BYTES {
                    return None;
                }
            }
        }
        Some(url)
    }
}

impl CitadelRenderer {
    pub(super) fn control_widget(
        &self,
        index: usize,
        control: &FormControl,
        label: &str,
    ) -> Element<'_, Message> {
        let Some((page, content)) = &self.zkvm_content else {
            return text("").into();
        };
        let page = *page;
        let event = move |change| {
            Message::Control(ControlEvent {
                page,
                index,
                change,
            })
        };
        match &control.kind {
            ControlKind::Text => {
                let current = self.edits.text.get(&index).unwrap_or(&control.value);
                text_input(label, current)
                    .padding(6)
                    .on_input(move |value| event(Change::Input(value)))
                    .into()
            }
            ControlKind::Checkbox { checked } => {
                let current = self.edits.checked.get(&index).unwrap_or(checked);
                checkbox(label.to_owned(), *current)
                    .on_toggle(move |value| event(Change::Toggle(value)))
                    .into()
            }
            ControlKind::Submit { action } => {
                let Some(url) = target(&content.url, action) else {
                    return text("Submission blocked").style(iced::Color::BLACK).into();
                };
                let caption = if self.edits.invalid == Some(index) {
                    "Check required fields and length".to_owned()
                } else {
                    format!("{} (GET to {})", label, url.origin().ascii_serialization())
                };
                button(text(caption)).on_press(event(Change::Submit)).into()
            }
        }
    }

    pub(crate) fn update_control(&mut self, event: ControlEvent) -> Option<Url> {
        let (page, content) = self.zkvm_content.as_ref()?;
        if *page != event.page {
            return None;
        }
        let index = event.index;
        let field = content.display_list.get(index)?.control.as_ref()?;
        match (&field.kind, event.change) {
            (ControlKind::Text, Change::Input(value))
                if value.len() <= MAX_VALUE_BYTES && !value.chars().any(char::is_control) =>
            {
                self.edits.text.insert(index, value);
            }
            (ControlKind::Checkbox { .. }, Change::Toggle(value)) => {
                self.edits.checked.insert(index, value);
            }
            (ControlKind::Submit { .. }, Change::Submit) => {
                let url = self.edits.submission(content, index);
                self.edits.invalid = url.is_none().then_some(index);
                return url;
            }
            _ => return None,
        }
        self.edits.invalid = None;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use citadel_tabs::{render_in_isolation, RenderRequest};

    fn page(html: &str) -> RenderedContent {
        render_in_isolation(&RenderRequest {
            url: "https://example.org/docs/page".into(),
            html: html.into(),
            viewport_width: 640.0,
            enable_scripts: false,
        })
    }

    #[test]
    fn get_preserves_field_order_and_only_includes_the_clicked_form() {
        let content = page(
            r#"<form action="../find?old=1" method="GET">
            <input name="q" required><input name="tag" type="checkbox" value="a" checked>
            <input name="tag" type="checkbox"><input name="skip" disabled>
            <button name="go" value="yes">Find</button><input type="submit" name="other">
            </form><form><input name="unrelated" value="ignore"><button>Other</button></form>"#,
        );
        let mut renderer = CitadelRenderer::new();
        renderer.set_zkvm_content(content.clone());
        let page = renderer.zkvm_content.as_ref().unwrap().0;
        let event = |index, change| ControlEvent {
            page,
            index,
            change,
        };
        assert!(renderer.update_control(event(3, Change::Submit)).is_none());
        let edit = event(0, Change::Input("x & Δ".into()));
        assert!(!format!("{edit:?}").contains('Δ'));
        renderer.update_control(edit);
        let submit = event(3, Change::Submit);
        assert_eq!(
            renderer.update_control(submit.clone()).unwrap().as_str(),
            "https://example.org/find?q=x+%26+%CE%94&tag=a&go=yes"
        );
        renderer.update_control(event(2, Change::Toggle(true)));
        assert_eq!(
            renderer.update_control(submit.clone()).unwrap().query(),
            Some("q=x+%26+%CE%94&tag=a&tag=on&go=yes")
        );
        renderer.set_zkvm_content(content);
        assert!(renderer.update_control(submit).is_none());
        assert!(renderer.edits.text.is_empty());
    }

    #[test]
    fn unsupported_controls_and_post_are_not_reinterpreted_as_get() {
        let content = page(
            r#"<form method="POST"><input name="x"><button>Post</button></form>
            <form action="javascript:void(0)"><button>Unsafe</button></form>
            <form><input type="password" value="discard"><input type="hidden" value="discard">
            <fieldset disabled><input name="disabled"></fieldset>
            <button formmethod="post">Override</button><button>Allowed</button></form>"#,
        );
        let controls: Vec<_> = content
            .display_list
            .iter()
            .filter_map(|item| item.control.as_ref())
            .collect();
        assert_eq!(controls.len(), 1);
        assert!(matches!(controls[0].kind, ControlKind::Submit { .. }));
        assert!(!serde_json::to_string(&content).unwrap().contains("discard"));
    }

    #[test]
    fn reject_unsafe_actions_and_oversized_encoded_queries() {
        for action in [
            "http://example.org",
            "//other.example/",
            "https://user@example.org/",
            "file:///tmp/test",
            "javascript:void(0)",
            "https://example.org:8443",
            "/a\nb",
        ] {
            assert!(target("https://example.org/", action).is_none());
        }
        let content = page(r#"<form><input name="x"><input name="y"><button>Go</button></form>"#);
        let mut edits = Edits::default();
        edits.text.insert(0, "&".repeat(MAX_VALUE_BYTES));
        edits.text.insert(1, "&".repeat(MAX_VALUE_BYTES));
        assert!(edits.submission(&content, 2).is_none());
    }
}
