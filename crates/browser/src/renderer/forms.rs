//! Form controls on isolated display lists. Edits never enter the serialized list.
mod password;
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

// Intentionally neither Clone nor Debug. Only the action enters navigation history.
pub(crate) struct Submission {
    pub url: Url,
    pub post: Option<Post>,
}

pub(crate) struct Post {
    pub document: Url,
    pub body: String,
}

#[derive(Default)]
pub(crate) struct Edits {
    passwords: HashMap<usize, String>,
    text: HashMap<usize, String>,
    checked: HashMap<usize, bool>,
    invalid: Option<usize>,
}

fn target(document: &str, action: &str, post: bool) -> Option<Url> {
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
    if post {
        if base.scheme() != "https" || !base.username().is_empty() || base.password().is_some() {
            return None;
        }
    } else {
        url.set_query(None);
    }
    url.set_fragment(None);
    (url.as_str().len() <= MAX_LINK_BYTES).then_some(url)
}

impl Edits {
    pub(crate) fn take_for_background(&mut self) -> Self {
        self.passwords.clear();
        std::mem::take(self)
    }

    fn submission(&self, content: &RenderedContent, index: usize) -> Option<Submission> {
        let submit = content.display_list.get(index)?.control.as_ref()?;
        let ControlKind::Submit { action, post } = &submit.kind else {
            return None;
        };
        let mut url = target(&content.url, action, *post)?;
        let mut body = String::new();
        let mut count = 0;
        if content.hidden_fields.len() > MAX_CONTROLS {
            return None;
        }
        let mut hidden = content
            .hidden_fields
            .iter()
            .filter(|h| h.form == submit.form)
            .peekable();
        // The final position includes fields following the last visible control.
        for i in 0..=content.display_list.len() {
            while let Some(field) = hidden.next_if(|h| h.before == i) {
                count += 1;
                if !post
                    || count > MAX_CONTROLS
                    || field.name.is_empty()
                    || field.name.len() > 256
                    || field.value.len() > MAX_VALUE_BYTES
                    || field
                        .name
                        .chars()
                        .chain(field.value.chars())
                        .any(char::is_control)
                {
                    return None;
                }
                url::form_urlencoded::Serializer::new(&mut body)
                    .append_pair(&field.name, &field.value);
                if body.len() > MAX_LINK_BYTES {
                    return None;
                }
            }
            let Some(field) = content
                .display_list
                .get(i)
                .and_then(|item| item.control.as_deref())
            else {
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
                ControlKind::Password => {
                    if !post || !field.value.is_empty() || field.name.is_empty() {
                        return None;
                    }
                    self.passwords.get(&i).unwrap_or(&field.value)
                }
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
                if *post {
                    url::form_urlencoded::Serializer::new(&mut body)
                        .append_pair(&field.name, value);
                    if body.len() > MAX_LINK_BYTES {
                        return None;
                    }
                } else {
                    url.query_pairs_mut().append_pair(&field.name, value);
                }
                if url.as_str().len() > MAX_LINK_BYTES {
                    return None;
                }
            }
        }
        if hidden.next().is_some() {
            return None;
        }
        let post = if *post {
            Some(Post {
                document: Url::parse(&content.url).ok()?,
                body,
            })
        } else {
            None
        };
        Some(Submission { url, post })
    }
}

fn password_allowed(content: &RenderedContent, field: &FormControl) -> bool {
    if !field.value.is_empty() || field.name.is_empty() {
        return false;
    }
    content.display_list.iter().any(|item| {
        let Some(button) = item.control.as_ref() else {
            return false;
        };
        let ControlKind::Submit { action, post: true } = &button.kind else {
            return false;
        };
        button.form == field.form && target(&content.url, action, true).is_some()
    })
}

impl CitadelRenderer {
    #[cfg(test)]
    pub(crate) fn test_control(&self, index: usize, input: Option<&str>) -> Message {
        Message::Control(ControlEvent {
            page: self.zkvm_content.as_ref().unwrap().0,
            index,
            change: input.map_or(Change::Submit, |value| Change::Input(value.into())),
        })
    }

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
            ControlKind::Password => {
                if !password_allowed(content, control) {
                    return text("Password entry blocked")
                        .style(iced::Color::BLACK)
                        .into();
                }
                let current = self.edits.passwords.get(&index).map_or("", String::as_str);
                let input = text_input("Password", current)
                    .secure(true)
                    .padding(6)
                    .on_input(move |value| event(Change::Input(value)));
                Element::new(password::Password(page, input.into()))
            }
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
            ControlKind::Submit { action, post } => {
                let Some(url) = target(&content.url, action, *post) else {
                    return text("Submission blocked").style(iced::Color::BLACK).into();
                };
                let caption = if self.edits.invalid == Some(index) {
                    "Check required fields and length".to_owned()
                } else {
                    let method = if *post { "POST" } else { "GET" };
                    format!(
                        "{} ({method} to {})",
                        label,
                        url.origin().ascii_serialization()
                    )
                };
                button(text(caption)).on_press(event(Change::Submit)).into()
            }
        }
    }

    pub(crate) fn update_control(&mut self, event: ControlEvent) -> Option<Submission> {
        let (page, content) = self.zkvm_content.as_ref()?;
        if *page != event.page {
            return None;
        }
        let index = event.index;
        let field = content.display_list.get(index)?.control.as_ref()?;
        match (&field.kind, event.change) {
            (ControlKind::Password, Change::Input(value)) if password_allowed(content, field) => {
                if value.len() > MAX_VALUE_BYTES || value.chars().any(char::is_control) {
                    self.edits.passwords.remove(&index);
                    return None;
                }
                self.edits.passwords.insert(index, value);
            }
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
                if url.is_some() {
                    self.edits.passwords.clear();
                }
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
    fn post_hidden_fields_are_ordered_redacted_and_scoped() {
        let content = page(
            r#"<form method="POST"><input type="hidden" name="other" value="unrelated"></form>
        <form method="post" action="/login"><input type="hidden" name="csrf" value="synthetic&amp;one">
        <input name="user" value="a"><input disabled type="hidden" name="skip" value="ignored">
        <button name="go" value="1">Go</button><input type="HIDDEN" name="csrf" value="second"></form>"#,
        );
        assert_eq!(content.display_list.len(), 2);
        assert!(!format!("{content:?}").contains("synthetic"));
        assert!(!serde_json::to_string(&content.display_list)
            .unwrap()
            .contains("synthetic"));
        let mut wire: RenderedContent =
            serde_json::from_slice(&serde_json::to_vec(&content).unwrap()).unwrap();
        let edits = Edits::default();
        let submission = edits.submission(&wire, 1).unwrap();
        assert_eq!(submission.url.as_str(), "https://example.org/login");
        assert_eq!(
            submission.post.unwrap().body,
            "csrf=synthetic%26one&user=a&go=1&csrf=second"
        );
        wire.hidden_fields.last_mut().unwrap().before = usize::MAX;
        assert!(edits.submission(&wire, 1).is_none());
        let invalid = page(&format!(
            r#"<form method="post"><button>Submit</button><input type="hidden" name="csrf" value="{}"></form>"#,
            "x".repeat(MAX_VALUE_BYTES + 1)
        ));
        assert!(invalid.display_list.is_empty());
    }

    #[test]
    fn post_preserves_action_query_and_keeps_edits_out_of_display_data() {
        let content = page(
            r#"<form method="PoSt" action="/save?mode=1#frag">
            <input name="user" value="one"><input type="password" name="p" required value="discard">
            <button name="send" value="yes">Send</button></form>"#,
        );
        assert!(!serde_json::to_string(&content).unwrap().contains("discard"));
        let mut renderer = CitadelRenderer::new();
        renderer.set_zkvm_content(content);
        let page = renderer.zkvm_content.as_ref().unwrap().0;
        let event = |index, change| ControlEvent {
            page,
            index,
            change,
        };
        let submit = event(2, Change::Submit);
        assert!(renderer.update_control(submit.clone()).is_none());
        let edit = event(1, Change::Input("a &Δ".into()));
        assert!(!format!("{edit:?}").contains('Δ'));
        renderer.update_control(edit);
        assert!(!serde_json::to_string(&renderer.zkvm_content)
            .unwrap()
            .contains('Δ'));
        let submission = renderer.update_control(submit.clone()).unwrap();
        assert_eq!(submission.url.as_str(), "https://example.org/save?mode=1");
        let post = submission.post.unwrap();
        assert_eq!(post.document.as_str(), "https://example.org/docs/page");
        assert_eq!(post.body, "user=one&p=a+%26%CE%94&send=yes");
        assert!(renderer.update_control(submit).is_none());
    }

    #[test]
    fn passwords_require_a_valid_post_and_cannot_be_downgraded() {
        let mut content = page(
            r#"<form method="post"><input type="password" name="p" required><button>Go</button></form>"#,
        );
        let mut renderer = CitadelRenderer::new();
        for url in [
            "file:///tmp/example",
            "http://example.org/",
            "https://u@example.org/",
        ] {
            content.url = url.into();
            renderer.set_zkvm_content(content.clone());
            let Message::Control(edit) = renderer.test_control(0, Some("ignored")) else {
                panic!()
            };
            renderer.update_control(edit);
            assert!(renderer.edits.passwords.is_empty());
        }
        content.url = "https://example.org/".into();
        let mut edits = Edits::default();
        edits.passwords.insert(0, "synthetic".into());
        for (action, post) in [
            ("/send", false),
            ("//other.example", true),
            ("http://example.org/", true),
        ] {
            content.display_list[1].control.as_mut().unwrap().kind = ControlKind::Submit {
                action: action.into(),
                post,
            };
            assert!(edits.submission(&content, 1).is_none());
        }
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
            renderer
                .update_control(submit.clone())
                .unwrap()
                .url
                .as_str(),
            "https://example.org/find?q=x+%26+%CE%94&tag=a&go=yes"
        );
        renderer.update_control(event(2, Change::Toggle(true)));
        assert_eq!(
            renderer.update_control(submit.clone()).unwrap().url.query(),
            Some("q=x+%26+%CE%94&tag=a&tag=on&go=yes")
        );
        renderer.set_zkvm_content(content);
        assert!(renderer.update_control(submit).is_none());
        assert!(renderer.edits.text.is_empty());
    }

    #[test]
    fn unsupported_controls_and_post_are_not_reinterpreted_as_get() {
        let content = page(
            r#"<form method="POST" enctype="multipart/form-data"><input name="x"><button>Post</button></form>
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
            assert!(target("https://example.org/", action, false).is_none());
        }
        let content = page(r#"<form><input name="x"><input name="y"><button>Go</button></form>"#);
        let mut edits = Edits::default();
        edits.text.insert(0, "&".repeat(MAX_VALUE_BYTES));
        edits.text.insert(1, "&".repeat(MAX_VALUE_BYTES));
        assert!(edits.submission(&content, 2).is_none());
    }
}
