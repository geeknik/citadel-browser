//! Iced 0.12 masks secure fields but still copies selections. Allow paste only.
use crate::app::Message;
use iced::advanced::{
    clipboard, layout, mouse, renderer,
    widget::{tree, Operation, Tree},
    Clipboard, Layout, Shell, Widget,
};
use iced::{event, Element, Event, Length, Rectangle, Renderer, Size, Theme};
use uuid::Uuid;

struct PasteOnly<'a>(&'a dyn Clipboard);

impl Clipboard for PasteOnly<'_> {
    fn read(&self, kind: clipboard::Kind) -> Option<String> {
        self.0.read(kind)
    }

    fn write(&mut self, _: clipboard::Kind, _: String) {}
}

pub(super) struct Password<'a>(pub Uuid, pub Element<'a, Message>);

impl Widget<Message, Theme, Renderer> for Password<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Password<'static>>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(self.0)
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.1)]
    }
    fn diff(&self, tree: &mut Tree) {
        // Never carry focus, selection or a cached paste across documents.
        if tree.state.downcast_ref::<Uuid>() != &self.0 {
            tree.state = self.state();
            tree.children = self.children();
        } else {
            tree.diff_children(std::slice::from_ref(&self.1));
        }
    }
    fn size(&self) -> Size<Length> {
        self.1.as_widget().size()
    }
    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.1
            .as_widget()
            .layout(&mut tree.children[0], renderer, limits)
    }
    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.1.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }
    fn operate(
        &self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation<Message>,
    ) {
        self.1
            .as_widget()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }
    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) -> event::Status {
        self.1.as_widget_mut().on_event(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            &mut PasteOnly(clipboard),
            shell,
            viewport,
        )
    }
    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.1
            .as_widget()
            .mouse_interaction(&tree.children[0], layout, cursor, viewport, renderer)
    }
}

#[test]
fn selection_cannot_replace_clipboard() {
    struct Buffer(String);
    impl Clipboard for Buffer {
        fn read(&self, _: clipboard::Kind) -> Option<String> {
            Some(self.0.clone())
        }
        fn write(&mut self, _: clipboard::Kind, value: String) {
            self.0 = value;
        }
    }
    let buffer = Buffer("original".into());
    let mut protected = PasteOnly(&buffer);
    for kind in [clipboard::Kind::Standard, clipboard::Kind::Primary] {
        protected.write(kind, "selection".into());
        assert_eq!(protected.read(kind).as_deref(), Some("original"));
    }
}
