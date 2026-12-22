//! Wrap styled text and link widgets using the desktop renderer's measurements.
use crate::app::Message;
use iced::{
    advanced::{layout, mouse, overlay, renderer, widget::Tree, Clipboard, Layout, Shell, Widget},
    event, Element, Event, Length, Rectangle, Renderer, Size, Theme, Vector,
};

#[derive(Default)]
pub(super) struct Paragraph {
    children: Vec<Element<'static, Message>>,
    gaps: Vec<f32>,
}

impl Paragraph {
    pub fn push(&mut self, child: Element<'static, Message>, gap: f32) {
        self.children.push(child);
        self.gaps.push(gap);
    }

    pub fn element(mut self) -> Element<'static, Message> {
        if self.children.len() == 1 {
            self.children.remove(0)
        } else {
            Element::new(self)
        }
    }
}

impl Widget<Message, Theme, Renderer> for Paragraph {
    fn children(&self) -> Vec<Tree> {
        self.children.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.children);
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let width = limits.max().width;
        let mut nodes = Vec::with_capacity(self.children.len());
        let (mut x, mut y, mut height) = (0.0, 0.0, 0.0_f32);
        for ((child, state), gap) in self.children.iter().zip(&mut tree.children).zip(&self.gaps) {
            let node = child.as_widget().layout(state, renderer, &limits.loose());
            if x + gap + node.size().width > width {
                x = 0.0;
                y += height;
                height = 0.0;
            } else {
                x += gap;
            }
            let size = node.size();
            nodes.push(node.move_to([x, y]));
            x += size.width;
            height = height.max(size.height);
        }
        layout::Node::with_children(Size::new(width, y + height), nodes)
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
        let mut status = event::Status::Ignored;
        for ((child, state), bounds) in self
            .children
            .iter_mut()
            .zip(&mut tree.children)
            .zip(layout.children())
        {
            status = status.merge(child.as_widget_mut().on_event(
                state,
                event.clone(),
                bounds,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            ));
        }
        status
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.children
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
            .map(|((child, state), bounds)| {
                child
                    .as_widget()
                    .mouse_interaction(state, bounds, cursor, viewport, renderer)
            })
            .max()
            .unwrap_or_default()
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
        for ((child, state), bounds) in self
            .children
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
        {
            if bounds.bounds().intersects(viewport) {
                child
                    .as_widget()
                    .draw(state, renderer, theme, style, bounds, cursor, viewport);
            }
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        overlay::from_children(&mut self.children, tree, layout, renderer, translation)
    }
}
