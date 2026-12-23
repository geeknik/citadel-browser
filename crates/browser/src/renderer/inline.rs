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
        let mut nodes: Vec<_> = self
            .children
            .iter()
            .zip(&mut tree.children)
            .map(|(child, state)| child.as_widget().layout(state, renderer, &limits.loose()))
            .collect();
        let height = position_runs(&mut nodes, &self.gaps, width);
        layout::Node::with_children(Size::new(width, height), nodes)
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

fn position_runs(nodes: &mut [layout::Node], gaps: &[f32], width: f32) -> f32 {
    let (mut x, mut y, mut height) = (0.0, 0.0, 0.0_f32);
    let mut start = 0;
    while start < nodes.len() {
        // Keep tight joins (notably punctuation after a link) on one line
        // whenever the group fits. Oversized groups can break between runs.
        let mut end = start + 1;
        while end < nodes.len() && gaps[end] == 0.0 {
            end += 1;
        }
        let span: f32 = nodes[start..end].iter().map(|n| n.size().width).sum();
        if x + gaps[start] + span > width {
            x = 0.0;
            y += height;
            height = 0.0;
        } else {
            x += gaps[start];
        }
        for node in &mut nodes[start..end] {
            let size = node.size();
            if x + size.width > width {
                x = 0.0;
                y += height;
                height = 0.0;
            }
            node.move_to_mut([x, y]);
            x += size.width;
            height = height.max(size.height);
        }
        start = end;
    }
    y + height
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punctuation_moves_with_the_link_and_drops_the_leading_gap() {
        let mut nodes = [60., 35., 4.].map(|w| layout::Node::new(Size::new(w, 16.0)));
        let height = position_runs(&mut nodes, &[0., 4., 0.], 100.);
        assert_eq!(height, 32.);
        assert_eq!(nodes[1].bounds().x, 0.);
        assert_eq!(nodes[1].bounds().y, 16.);
        assert_eq!(nodes[2].bounds().x, 35.);
        assert_eq!(nodes[2].bounds().y, 16.);
    }

    #[test]
    fn oversized_tight_group_breaks_without_overlapping_rows() {
        let mut nodes = [30., 20., 12.].map(|h| layout::Node::new(Size::new(55., h)));
        assert_eq!(position_runs(&mut nodes, &[0.; 3], 100.), 62.);
        assert_eq!(nodes[2].bounds().y, 50.);
    }
}
