//! Minimal working TreeSink implementation for Citadel's HTML parser.
//!
//! This implementation follows html5ever best practices to ensure basic parsing works,
//! then adds Citadel's security features on top.

use html5ever::{
    tendril::StrTendril,
    tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink},
    Attribute as HtmlAttribute, QualName,
};
use markup5ever::ExpandedName;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

// Static values for fallback
lazy_static::lazy_static! {
    static ref EMPTY_NAMESPACE: markup5ever::Namespace = markup5ever::Namespace::from("");
    static ref EMPTY_LOCAL_NAME: markup5ever::LocalName = markup5ever::LocalName::from("");
}

use crate::dom::metrics::DomMetrics;
use crate::dom::{Attribute, Dom, NodeBuilder, NodeData, NodeHandle};
use crate::error::ParserError;
use crate::security::SecurityContext;

/// Minimal working TreeSink implementation for html5ever
///
/// This implementation stores element names correctly (required by html5ever)
/// and provides basic security filtering while maintaining parsing compatibility.
pub struct HtmlTreeSink {
    /// The DOM being constructed
    dom: Dom,
    /// Node builder for creating nodes
    node_builder: Arc<NodeBuilder>,
    /// Security context for policy enforcement
    security_context: Arc<SecurityContext>,
    pub(super) for_display: bool,
    // html5ever callbacks cannot return errors. Stop attaching nodes on failure.
    pub(super) error: Option<ParserError>,
    depths: HashMap<usize, usize>,
    /// Document root handle
    document_handle: NodeHandle,
    /// Map of node handles to their element names (CRITICAL for html5ever)
    element_names: HashMap<usize, QualName>,
}

impl HtmlTreeSink {
    /// Create a new TreeSink
    pub fn new(security_context: Arc<SecurityContext>) -> Self {
        let dom = Dom {
            security_context: security_context.clone(),
            ..Dom::new()
        };
        let metrics = Arc::new(DomMetrics::new());
        let node_builder = Arc::new(NodeBuilder::new(metrics, security_context.clone()));
        let document_handle = dom.root();

        Self {
            dom,
            node_builder,
            security_context,
            for_display: false,
            error: None,
            depths: HashMap::new(),
            document_handle,
            element_names: HashMap::new(),
        }
    }

    /// Get a unique ID for a handle (using Arc pointer address)
    fn get_handle_id(&self, handle: &NodeHandle) -> usize {
        Arc::as_ptr(handle) as *const _ as usize
    }

    fn depth(&self, node: &NodeHandle) -> usize {
        self.depths
            .get(&self.get_handle_id(node))
            .copied()
            .unwrap_or(0)
    }

    // Count actual element ancestry, including implied elements. During HTML
    // recovery an existing subtree can move deeper. Keep its greatest depth
    // because Dom::remove_node currently leaves the old attachment in place.
    fn check_attachment(&mut self, child: &NodeHandle, parent_depth: usize) -> bool {
        if self.error.is_some() {
            return false;
        }
        let mut pending = Vec::new();
        let mut next = Some((child.clone(), parent_depth));
        while let Some((handle, depth)) = next {
            let Ok(node) = handle.read() else {
                self.error = Some(ParserError::HtmlParseError("Cannot read DOM node".into()));
                return false;
            };
            if node.is_element() && self.depth(&handle) <= depth {
                let limit = self.security_context.max_nesting_depth();
                if depth >= limit {
                    self.error = Some(ParserError::NestingTooDeep(limit));
                    return false;
                }
                self.depths.insert(self.get_handle_id(&handle), depth + 1);
                pending.extend(node.children.iter().map(|c| (c.clone(), depth + 1)));
            }
            next = pending.pop();
        }
        true
    }

    // Layout needs these attributes even on custom elements and form controls.
    // Keep the boolean presence of hidden and discard unrelated inline CSS.
    fn take_layout_attributes(&self, attrs: &mut Vec<HtmlAttribute>) -> Vec<Attribute> {
        let mut layout = Vec::new();
        if self.for_display {
            attrs.retain(|attr| {
                if !attr.name.ns.is_empty() {
                    return true;
                }
                let value = match attr.name.local.as_ref() {
                    "hidden" => Some(String::new()),
                    "class" | "id" => Some(attr.value.to_string()),
                    "style" => crate::css::inline_display(&attr.value),
                    _ => return true,
                };
                if let Some(value) = value {
                    layout.push(Attribute {
                        name: attr.name.clone(),
                        value,
                    });
                }
                false
            });
        }
        layout
    }

    /// Convert html5ever attributes to Citadel attributes with security filtering
    fn convert_attributes(&self, attrs: Vec<HtmlAttribute>) -> Vec<Attribute> {
        attrs
            .into_iter()
            .filter_map(|attr| {
                let attr_name = attr.name.local.as_ref();

                // Apply security filtering
                if self.security_context.is_attribute_allowed(attr_name) {
                    Some(Attribute {
                        name: attr.name,
                        value: attr.value.to_string(),
                    })
                } else {
                    None
                }
            })
            .collect()
    }
}

impl TreeSink for HtmlTreeSink {
    type Output = Result<Dom, ParserError>;
    type Handle = NodeHandle;

    fn finish(self) -> Self::Output {
        self.error.map_or(Ok(self.dom), Err)
    }

    fn parse_error(&mut self, _msg: Cow<'static, str>) {
        // html5ever recovers from these errors. Its messages can include page content.
    }

    fn set_quirks_mode(&mut self, _mode: QuirksMode) {}

    fn get_document(&mut self) -> Self::Handle {
        self.document_handle.clone()
    }

    fn get_template_contents(&mut self, target: &Self::Handle) -> Self::Handle {
        // For template elements, create a document fragment
        // In a minimal implementation, we can return the target itself
        match self.node_builder.create_document_fragment() {
            Ok(fragment) => {
                self.depths
                    .insert(self.get_handle_id(&fragment), self.depth(target));
                fragment
            }
            Err(_) => target.clone(),
        }
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        Arc::ptr_eq(x, y)
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> ExpandedName<'a> {
        // CRITICAL: This method must return actual element names for html5ever to work
        let handle_id = self.get_handle_id(target);
        if let Some(qname) = self.element_names.get(&handle_id) {
            qname.expanded()
        } else {
            // Fallback for non-element nodes
            ExpandedName {
                ns: &EMPTY_NAMESPACE,
                local: &EMPTY_LOCAL_NAME,
            }
        }
    }

    fn create_element(
        &mut self,
        name: QualName,
        mut attrs: Vec<HtmlAttribute>,
        _flags: ElementFlags,
    ) -> Self::Handle {
        let tag_name = name.local.as_ref();

        // For parsing compatibility, create ALL elements but apply security filtering to content
        // This prevents html5ever parsing errors while maintaining security
        let layout = self.take_layout_attributes(&mut attrs);
        let mut safe_attrs = if self.for_display
            && matches!(
                tag_name,
                "form" | "input" | "button" | "fieldset" | "link" | "style" | "meta" | "base"
            ) {
            // Keep method and type even when unsupported so they cannot silently
            // become GET or ordinary text. Never retain password defaults.
            let sensitive = attrs.iter().any(|a| {
                a.name.local.as_ref() == "type" && a.value.eq_ignore_ascii_case("password")
            });
            attrs
                .into_iter()
                .filter(|attr| {
                    let key = attr.name.local.as_ref();
                    if !attr.name.ns.is_empty() {
                        return false;
                    }
                    match tag_name {
                        "form" => matches!(key, "action" | "method" | "enctype" | "target"),
                        "fieldset" => key == "disabled",
                        "link" => matches!(
                            key,
                            "rel"
                                | "href"
                                | "type"
                                | "media"
                                | "disabled"
                                | "integrity"
                                | "crossorigin"
                                | "title"
                        ),
                        "style" => matches!(key, "type" | "media" | "disabled"),
                        "meta" => key == "http-equiv",
                        "base" => key == "href",
                        _ => {
                            matches!(
                                key,
                                "name"
                                    | "type"
                                    | "checked"
                                    | "required"
                                    | "placeholder"
                                    | "disabled"
                                    | "readonly"
                                    | "form"
                                    | "formaction"
                                    | "formmethod"
                                    | "formtarget"
                                    | "formenctype"
                            ) || (key == "value" && !sensitive)
                        }
                    }
                })
                .map(|attr| Attribute {
                    name: attr.name,
                    value: attr.value.to_string(),
                })
                .collect()
        } else if self.security_context.is_element_allowed(tag_name) {
            self.convert_attributes(attrs)
        } else {
            // For blocked elements, strip all attributes to minimize attack surface
            Vec::new()
        };

        safe_attrs.extend(layout);

        // Create the element regardless of security status - security is applied at render time
        match self
            .node_builder
            .create_element_node(name.clone(), safe_attrs)
        {
            Ok(handle) => {
                // CRITICAL: Store the element name for elem_name() method
                let handle_id = self.get_handle_id(&handle);
                self.depths.remove(&handle_id);
                self.element_names.insert(handle_id, name);
                handle
            }
            Err(_) => {
                // On error, still create a placeholder to maintain parsing flow
                let placeholder = self
                    .node_builder
                    .comment(format!("error creating: {}", tag_name));
                let handle_id = self.get_handle_id(&placeholder);
                self.depths.remove(&handle_id);
                self.element_names.insert(handle_id, name);
                placeholder
            }
        }
    }

    fn create_comment(&mut self, text: StrTendril) -> Self::Handle {
        self.node_builder.comment(text.to_string())
    }

    fn create_pi(&mut self, target: StrTendril, data: StrTendril) -> Self::Handle {
        self.node_builder
            .processing_instruction(target.to_string(), data.to_string())
    }

    fn append(&mut self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        if self.error.is_some() {
            return;
        }
        match child {
            NodeOrText::AppendNode(child_handle) => {
                if self.check_attachment(&child_handle, self.depth(parent)) {
                    self.dom.append_child(parent, child_handle);
                }
            }
            NodeOrText::AppendText(text) => {
                // A read boundary must not split one text node into two.
                let last = self
                    .dom
                    .get_node(parent)
                    .and_then(|p| p.children.last().cloned());
                if let Some(mut node) = last.as_ref().and_then(|n| self.dom.get_node_mut(n)) {
                    if let NodeData::Text(previous) = &mut node.data {
                        previous.push_str(&text);
                        self.dom.metrics.add_text_content(text.len());
                        return;
                    }
                }
                self.dom.append_text(parent, text.to_string());
            }
        }
    }

    fn append_before_sibling(
        &mut self,
        sibling: &Self::Handle,
        new_node: NodeOrText<Self::Handle>,
    ) {
        match new_node {
            NodeOrText::AppendNode(node_handle) => {
                if self.check_attachment(&node_handle, self.depth(sibling).saturating_sub(1)) {
                    self.dom.insert_before(sibling, node_handle);
                }
            }
            NodeOrText::AppendText(text) => {
                let text_str = text.to_string();
                self.dom.insert_text_before(sibling, &text_str);
            }
        }
    }

    fn append_based_on_parent_node(
        &mut self,
        _element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        // Handle foster parenting by delegating to regular append
        self.append(prev_element, child);
    }

    fn append_doctype_to_document(
        &mut self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        // Create and store doctype - apply basic validation
        let safe_name = name.to_string();
        if safe_name.to_lowercase() == "html" {
            let _doctype =
                self.node_builder
                    .doctype(safe_name, public_id.to_string(), system_id.to_string());
        }
    }

    fn add_attrs_if_missing(&mut self, target: &Self::Handle, mut attrs: Vec<HtmlAttribute>) {
        let mut safe_attrs = self.take_layout_attributes(&mut attrs);
        safe_attrs.extend(self.convert_attributes(attrs));

        if let Some(mut node_guard) = self.dom.get_node_mut(target) {
            if let Some(current_attrs) = node_guard.element_attributes_mut() {
                let existing_names: std::collections::HashSet<_> =
                    current_attrs.iter().map(|attr| &attr.name).collect();

                let new_attrs: Vec<_> = safe_attrs
                    .into_iter()
                    .filter(|attr| !existing_names.contains(&attr.name))
                    .collect();

                current_attrs.extend(new_attrs);
            }
        }
    }

    fn remove_from_parent(&mut self, target: &Self::Handle) {
        self.dom.remove_node(target);
    }

    fn reparent_children(&mut self, node: &Self::Handle, new_parent: &Self::Handle) {
        let depth = self.depth(new_parent);
        {
            let Ok(source) = node.read() else {
                self.error = Some(ParserError::HtmlParseError("Cannot read DOM node".into()));
                return;
            };
            for child in &source.children {
                if !self.check_attachment(child, depth) {
                    return;
                }
            }
        }
        self.dom.reparent_children(node, new_parent);
    }

    fn mark_script_already_started(&mut self, _node: &Self::Handle) {
        // No-op: scripts are handled by security policy
    }

    fn set_current_line(&mut self, _line_number: u64) {
        // No-op: could be used for error reporting
    }

    fn pop(&mut self, _node: &Self::Handle) {
        // html5ever manages its own element stack internally
        // This is just a notification that an element was closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use html5ever::{local_name, namespace_url, ns};

    #[test]
    fn reparenting_checks_descendants_before_moving_children() {
        let mut sink = HtmlTreeSink::new(Arc::new(SecurityContext::new(3)));
        let document = sink.get_document();
        let [source, child, leaf, parent, target] = std::array::from_fn(|_| {
            sink.create_element(
                QualName::new(None, ns!(html), local_name!("div")),
                Vec::new(),
                ElementFlags::default(),
            )
        });
        sink.append(&document, NodeOrText::AppendNode(source.clone()));
        sink.append(&source, NodeOrText::AppendNode(child.clone()));
        sink.append(&child, NodeOrText::AppendNode(leaf));
        sink.append(&document, NodeOrText::AppendNode(parent.clone()));
        sink.append(&parent, NodeOrText::AppendNode(target.clone()));
        sink.reparent_children(&source, &target);
        assert!(target.read().unwrap().children.is_empty());
        assert!(matches!(sink.finish(), Err(ParserError::NestingTooDeep(3))));
    }
}
