//! Declarative view tree (`ViewTree`, `ViewBuilder`, `Kind`, `Value`, `Action`) shared between
//! built-in modules and the `Module1` wire format (CORE-008 Slice 1).

use std::borrow::Cow;
use std::collections::HashSet;

use ouro_runtime::error::Trace;

use crate::error::{PluginError, ViewErrorKind};
use crate::manifest::ModuleId;

/// Wire sentinel parent value indicating a root node (`u32::MAX`).
pub const ROOT_PARENT: u32 = u32::MAX;

/// Stable node identifier within a single [`ViewTree`].
///
/// ```
/// use ouro_plugin::NodeId;
///
/// let id = NodeId(0);
/// assert_eq!(id.0, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

/// Node widget kind in API 1.0, plus unknown-kind preservation for forward compatibility.
///
/// ```
/// use ouro_plugin::Kind;
///
/// assert_eq!(Kind::from_wire("toggle"), Kind::Toggle);
/// assert_eq!(Kind::Toggle.as_wire(), "toggle");
/// let future = Kind::from_wire("sparkline");
/// assert_eq!(future.as_wire(), "sparkline");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Section container (`[title, subtitle, icon, status]`).
    Section,
    /// Boolean toggle switch (`[label, on, enabled]`).
    Toggle,
    /// Continuous or stepped slider (`[label, value, min, max, step, enabled]`).
    Slider,
    /// Action button (`[label, icon, style=normal|suggested|destructive]`).
    Button,
    /// Text label (`[text, style]`).
    Label,
    /// List container (`[]`).
    List,
    /// List item (`[label, sublabel, icon, active, badge]`).
    Item,
    /// Full page root (`[title]`).
    Page,
    /// Progress indicator (`[value, max]`).
    Progress,
    /// Visual separator (`[]`).
    Separator,
    /// Text input field (`[placeholder, secret]`; `secret: true` is built-in-only in API 1.0, A7).
    TextInput,
    /// Unrecognised wire kind preserved so hosts can render a placeholder.
    Unknown(Cow<'static, str>),
}

impl Kind {
    /// Decode a wire kind string into [`Kind`], preserving unknown names in [`Kind::Unknown`].
    ///
    /// ```
    /// use ouro_plugin::Kind;
    ///
    /// assert_eq!(Kind::from_wire("text-input"), Kind::TextInput);
    /// assert!(matches!(Kind::from_wire("x-future"), Kind::Unknown(_)));
    /// ```
    #[must_use]
    pub fn from_wire(name: &str) -> Self {
        match name {
            "section" => Self::Section,
            "toggle" => Self::Toggle,
            "slider" => Self::Slider,
            "button" => Self::Button,
            "label" => Self::Label,
            "list" => Self::List,
            "item" => Self::Item,
            "page" => Self::Page,
            "progress" => Self::Progress,
            "separator" => Self::Separator,
            "text-input" => Self::TextInput,
            other => Self::Unknown(Cow::Owned(other.to_owned())),
        }
    }

    /// Encode [`Kind`] as its canonical wire string.
    ///
    /// ```
    /// use ouro_plugin::Kind;
    ///
    /// assert_eq!(Kind::Section.as_wire(), "section");
    /// assert_eq!(Kind::TextInput.as_wire(), "text-input");
    /// ```
    #[must_use]
    pub fn as_wire(&self) -> &str {
        match self {
            Self::Section => "section",
            Self::Toggle => "toggle",
            Self::Slider => "slider",
            Self::Button => "button",
            Self::Label => "label",
            Self::List => "list",
            Self::Item => "item",
            Self::Page => "page",
            Self::Progress => "progress",
            Self::Separator => "separator",
            Self::TextInput => "text-input",
            Self::Unknown(name) => name.as_ref(),
        }
    }
}

/// Property value attached to a [`Node`].
///
/// ```
/// use std::borrow::Cow;
/// use ouro_plugin::Value;
///
/// let v = Value::Str(Cow::Borrowed("Wi-Fi"));
/// assert_eq!(v.into_owned(), Value::Str(Cow::Owned("Wi-Fi".to_owned())));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    /// Boolean property.
    Bool(bool),
    /// Signed 64-bit integer property.
    I64(i64),
    /// 64-bit floating-point property.
    F64(f64),
    /// UTF-8 string property.
    Str(Cow<'a, str>),
    /// Sequence of UTF-8 strings.
    StrList(Cow<'a, [Cow<'a, str>]>),
}

impl Value<'_> {
    /// Convert any borrowed slices into `'static` owned values.
    ///
    /// ```
    /// use std::borrow::Cow;
    /// use ouro_plugin::Value;
    ///
    /// let local = String::from("hello");
    /// let owned: Value<'static> = Value::Str(Cow::Borrowed(&local)).into_owned();
    /// assert_eq!(owned, Value::Str(Cow::Borrowed("hello")));
    /// ```
    #[must_use]
    pub fn into_owned(self) -> Value<'static> {
        match self {
            Self::Bool(b) => Value::Bool(b),
            Self::I64(n) => Value::I64(n),
            Self::F64(x) => Value::F64(x),
            Self::Str(s) => Value::Str(Cow::Owned(s.into_owned())),
            Self::StrList(list) => Value::StrList(Cow::Owned(
                list.iter()
                    .map(|item| Cow::Owned(item.as_ref().to_owned()))
                    .collect(),
            )),
        }
    }

    /// Estimate the encoded wire byte size of this value (conservative upper bound matching
    /// `a(uusa{sv})`).
    #[must_use]
    fn encoded_bytes(&self) -> usize {
        match self {
            Self::Bool(_) => 4,
            Self::I64(_) | Self::F64(_) => 8,
            Self::Str(s) => 4 + s.len() + 1,
            Self::StrList(items) => 4 + items.iter().map(|s| 4 + s.len() + 1).sum::<usize>(),
        }
    }
}

/// Single node in a declarative [`ViewTree`] (wire shape `a(uusa{sv})`, parents first).
///
/// ```
/// use ouro_plugin::{Kind, Node, NodeId, ROOT_PARENT};
///
/// let node = Node {
///     id: NodeId(0),
///     parent: ROOT_PARENT,
///     kind: Kind::Separator,
///     props: Vec::new(),
/// };
/// assert_eq!(node.parent_id(), None);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Unique identifier within the tree.
    pub id: NodeId,
    /// Parent node id, or [`ROOT_PARENT`] (`u32::MAX`) for root nodes.
    pub parent: u32,
    /// Widget kind.
    pub kind: Kind,
    /// Key-value properties.
    pub props: Vec<(Cow<'static, str>, Value<'static>)>,
}

impl Node {
    /// Return the parent as `Option<NodeId>`, mapping [`ROOT_PARENT`] to `None`.
    ///
    /// ```
    /// use ouro_plugin::{Kind, Node, NodeId, ROOT_PARENT};
    ///
    /// let child = Node {
    ///     id: NodeId(1),
    ///     parent: 0,
    ///     kind: Kind::Label,
    ///     props: Vec::new(),
    /// };
    /// assert_eq!(child.parent_id(), Some(NodeId(0)));
    /// let root = Node { id: NodeId(0), parent: ROOT_PARENT, kind: Kind::Section, props: Vec::new() };
    /// assert_eq!(root.parent_id(), None);
    /// ```
    #[must_use]
    pub const fn parent_id(&self) -> Option<NodeId> {
        if self.parent == ROOT_PARENT {
            None
        } else {
            Some(NodeId(self.parent))
        }
    }

    fn encoded_bytes(&self) -> usize {
        // id (u32) + parent (u32) + kind string (len + bytes + nul) + props array header
        let base = 4 + 4 + 4 + self.kind.as_wire().len() + 1 + 4;
        let props_bytes: usize = self
            .props
            .iter()
            .map(|(k, v)| 4 + k.len() + 1 + 4 + v.encoded_bytes())
            .sum();
        base + props_bytes
    }

    fn is_secret_text_input(&self) -> bool {
        if self.kind != Kind::TextInput {
            return false;
        }
        self.props
            .iter()
            .any(|(k, v)| k.as_ref() == "secret" && matches!(v, Value::Bool(true)))
    }
}

/// User interaction dispatched back to a module via [`crate::Module::invoke`].
///
/// ```
/// use ouro_plugin::Action;
///
/// let act = Action::Toggle(true);
/// assert!(matches!(act, Action::Toggle(true)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action<'a> {
    /// Toggle switched to a new boolean state.
    Toggle(bool),
    /// Slider or numeric control set to a new value.
    Set(f64),
    /// Button pressed.
    Press,
    /// List item selected by identifier.
    Select(&'a str),
    /// Text input submitted (never logged by the host).
    Submit(&'a str),
}

/// Validation bounds applied when building or decoding a [`ViewTree`].
///
/// ```
/// use ouro_plugin::ViewLimits;
///
/// let ext = ViewLimits::for_external(512, 65_536);
/// assert!(!ext.allow_secret_input);
/// let bi = ViewLimits::for_builtin(512, 65_536);
/// assert!(bi.allow_secret_input);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewLimits {
    /// Maximum number of nodes (`plugin.max_nodes`, default 512).
    pub max_nodes: u32,
    /// Maximum encoded byte size (`plugin.max_view_bytes`, default 65536).
    pub max_view_bytes: u32,
    /// Whether `TextInput { secret: true }` is permitted (`true` for built-ins only, A7).
    pub allow_secret_input: bool,
}

impl ViewLimits {
    /// Limits for a built-in module (`TextInput { secret: true }` allowed).
    #[must_use]
    pub const fn for_builtin(max_nodes: u32, max_view_bytes: u32) -> Self {
        Self {
            max_nodes,
            max_view_bytes,
            allow_secret_input: true,
        }
    }

    /// Limits for an external module (`TextInput { secret: true }` refused per A7).
    #[must_use]
    pub const fn for_external(max_nodes: u32, max_view_bytes: u32) -> Self {
        Self {
            max_nodes,
            max_view_bytes,
            allow_secret_input: false,
        }
    }
}

impl Default for ViewLimits {
    fn default() -> Self {
        Self::for_external(512, 65_536)
    }
}

/// Validated declarative view tree ready to be published to a host renderer.
///
/// ```
/// use ouro_plugin::{Kind, ViewBuilder, ViewLimits};
///
/// let mut buf = Vec::new();
/// let mut vb = ViewBuilder::new(&mut buf, ViewLimits::for_builtin(512, 65_536));
/// vb.node(None, Kind::Label).str_prop("text", "Hello");
/// let tree = vb.finish().expect("valid tree");
/// assert_eq!(tree.nodes().len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ViewTree {
    nodes: Vec<Node>,
    encoded_bytes: usize,
}

impl ViewTree {
    /// Construct an empty [`ViewTree`] containing zero nodes.
    ///
    /// ```
    /// use ouro_plugin::ViewTree;
    ///
    /// let tree = ViewTree::empty();
    /// assert!(tree.nodes().is_empty());
    /// assert_eq!(tree.encoded_bytes(), 4);
    /// ```
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            encoded_bytes: 4,
        }
    }

    /// Validate a decoded node list (parents-first, unique ids, caps, A7 secret rule) into a
    /// [`ViewTree`].
    ///
    /// ```
    /// use ouro_plugin::{Kind, Node, NodeId, ROOT_PARENT, ViewLimits, ViewTree};
    ///
    /// let nodes = vec![Node {
    ///     id: NodeId(0),
    ///     parent: ROOT_PARENT,
    ///     kind: Kind::Section,
    ///     props: Vec::new(),
    /// }];
    /// let tree = ViewTree::validate_nodes(nodes, &ViewLimits::default()).expect("valid");
    /// assert_eq!(tree.nodes().len(), 1);
    /// ```
    pub fn validate_nodes(nodes: Vec<Node>, limits: &ViewLimits) -> Result<Self, PluginError> {
        let encoded_bytes = check_nodes(&nodes, limits, None)?;
        Ok(Self {
            nodes,
            encoded_bytes,
        })
    }

    /// Borrow all nodes in parents-first order.
    #[must_use]
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Look up a node by [`NodeId`].
    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Estimated encoded wire byte size of this tree.
    #[must_use]
    pub const fn encoded_bytes(&self) -> usize {
        self.encoded_bytes
    }
}

fn check_nodes(
    nodes: &[Node],
    limits: &ViewLimits,
    module: Option<ModuleId>,
) -> Result<usize, PluginError> {
    if nodes.len() > limits.max_nodes as usize {
        return Err(PluginError::InvalidView {
            module,
            reason: ViewErrorKind::TooManyNodes,
            trace: Trace::capture(),
        });
    }

    let mut seen = HashSet::with_capacity(nodes.len());
    let mut total_bytes: usize = 4; // outer array length prefix

    for node in nodes {
        if let Some(parent) = node.parent_id()
            && !seen.contains(&parent)
        {
            return Err(PluginError::InvalidView {
                module,
                reason: ViewErrorKind::ParentNotBeforeChild,
                trace: Trace::capture(),
            });
        }
        if !seen.insert(node.id) {
            return Err(PluginError::InvalidView {
                module,
                reason: ViewErrorKind::DuplicateNodeId,
                trace: Trace::capture(),
            });
        }
        if !limits.allow_secret_input && node.is_secret_text_input() {
            return Err(PluginError::InvalidView {
                module,
                reason: ViewErrorKind::SecretInputNotAllowed,
                trace: Trace::capture(),
            });
        }
        total_bytes = total_bytes.saturating_add(node.encoded_bytes());
        if total_bytes > limits.max_view_bytes as usize {
            return Err(PluginError::InvalidView {
                module,
                reason: ViewErrorKind::TooLarge,
                trace: Trace::capture(),
            });
        }
    }

    Ok(total_bytes)
}

/// Builder that appends nodes into a host-owned, reused `Vec<Node>` buffer.
///
/// The buffer is cleared on [`ViewBuilder::new`] while preserving its allocated capacity across
/// frames.
///
/// ```
/// use ouro_plugin::{Kind, ViewBuilder, ViewLimits};
///
/// let mut buf = Vec::new();
/// let mut vb = ViewBuilder::new(&mut buf, ViewLimits::for_builtin(512, 65_536));
/// let section = vb.node(None, Kind::Section).str_prop("title", "Audio").id();
/// vb.node(Some(section), Kind::Toggle).bool_prop("on", true);
/// let tree = vb.finish().expect("valid");
/// assert_eq!(tree.nodes().len(), 2);
/// ```
pub struct ViewBuilder<'b> {
    buf: &'b mut Vec<Node>,
    limits: ViewLimits,
    next_id: u32,
    error: Option<ViewErrorKind>,
}

impl<'b> ViewBuilder<'b> {
    /// Start a new view tree, clearing `buf` while keeping its allocated capacity.
    #[must_use]
    pub fn new(buf: &'b mut Vec<Node>, limits: ViewLimits) -> Self {
        buf.clear();
        Self {
            buf,
            limits,
            next_id: 0,
            error: None,
        }
    }

    /// Append a node under `parent` (`None` = root) and return a mutable property handle.
    pub fn node(&mut self, parent: Option<NodeId>, kind: Kind) -> NodeMut<'_> {
        let id = NodeId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        if self.buf.len() >= self.limits.max_nodes as usize {
            self.error.get_or_insert(ViewErrorKind::TooManyNodes);
            return NodeMut { id, node: None };
        }

        let parent_raw = match parent {
            None => ROOT_PARENT,
            Some(pid) => {
                if (pid.0 as usize) >= self.buf.len() {
                    self.error
                        .get_or_insert(ViewErrorKind::ParentNotBeforeChild);
                }
                pid.0
            }
        };

        self.buf.push(Node {
            id,
            parent: parent_raw,
            kind,
            props: Vec::new(),
        });

        NodeMut {
            id,
            node: self.buf.last_mut(),
        }
    }

    /// Validate all invariants (caps, parents-first, A7 secret rule) and produce a [`ViewTree`],
    /// leaving the borrowed buffer's capacity intact for reuse.
    pub fn finish(self) -> Result<ViewTree, PluginError> {
        if let Some(reason) = self.error {
            return Err(PluginError::InvalidView {
                module: None,
                reason,
                trace: Trace::capture(),
            });
        }
        let encoded_bytes = check_nodes(self.buf, &self.limits, None)?;
        Ok(ViewTree {
            nodes: self.buf.clone(),
            encoded_bytes,
        })
    }
}

/// Mutable handle to a node being populated inside a [`ViewBuilder`].
pub struct NodeMut<'a> {
    id: NodeId,
    node: Option<&'a mut Node>,
}

impl NodeMut<'_> {
    /// Return the [`NodeId`] assigned to this node.
    #[must_use]
    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// Attach an arbitrary typed property to this node.
    pub fn prop(&mut self, key: impl Into<Cow<'static, str>>, value: Value<'_>) -> &mut Self {
        if let Some(node) = self.node.as_deref_mut() {
            node.props.push((key.into(), value.into_owned()));
        }
        self
    }

    /// Attach a boolean property.
    pub fn bool_prop(&mut self, key: impl Into<Cow<'static, str>>, value: bool) -> &mut Self {
        self.prop(key, Value::Bool(value))
    }

    /// Attach a signed 64-bit integer property.
    pub fn i64_prop(&mut self, key: impl Into<Cow<'static, str>>, value: i64) -> &mut Self {
        self.prop(key, Value::I64(value))
    }

    /// Attach a 64-bit floating-point property.
    pub fn f64_prop(&mut self, key: impl Into<Cow<'static, str>>, value: f64) -> &mut Self {
        self.prop(key, Value::F64(value))
    }

    /// Attach a string property.
    pub fn str_prop(
        &mut self,
        key: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> &mut Self {
        self.prop(key, Value::Str(value.into()))
    }

    /// Attach a string-list property.
    pub fn str_list_prop(
        &mut self,
        key: impl Into<Cow<'static, str>>,
        values: Vec<Cow<'static, str>>,
    ) -> &mut Self {
        self.prop(key, Value::StrList(Cow::Owned(values)))
    }
}
