//! Target tests for `ViewTree`, `ViewBuilder`, caps, reused buffer, unknown `Kind`, and A7 rule.

use std::borrow::Cow;

use ouro_plugin::{
    Kind, Node, NodeId, PluginError, ROOT_PARENT, Value, ViewBuilder, ViewErrorKind, ViewLimits,
    ViewTree,
};

#[test]
fn builder_constructs_valid_tree_and_reuses_buffer_capacity() {
    let mut buf = Vec::new();
    let limits = ViewLimits::for_builtin(512, 65_536);

    let tree1 = {
        let mut vb = ViewBuilder::new(&mut buf, limits);
        let root = vb
            .node(None, Kind::Section)
            .str_prop("title", "Network")
            .id();
        vb.node(Some(root), Kind::Toggle)
            .str_prop("label", "Wi-Fi")
            .bool_prop("on", true);
        vb.node(Some(root), Kind::Slider)
            .str_prop("label", "Volume")
            .f64_prop("value", 0.75);
        vb.finish().expect("valid tree")
    };

    assert_eq!(tree1.nodes().len(), 3);
    assert_eq!(tree1.nodes()[0].parent, ROOT_PARENT);
    assert_eq!(tree1.nodes()[1].parent, tree1.nodes()[0].id.0);
    assert!(tree1.encoded_bytes() > 0);

    let cap_after_first = buf.capacity();
    let ptr_after_first = buf.as_ptr();
    assert!(cap_after_first >= 3);

    let tree2 = {
        let mut vb = ViewBuilder::new(&mut buf, limits);
        let root = vb.node(None, Kind::Section).str_prop("title", "Audio").id();
        vb.node(Some(root), Kind::Label).str_prop("text", "Ready");
        vb.finish().expect("second valid tree")
    };

    assert_eq!(tree2.nodes().len(), 2);
    assert_eq!(buf.capacity(), cap_after_first);
    assert_eq!(buf.as_ptr(), ptr_after_first);
}

#[test]
fn enforces_max_nodes_cap() {
    let mut buf = Vec::new();
    let limits = ViewLimits::for_builtin(2, 65_536);
    let mut vb = ViewBuilder::new(&mut buf, limits);
    vb.node(None, Kind::Separator);
    vb.node(None, Kind::Separator);
    vb.node(None, Kind::Separator);

    let err = vb.finish().expect_err("must exceed max_nodes");
    assert!(matches!(
        err,
        PluginError::InvalidView {
            reason: ViewErrorKind::TooManyNodes,
            ..
        }
    ));
}

#[test]
fn enforces_max_view_bytes_cap() {
    let mut buf = Vec::new();
    let limits = ViewLimits::for_builtin(512, 64);
    let mut vb = ViewBuilder::new(&mut buf, limits);
    vb.node(None, Kind::Label).str_prop("text", "x".repeat(200));

    let err = vb.finish().expect_err("must exceed max_view_bytes");
    assert!(matches!(
        err,
        PluginError::InvalidView {
            reason: ViewErrorKind::TooLarge,
            ..
        }
    ));
}

#[test]
fn validate_nodes_enforces_parents_first_and_unique_ids() {
    let limits = ViewLimits::for_external(512, 65_536);

    // Child references parent that appears later.
    let bad_order = vec![
        Node {
            id: NodeId(0),
            parent: 1,
            kind: Kind::Label,
            props: Vec::new(),
        },
        Node {
            id: NodeId(1),
            parent: ROOT_PARENT,
            kind: Kind::Section,
            props: Vec::new(),
        },
    ];
    let err = ViewTree::validate_nodes(bad_order, &limits).expect_err("parent after child");
    assert!(matches!(
        err,
        PluginError::InvalidView {
            reason: ViewErrorKind::ParentNotBeforeChild,
            ..
        }
    ));

    // Duplicate node id.
    let dup_ids = vec![
        Node {
            id: NodeId(0),
            parent: ROOT_PARENT,
            kind: Kind::Section,
            props: Vec::new(),
        },
        Node {
            id: NodeId(0),
            parent: ROOT_PARENT,
            kind: Kind::Separator,
            props: Vec::new(),
        },
    ];
    let err = ViewTree::validate_nodes(dup_ids, &limits).expect_err("duplicate node id");
    assert!(matches!(
        err,
        PluginError::InvalidView {
            reason: ViewErrorKind::DuplicateNodeId,
            ..
        }
    ));
}

#[test]
fn unknown_kind_round_trips() {
    let k = Kind::from_wire("future.sparkline");
    assert_eq!(k, Kind::Unknown(Cow::Borrowed("future.sparkline")));
    assert_eq!(k.as_wire(), "future.sparkline");

    let mut buf = Vec::new();
    let mut vb = ViewBuilder::new(&mut buf, ViewLimits::for_external(512, 65_536));
    vb.node(None, Kind::from_wire("future.sparkline"));
    let tree = vb.finish().expect("unknown kind preserved");
    assert_eq!(tree.nodes()[0].kind.as_wire(), "future.sparkline");
}

#[test]
fn a7_secret_text_input_builtin_only() {
    // External module with secret=true is refused.
    let mut buf = Vec::new();
    let mut vb = ViewBuilder::new(&mut buf, ViewLimits::for_external(512, 65_536));
    vb.node(None, Kind::TextInput)
        .str_prop("placeholder", "Passphrase")
        .prop("secret", Value::Bool(true));
    let err = vb
        .finish()
        .expect_err("external module must not use secret TextInput");
    assert!(matches!(
        err,
        PluginError::InvalidView {
            reason: ViewErrorKind::SecretInputNotAllowed,
            ..
        }
    ));

    // External module with secret=false is allowed.
    let mut vb = ViewBuilder::new(&mut buf, ViewLimits::for_external(512, 65_536));
    vb.node(None, Kind::TextInput)
        .str_prop("placeholder", "Search")
        .prop("secret", Value::Bool(false));
    vb.finish()
        .expect("non-secret TextInput allowed for external");

    // Built-in module with secret=true is allowed.
    let mut vb = ViewBuilder::new(&mut buf, ViewLimits::for_builtin(512, 65_536));
    vb.node(None, Kind::TextInput)
        .str_prop("placeholder", "Wi-Fi Password")
        .prop("secret", Value::Bool(true));
    vb.finish().expect("secret TextInput allowed for builtin");
}
