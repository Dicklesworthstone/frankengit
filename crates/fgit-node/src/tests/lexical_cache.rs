//! Native cache configuration and scope custody. Graph tests separately verify
//! physical payload-read savings and exact logical result/budget equivalence.
use super::*;
use std::sync::Arc;

#[test]
fn lexical_cache_capacity_replacement_preserves_existing_service_siblings() {
    let config = test_config(PathBuf::from("unused-node-root"));
    let sibling = config.clone();
    assert_eq!(config.lexical_read_cache_bytes(), 32 * 1024 * 1024);
    assert!(Arc::ptr_eq(
        &config.lexical_read_cache,
        &sibling.lexical_read_cache
    ));
    let disabled = config.with_lexical_read_cache_bytes(0);
    assert_eq!(disabled.lexical_read_cache_bytes(), 0);
    assert_eq!(sibling.lexical_read_cache_bytes(), 32 * 1024 * 1024);
    assert!(!Arc::ptr_eq(
        &disabled.lexical_read_cache,
        &sibling.lexical_read_cache
    ));
}

#[test]
fn lexical_cache_scope_capture_resolves_aliases_and_disables_unknown_custody() {
    let scratch = ScratchDirectory::new();
    let original = scratch.path().join("node");
    fs::create_dir_all(&original).unwrap();
    let alias = original.join("..").join("node");
    let mut config = test_config(alias.clone());
    let resolved = crate::capture_lexical_cache_scope(&mut config);
    assert_eq!(resolved, fs::canonicalize(&original).unwrap());
    assert!(resolved.is_absolute());
    assert_eq!(config.storage_root, alias); // no change to public/storage path semantics
    assert_eq!(config.lexical_read_cache_bytes(), 32 * 1024 * 1024);

    let sibling = config.clone();
    config.storage_root = scratch.path().join("missing");
    assert!(
        crate::capture_lexical_cache_scope(&mut config)
            .as_os_str()
            .is_empty()
    );
    assert_eq!(config.lexical_read_cache_bytes(), 0);
    assert_eq!(sibling.lexical_read_cache_bytes(), 32 * 1024 * 1024);
    assert!(!Arc::ptr_eq(
        &config.lexical_read_cache,
        &sibling.lexical_read_cache
    ));
}

#[test]
fn reopened_native_children_share_cache_with_independently_captured_scope() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    let expected_scope = fs::canonicalize(scratch.path()).unwrap();
    assert_eq!(node.lexical_read_cache_scope, expected_scope);
    let first = OneNode::open_existing(node.service_config.clone()).unwrap();
    let second = OneNode::open_existing(node.service_config.clone()).unwrap();
    for child in [&first, &second] {
        assert!(Arc::ptr_eq(
            &node.service_config.lexical_read_cache,
            &child.service_config.lexical_read_cache,
        ));
        assert_eq!(child.lexical_read_cache_scope, expected_scope);
        assert_eq!(child.storage_root, node.storage_root);
    }
    first.shutdown().unwrap();
    second.shutdown().unwrap();
    node.shutdown().unwrap();
}
