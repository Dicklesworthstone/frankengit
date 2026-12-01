#![forbid(unsafe_code)]
//! Compile and exercise cache construction from outside the graph crate, using
//! the same public lexical paths as native consumers. No private module access.
use fgit_authority::{MemoryAuthorityStore, StoreInstanceId};
use fgit_graph::lexical::scoped::{LexicalScope, ScopedLexicalIndexStore};
use fgit_graph::lexical::{
    DEFAULT_LEXICAL_CACHE_BYTES, IndexError, LexicalIndexStore, LexicalNamespace, LexicalReadCache,
};
use fgit_types::{GitHashAlgorithm, RefName, RepositoryId, RepositoryIncarnationId, TenantId};
use std::sync::Arc;

#[test]
fn external_consumers_can_share_optional_cache_without_inventing_selection() {
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(989));
    let namespace = LexicalNamespace {
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        object_format: GitHashAlgorithm::Sha256,
    };
    let reference = RefName::try_new(b"refs/heads/main").unwrap();
    for capacity in [0, DEFAULT_LEXICAL_CACHE_BYTES] {
        let cache = Arc::new(LexicalReadCache::new(capacity));
        assert_eq!(cache.max_bytes(), capacity);
        let full = LexicalIndexStore::new(&store, namespace, reference.clone())
            .unwrap()
            .with_read_cache(Arc::clone(&cache), b"canonical-endpoint");
        let scoped = ScopedLexicalIndexStore::new(
            &store,
            namespace,
            reference.clone(),
            LexicalScope::new(&[b"src".to_vec()]).unwrap(),
        )
        .unwrap()
        .with_read_cache(cache, b"canonical-endpoint");
        assert!(matches!(
            full.select(None, None, Default::default(), &mut || true),
            Err(IndexError::Uninitialized)
        ));
        assert!(matches!(
            scoped.select(None, None, Default::default(), &mut || true),
            Err(IndexError::Uninitialized)
        ));
    }
}
