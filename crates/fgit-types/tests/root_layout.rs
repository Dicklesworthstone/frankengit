//! Layout changes must preserve old wire meanings, including reserved codes.

use fgit_types::TypeRefusal;
use fgit_types::layout::RootLayoutVersion;

#[test]
fn layouts_pin_wire_codes_proof_families_and_head_commitment() {
    let expectations = [
        (
            RootLayoutVersion::LegacyWholeBody,
            0,
            false,
            false,
            false,
            false,
            true,
            false,
        ),
        (
            RootLayoutVersion::RefStateMerkleV1,
            1,
            true,
            false,
            false,
            false,
            false,
            false,
        ),
        (
            RootLayoutVersion::RefStateAndObjectClosureMerkleV1,
            2,
            true,
            true,
            false,
            false,
            false,
            false,
        ),
        (
            RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
            3,
            true,
            true,
            true,
            true,
            true,
            true,
        ),
        (
            RootLayoutVersion::RefStateMerkleV2,
            4,
            true,
            false,
            false,
            false,
            true,
            true,
        ),
        (
            RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
            5,
            true,
            true,
            false,
            false,
            true,
            true,
        ),
        (
            RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
            6,
            true,
            true,
            true,
            false,
            true,
            true,
        ),
    ];
    assert_eq!(RootLayoutVersion::ALL.len(), expectations.len());
    for (
        index,
        (layout, code, refs, objects, authority_objects, authority_forge, head, head_merkle),
    ) in expectations.into_iter().enumerate()
    {
        assert_eq!(RootLayoutVersion::ALL[index], layout);
        assert_eq!(layout.code_point(), code);
        assert_eq!(RootLayoutVersion::from_code_point(code), Ok(layout));
        assert_eq!(layout.admits_ref_state_membership_proof(), refs);
        assert_eq!(layout.admits_object_closure_membership_proof(), objects);
        assert_eq!(
            layout.commits_authority_object_closure_merkle(),
            authority_objects
        );
        assert_eq!(
            layout.admits_forge_position_membership_proof(),
            authority_forge
        );
        assert_eq!(
            layout.commits_authority_forge_position_merkle(),
            authority_forge
        );
        assert_eq!(layout.commits_head_target(), head);
        assert_eq!(layout.uses_head_aware_ref_merkle(), head_merkle);
    }
    assert_eq!(
        RootLayoutVersion::default(),
        RootLayoutVersion::LegacyWholeBody
    );
}

#[test]
fn unknown_codes_are_refused() {
    for code in [7, 8, u16::MAX] {
        assert_eq!(
            RootLayoutVersion::from_code_point(code),
            Err(TypeRefusal::CodePointUnknown {
                field: "RootLayoutVersion",
                observed: u32::from(code),
            })
        );
    }
}
