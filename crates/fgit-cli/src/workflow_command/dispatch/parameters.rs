//! Manual parameter selectors are separate from source-file `--input` prefixes.
use super::DispatchInputs;

pub(super) fn insert(
    inputs: &mut DispatchInputs,
    selector: &str,
    encoded: bool,
) -> Result<(), String> {
    let (path, assignment) = selector
        .split_once(':')
        .ok_or("expected WORKFLOW:NAME=VALUE")?;
    let (name, value) = assignment
        .split_once('=')
        .ok_or("expected WORKFLOW:NAME=VALUE")?;
    let path = if encoded {
        super::super::unhex(path, 4096)?
    } else {
        path.as_bytes().to_vec()
    };
    super::super::validate_path(&path)?;
    if !fgit_schema::workflow::outputs::valid_output_identifier(name)
        || value.len() > 8192
        || value.contains('\0')
    {
        return Err("manual inputs require a 1..64 byte identifier and a NUL-free value of at most 8192 bytes".into());
    }
    let count = inputs.values().map(Vec::len).sum::<usize>();
    let bytes = inputs
        .iter()
        .map(|(path, values)| {
            path.len()
                + values
                    .iter()
                    .map(|(name, value)| name.len() + value.len())
                    .sum::<usize>()
        })
        .sum::<usize>();
    let added_path = if inputs.contains_key(&path) {
        0
    } else {
        path.len()
    };
    if count >= 64 || bytes + added_path + name.len() + value.len() > 64 * 1024 {
        return Err("manual inputs exceed 64 values or 64 KiB across the batch".into());
    }
    let values = inputs.entry(path).or_default();
    if values.iter().any(|(existing, _)| existing == name) {
        return Err("duplicate manual input for the same workflow".into());
    }
    values.push((name.into(), value.into()));
    Ok(())
}

pub(super) fn validate(
    inputs: &DispatchInputs,
    directory: &[u8],
    event: &str,
) -> Result<(), String> {
    if !inputs.is_empty() && event != "workflow_dispatch" {
        return Err("--dispatch-input requires --event workflow_dispatch".into());
    }
    for path in inputs.keys() {
        let child = path
            .strip_prefix(directory)
            .and_then(|rest| rest.strip_prefix(b"/"));
        if !child.is_some_and(|name| {
            !name.contains(&b'/') && (name.ends_with(b".yml") || name.ends_with(b".yaml"))
        }) {
            return Err(
                "manual input workflow must be a direct .yml/.yaml child of --workflow".into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_preserve_equals_colons_newlines_and_option_text() {
        let mut inputs = DispatchInputs::new();
        insert(&mut inputs, "ci/build.yml:version=a=b:c\n--event", false).unwrap();
        insert(&mut inputs, "63692fff2e796d6c:flag=false", true).unwrap();
        assert_eq!(
            inputs[b"ci/build.yml".as_slice()][0],
            ("version".into(), "a=b:c\n--event".into())
        );
        assert_eq!(
            inputs[b"ci/\xff.yml".as_slice()][0],
            ("flag".into(), "false".into())
        );
        assert!(validate(&inputs, b"ci", "workflow_dispatch").is_ok());
        assert!(validate(&inputs, b"ci", "push").is_err());
    }

    #[test]
    fn duplicate_raw_hex_names_invalid_paths_and_unbounded_values_refuse() {
        let mut inputs = DispatchInputs::new();
        insert(&mut inputs, "ci/a.yml:value=first", false).unwrap();
        assert!(insert(&mut inputs, "63692f612e796d6c:value=second", true).is_err());
        for selector in [
            "ci/a.yml:value",
            "../a.yml:value=x",
            "ci/a.yml:9bad=x",
            "ci/a.yml:x=\0",
        ] {
            assert!(
                insert(&mut DispatchInputs::new(), selector, false).is_err(),
                "{selector:?}"
            );
        }
        assert!(
            insert(
                &mut DispatchInputs::new(),
                &format!("ci/a.yml:value={}", "x".repeat(8193)),
                false
            )
            .is_err()
        );
        for i in 0..63 {
            insert(&mut inputs, &format!("ci/a.yml:n{i}=x"), false).unwrap();
        }
        assert!(insert(&mut inputs, "ci/a.yml:overflow=x", false).is_err());
    }

    #[test]
    fn directory_selection_excludes_nested_and_foreign_workflows() {
        for path in ["ci/nested/a.yml", "other/a.yml", "ci/a.txt"] {
            let mut inputs = DispatchInputs::new();
            insert(&mut inputs, &format!("{path}:x=y"), false).unwrap();
            assert!(validate(&inputs, b"ci", "workflow_dispatch").is_err());
        }
    }
}
