//! Device grouping presentation metadata, never an authorization input.
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Change {
    Updated,
    Missing,
    Duplicate,
    InvalidParent,
}
#[derive(Debug, Serialize)]
pub(crate) struct Group {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
}
#[derive(Debug, Serialize)]
pub(crate) struct Membership {
    pub device_id: Uuid,
    pub group_id: Uuid,
}
#[derive(Debug, Serialize)]
pub(crate) struct Groups {
    pub groups: Vec<Group>,
    pub memberships: Vec<Membership>,
    pub tree_enabled: bool,
}

// Activate nested writes only after every business node supports the new schema.
pub(crate) fn tree_enabled() -> bool {
    std::env::var("AIC_DEVICE_TREE_ENABLED").is_ok_and(|value| value == "1")
}

pub(crate) fn path(groups: &[Group], leaf: Uuid) -> Option<Vec<String>> {
    let index: std::collections::HashMap<_, _> = groups.iter().map(|g| (g.id, g)).collect();
    let mut seen = std::collections::HashSet::new();
    let mut names = Vec::new();
    let mut cursor = Some(leaf);
    while let Some(id) = cursor {
        if !seen.insert(id) {
            return None;
        }
        let g = index.get(&id)?;
        names.push(g.name.clone());
        cursor = g.parent_id;
    }
    names.reverse();
    Some(names)
}

pub(crate) fn checked_name(raw: &str) -> Option<(String, String)> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 64
        || name.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
    { return None; }
    Some((name.to_owned(), name.to_lowercase()))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalized_names() {
        assert_eq!(
            checked_name("  华为 HOME  "),
            Some(("华为 HOME".into(), "华为 home".into()))
        );
        for bad in ["", " \t ", "hello\nworld", "bad\u{202e}name"] {
            assert!(checked_name(bad).is_none());
        }
        assert!(checked_name(&"组".repeat(64)).is_some());
        assert!(checked_name(&"组".repeat(65)).is_none());
    }
}
