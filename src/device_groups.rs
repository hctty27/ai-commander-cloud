//! Presentation metadata only. Membership is not an access or identity input.
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub(crate) struct Group {
    pub id: Uuid,
    pub name: String,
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
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Applied,
    Unknown,
    Conflict,
}

pub(crate) fn checked_name(raw: &str) -> Option<(String, String)> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > 64
        || name.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
    {
        return None;
    }
    Some((name.to_owned(), name.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalized_names_are_bounded_and_preserve_spelling() {
        assert_eq!(checked_name("  华为 HOME  "), Some(("华为 HOME".into(), "华为 home".into())));
        for bad in ["", " \t ", "hello\nworld", "bad\u{202e}name"] {
            assert!(checked_name(bad).is_none());
        }
        assert!(checked_name(&"组".repeat(64)).is_some());
        assert!(checked_name(&"组".repeat(65)).is_none());
    }
}
