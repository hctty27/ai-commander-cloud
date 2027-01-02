//! Inert owner-authored scope planning. No native authority or execution path.
use crate::device_groups::Groups;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub snapshot_device_ids: Vec<Uuid>,
    pub dynamic_directory_ids: Vec<Uuid>,
    pub excluded_device_ids: Vec<Uuid>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Draft {
    pub target_epoch: Uuid,
    pub revision: i64,
    pub rule: Rule,
}

pub(crate) fn enabled() -> bool {
    std::env::var("AIC_SHARED_SCOPE_RULES_PREVIEW").is_ok_and(|value| value == "1")
}

// Dynamic candidate is compiled only in explicitly isolated fixture builds.
pub(crate) fn dynamic_fixture_enabled() -> bool {
    cfg!(feature = "scope-fixture")
        && std::env::var("AIC_NAMED_HTTPS_MODE").as_deref() == Ok("fixture")
        && std::env::var("AIC_TEST_SCOPED_DYNAMIC_FIXTURE").as_deref() == Ok("1")
}

impl Rule {
    pub(crate) fn well_formed(&self) -> bool {
        [
            &self.snapshot_device_ids,
            &self.dynamic_directory_ids,
            &self.excluded_device_ids,
        ]
        .into_iter()
        .all(|ids| {
            ids.len() <= 512
                && ids.iter().all(|id| !id.is_nil())
                && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
        })
    }
}

// Supply only validated owner-local durable inventory metadata. This is an
// advisory read model, never permission, local receipt or execution proof.
pub(crate) struct Inventory {
    paths: BTreeMap<Uuid, Vec<Uuid>>,
    directories: BTreeSet<Uuid>,
}
impl Inventory {
    pub(crate) fn new(groups: &Groups, devices: &[Uuid]) -> Result<Self> {
        let dirs: BTreeMap<_, _> = groups.groups.iter().map(|g| (g.id, g.parent_id)).collect();
        ensure!(dirs.len() == groups.groups.len(), "duplicate directory");
        let device_ids: BTreeSet<_> = devices.iter().copied().collect();
        ensure!(device_ids.len() == devices.len(), "duplicate device");
        let membership: BTreeMap<_, _> = groups
            .memberships
            .iter()
            .map(|m| (m.device_id, m.group_id))
            .collect();
        ensure!(
            membership.len() == groups.memberships.len(),
            "duplicate membership"
        );
        let directory_path = |id: Uuid| -> Result<Vec<Uuid>> {
            let mut current = Some(id);
            let mut seen = BTreeSet::new();
            let mut path = Vec::new();
            while let Some(g) = current {
                ensure!(seen.insert(g), "directory cycle");
                path.push(g);
                current = *dirs
                    .get(&g)
                    .ok_or_else(|| anyhow::anyhow!("orphan directory"))?;
            }
            path.reverse();
            Ok(path)
        };
        for id in dirs.keys() {
            directory_path(*id)?;
        }
        let mut paths = BTreeMap::new();
        for id in devices {
            let path = membership
                .get(id)
                .map(|group| directory_path(*group))
                .transpose()?
                .unwrap_or_default();
            paths.insert(*id, path);
        }
        Ok(Self {
            paths,
            directories: dirs.keys().copied().collect(),
        })
    }
    pub(crate) fn valid(&self, rule: &Rule) -> bool {
        rule.well_formed()
            && rule
                .snapshot_device_ids
                .iter()
                .chain(&rule.excluded_device_ids)
                .all(|id| self.paths.contains_key(id))
            && rule
                .dynamic_directory_ids
                .iter()
                .all(|id| self.directories.contains(id))
    }
    pub(crate) fn project(&self, rule: &Rule, pool: Option<&Rule>) -> Vec<Uuid> {
        let selected = |id: &Uuid, path: &[Uuid], r: &Rule| {
            !r.excluded_device_ids.contains(id)
                && (r.snapshot_device_ids.contains(id)
                    || path.iter().any(|g| r.dynamic_directory_ids.contains(g)))
        };
        self.paths
            .iter()
            .filter(|(id, path)| {
                selected(id, path, rule) && pool.is_none_or(|r| selected(id, path, r))
            })
            .map(|(id, _)| *id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_groups::{Group, Membership};
    #[test]
    fn draft_projection_cannot_select_foreign_orphan_or_excluded() -> Result<()> {
        let root = Uuid::new_v4();
        let child = Uuid::new_v4();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let outside = Uuid::new_v4();
        let groups = Groups {
            groups: vec![
                Group {
                    id: root,
                    name: "Root".into(),
                    parent_id: None,
                },
                Group {
                    id: child,
                    name: "Child".into(),
                    parent_id: Some(root),
                },
            ],
            memberships: vec![Membership {
                device_id: a,
                group_id: child,
            }],
            tree_enabled: true,
        };
        let inventory = Inventory::new(&groups, &[a, b])?;
        let pool = Rule {
            dynamic_directory_ids: vec![root],
            ..Default::default()
        };
        let member = Rule {
            snapshot_device_ids: vec![a, b, outside],
            ..Default::default()
        };
        assert!(!inventory.valid(&member));
        assert_eq!(inventory.project(&member, Some(&pool)), vec![a]);
        let excluded = Rule {
            dynamic_directory_ids: vec![root],
            excluded_device_ids: vec![a],
            ..Default::default()
        };
        assert!(inventory.project(&excluded, None).is_empty());
        let orphan = Groups {
            groups: vec![Group {
                id: child,
                name: "Child".into(),
                parent_id: Some(root),
            }],
            memberships: vec![],
            tree_enabled: true,
        };
        assert!(Inventory::new(&orphan, &[a]).is_err());
        Ok(())
    }
}
