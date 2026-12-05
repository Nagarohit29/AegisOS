use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvironmentScope {
    Process,
    User,
    Machine,
    Service(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartRequirement {
    None,
    NewProcesses,
    ServiceRestart,
    Reboot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvironmentError {
    InvalidVariableName,
    NulByte,
    DuplicateVariable,
    EmptyPathEntry,
    RelativePathEntry,
    ParentTraversal,
    DuplicatePathEntry,
    MissingPathEntry,
    SecretPersistenceDenied,
    InvalidServiceName,
}

#[derive(Clone, PartialEq, Eq)]
pub struct EnvironmentValue {
    value: String,
    secret: bool,
}

impl EnvironmentValue {
    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn is_secret(&self) -> bool {
        self.secret
    }
}

impl fmt::Debug for EnvironmentValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rendered = if self.secret {
            "[REDACTED]"
        } else {
            self.value.as_str()
        };
        formatter
            .debug_struct("EnvironmentValue")
            .field("value", &rendered)
            .field("secret", &self.secret)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvironmentOverlay {
    values: BTreeMap<String, EnvironmentValue>,
}

impl fmt::Debug for EnvironmentOverlay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvironmentOverlay")
            .field("values", &self.values)
            .finish()
    }
}

impl EnvironmentOverlay {
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
        secret: bool,
    ) -> Result<(), EnvironmentError> {
        let name = name.into();
        let value = value.into();
        validate_variable(&name, &value)?;
        self.values.insert(name, EnvironmentValue { value, secret });
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &EnvironmentValue)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    pub(crate) fn values(&self) -> &BTreeMap<String, EnvironmentValue> {
        &self.values
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentChange {
    pub name: String,
    pub value: Option<EnvironmentValue>,
}

impl EnvironmentChange {
    pub fn set(name: impl Into<String>, value: impl Into<String>, secret: bool) -> Self {
        Self {
            name: name.into(),
            value: Some(EnvironmentValue {
                value: value.into(),
                secret,
            }),
        }
    }

    pub fn remove(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentChangePlan {
    pub scope: EnvironmentScope,
    pub changes: Vec<EnvironmentChange>,
    restart_requirement: RestartRequirement,
}

impl EnvironmentChangePlan {
    pub fn restart_requirement(&self) -> RestartRequirement {
        self.restart_requirement
    }
}

pub struct EnvironmentManager;

impl EnvironmentManager {
    pub fn plan(
        scope: EnvironmentScope,
        changes: Vec<EnvironmentChange>,
    ) -> Result<EnvironmentChangePlan, EnvironmentError> {
        if let EnvironmentScope::Service(name) = &scope {
            if name.trim().is_empty() || name.contains('\0') {
                return Err(EnvironmentError::InvalidServiceName);
            }
        }

        let mut names = BTreeMap::new();
        for change in &changes {
            if let Some(value) = &change.value {
                validate_variable(&change.name, &value.value)?;
                if !matches!(scope, EnvironmentScope::Process) && value.secret {
                    return Err(EnvironmentError::SecretPersistenceDenied);
                }
                if change.name.eq_ignore_ascii_case("PATH") {
                    let entries = std::env::split_paths(&value.value).collect::<Vec<_>>();
                    Self::validate_path_entries(&entries)?;
                }
            } else {
                validate_variable_name(&change.name)?;
            }
            if names.insert(change.name.to_ascii_lowercase(), ()).is_some() {
                return Err(EnvironmentError::DuplicateVariable);
            }
        }

        let restart_requirement = match scope {
            EnvironmentScope::Process => RestartRequirement::None,
            EnvironmentScope::User | EnvironmentScope::Machine => RestartRequirement::NewProcesses,
            EnvironmentScope::Service(_) => RestartRequirement::ServiceRestart,
        };
        Ok(EnvironmentChangePlan {
            scope,
            changes,
            restart_requirement,
        })
    }

    pub fn validate_path_entries(entries: &[PathBuf]) -> Result<(), EnvironmentError> {
        let mut seen = BTreeMap::new();
        for entry in entries {
            if entry.as_os_str().is_empty() {
                return Err(EnvironmentError::EmptyPathEntry);
            }
            if !entry.is_absolute() {
                return Err(EnvironmentError::RelativePathEntry);
            }
            if entry
                .components()
                .any(|component| component == Component::ParentDir)
            {
                return Err(EnvironmentError::ParentTraversal);
            }
            let key = entry.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key, ()).is_some() {
                return Err(EnvironmentError::DuplicatePathEntry);
            }
            if !entry.is_dir() {
                return Err(EnvironmentError::MissingPathEntry);
            }
        }
        Ok(())
    }
}

fn validate_variable(name: &str, value: &str) -> Result<(), EnvironmentError> {
    validate_variable_name(name)?;
    if value.contains('\0') {
        return Err(EnvironmentError::NulByte);
    }
    Ok(())
}

fn validate_variable_name(name: &str) -> Result<(), EnvironmentError> {
    if name.trim().is_empty() || name.trim() != name || name.contains('=') || name.contains('\0') {
        return Err(EnvironmentError::InvalidVariableName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn process_scope_has_no_persistent_restart_requirement() {
        let plan = EnvironmentManager::plan(
            EnvironmentScope::Process,
            vec![EnvironmentChange::set("AEGIS_TEST", "value", false)],
        )
        .unwrap();
        assert_eq!(plan.restart_requirement(), RestartRequirement::None);
    }

    #[test]
    fn user_scope_reports_that_future_processes_need_restart() {
        let plan = EnvironmentManager::plan(
            EnvironmentScope::User,
            vec![EnvironmentChange::set("AEGIS_TEST", "value", false)],
        )
        .unwrap();
        assert_eq!(plan.restart_requirement(), RestartRequirement::NewProcesses);
    }

    #[test]
    fn persistent_scopes_reject_secret_environment_values() {
        let result = EnvironmentManager::plan(
            EnvironmentScope::User,
            vec![EnvironmentChange::set("AEGIS_SECRET", "sensitive", true)],
        );
        assert_eq!(result, Err(EnvironmentError::SecretPersistenceDenied));
    }

    #[test]
    fn environment_debug_output_redacts_secret_values() {
        let mut overlay = EnvironmentOverlay::default();
        overlay.insert("AEGIS_SECRET", "sensitive", true).unwrap();
        let debug = format!("{overlay:?}");
        assert!(!debug.contains("sensitive"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn path_entries_reject_relative_and_duplicate_values() {
        assert_eq!(
            EnvironmentManager::validate_path_entries(&[PathBuf::from("relative")]),
            Err(EnvironmentError::RelativePathEntry)
        );
        let absolute =
            std::env::temp_dir().join(format!("aegisos-path-test-{}", std::process::id()));
        std::fs::create_dir_all(&absolute).unwrap();
        assert_eq!(
            EnvironmentManager::validate_path_entries(&[absolute.clone(), absolute.clone()]),
            Err(EnvironmentError::DuplicatePathEntry)
        );
        std::fs::remove_dir_all(absolute).unwrap();
    }
}
