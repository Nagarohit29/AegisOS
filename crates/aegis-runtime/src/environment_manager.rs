use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, PathBuf};

#[cfg(windows)]
use std::io;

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
    HighRiskApprovalRequired,
    ProcessScopeRequired,
    UnsupportedPlatform,
    UserEnvironmentWrite(String),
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
    removed: BTreeSet<String>,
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
        self.removed.remove(&name);
        self.values.insert(name, EnvironmentValue { value, secret });
        Ok(())
    }

    pub fn remove(&mut self, name: impl Into<String>) -> Result<(), EnvironmentError> {
        let name = name.into();
        validate_variable_name(&name)?;
        self.values.remove(&name);
        self.removed.insert(name);
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &EnvironmentValue)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    pub fn removals(&self) -> impl Iterator<Item = &str> {
        self.removed.iter().map(String::as_str)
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

    pub fn process_overlay(&self) -> Result<EnvironmentOverlay, EnvironmentError> {
        if !matches!(self.scope, EnvironmentScope::Process) {
            return Err(EnvironmentError::ProcessScopeRequired);
        }
        let mut overlay = EnvironmentOverlay::default();
        for change in &self.changes {
            match &change.value {
                Some(value) => overlay.insert(&change.name, &value.value, value.secret)?,
                None => overlay.remove(&change.name)?,
            }
        }
        Ok(overlay)
    }

    pub fn apply_user(
        &self,
        _approval: &EnvironmentApproval,
    ) -> Result<EnvironmentApplyResult, EnvironmentError> {
        if !matches!(self.scope, EnvironmentScope::User) {
            return Err(EnvironmentError::HighRiskApprovalRequired);
        }

        #[cfg(windows)]
        {
            apply_user_environment(&self.changes, self.restart_requirement)
        }
        #[cfg(not(windows))]
        {
            Err(EnvironmentError::UnsupportedPlatform)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvironmentApproval {
    _private: (),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentApplyResult {
    pub changed_variables: Vec<String>,
    pub restart_requirement: RestartRequirement,
    pub notification_sent: bool,
    pub notification_error: Option<String>,
}

pub struct EnvironmentManager;

impl EnvironmentManager {
    // The management broker will obtain this only after the central policy and
    // approval gate authorizes a persistent user-scope change.
    #[allow(dead_code)]
    pub(crate) fn user_persistence_approval() -> EnvironmentApproval {
        EnvironmentApproval { _private: () }
    }

    pub fn plan(
        scope: EnvironmentScope,
        changes: Vec<EnvironmentChange>,
    ) -> Result<EnvironmentChangePlan, EnvironmentError> {
        if let EnvironmentScope::Service(name) = &scope {
            if name.trim().is_empty() || name.contains('\0') {
                return Err(EnvironmentError::InvalidServiceName);
            }
        }
        if matches!(
            scope,
            EnvironmentScope::Machine | EnvironmentScope::Service(_)
        ) {
            return Err(EnvironmentError::HighRiskApprovalRequired);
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

#[cfg(windows)]
fn apply_user_environment(
    changes: &[EnvironmentChange],
    restart_requirement: RestartRequirement,
) -> Result<EnvironmentApplyResult, EnvironmentError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
    };

    let key_name = to_wide("Environment");
    let mut key = null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            key_name.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if status != 0 {
        return Err(EnvironmentError::UserEnvironmentWrite(
            io::Error::from_raw_os_error(status as i32).to_string(),
        ));
    }

    let mut changed_variables = Vec::with_capacity(changes.len());
    let mut write_error = None;
    for change in changes {
        let name = to_wide(&change.name);
        let status = match &change.value {
            Some(value) => {
                let data = to_wide(&value.value);
                let byte_count = (data.len() * std::mem::size_of::<u16>()) as u32;
                unsafe {
                    RegSetValueExW(
                        key,
                        name.as_ptr(),
                        0,
                        REG_SZ,
                        data.as_ptr().cast(),
                        byte_count,
                    )
                }
            }
            None => {
                let status = unsafe { RegDeleteValueW(key, name.as_ptr()) };
                if status == ERROR_FILE_NOT_FOUND {
                    0
                } else {
                    status
                }
            }
        };
        if status != 0 {
            write_error = Some(io::Error::from_raw_os_error(status as i32).to_string());
            break;
        }
        changed_variables.push(change.name.clone());
    }
    unsafe { RegCloseKey(key) };
    if let Some(error) = write_error {
        return Err(EnvironmentError::UserEnvironmentWrite(error));
    }

    let (notification_sent, notification_error) = notify_user_environment_change();
    Ok(EnvironmentApplyResult {
        changed_variables,
        restart_requirement,
        notification_sent,
        notification_error,
    })
}

#[cfg(windows)]
fn notify_user_environment_change() -> (bool, Option<String>) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    let environment = to_wide("Environment");
    let mut result = 0;
    let sent = unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            environment.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        )
    };
    if sent == 0 {
        (false, Some(io::Error::last_os_error().to_string()))
    } else {
        (true, None)
    }
}

#[cfg(windows)]
fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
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
    fn machine_and_service_scopes_require_high_risk_approval() {
        let changes = vec![EnvironmentChange::set("AEGIS_TEST", "value", false)];
        assert_eq!(
            EnvironmentManager::plan(EnvironmentScope::Machine, changes.clone()),
            Err(EnvironmentError::HighRiskApprovalRequired)
        );
        assert_eq!(
            EnvironmentManager::plan(
                EnvironmentScope::Service("AegisAuditBroker".into()),
                changes,
            ),
            Err(EnvironmentError::HighRiskApprovalRequired)
        );
    }

    #[test]
    fn process_plan_builds_a_nonpersistent_overlay() {
        let plan = EnvironmentManager::plan(
            EnvironmentScope::Process,
            vec![
                EnvironmentChange::set("AEGIS_TEST", "value", false),
                EnvironmentChange::remove("AEGIS_REMOVE"),
            ],
        )
        .unwrap();
        let overlay = plan.process_overlay().unwrap();
        assert_eq!(
            overlay
                .iter()
                .find(|(name, _)| *name == "AEGIS_TEST")
                .map(|(_, value)| value.value()),
            Some("value")
        );
        assert_eq!(overlay.removals().collect::<Vec<_>>(), vec!["AEGIS_REMOVE"]);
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

    #[cfg(windows)]
    #[test]
    fn user_scope_apply_reports_new_process_requirement_and_notifies() {
        let name = format!("AEGISOS_TEST_USER_ENV_{}", std::process::id());
        let set_plan = EnvironmentManager::plan(
            EnvironmentScope::User,
            vec![EnvironmentChange::set(&name, "temporary", false)],
        )
        .unwrap();
        let approval = EnvironmentManager::user_persistence_approval();
        let result = set_plan.apply_user(&approval).unwrap();
        assert_eq!(result.restart_requirement, RestartRequirement::NewProcesses);
        assert_eq!(result.changed_variables, vec![name.clone()]);

        let remove_plan = EnvironmentManager::plan(
            EnvironmentScope::User,
            vec![EnvironmentChange::remove(&name)],
        )
        .unwrap();
        remove_plan.apply_user(&approval).unwrap();
    }
}
