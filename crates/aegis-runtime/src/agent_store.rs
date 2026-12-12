use aegis_core::{AgentPolicy, Capability, PolicyEngine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const MAX_ENROLLED_AGENTS: usize = 64;
const MAX_AGENT_RECORD_BYTES: usize = 16 * 1024;
const MAX_FILESYSTEM_ROOTS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnrollmentFault {
    None,
    AfterTempCreate,
    DuringWrite,
    BeforeRename,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub capabilities: Vec<Capability>,
    #[serde(default)]
    pub filesystem_roots: Vec<PathBuf>,
    token_hash_hex: String,
}

/// The plaintext token exists only in this return value and is never persisted.
pub struct EnrolledAgent {
    pub id: String,
    pub name: String,
    pub token: String,
}

pub struct AgentStore {
    directory: PathBuf,
    records: Vec<AgentRecord>,
}

impl AgentStore {
    pub fn default_directory() -> io::Result<PathBuf> {
        #[cfg(windows)]
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA is unavailable")
            })?;

        #[cfg(not(windows))]
        let base =
            if let Some(path) = std::env::var_os("XDG_DATA_HOME") {
                PathBuf::from(path)
            } else {
                PathBuf::from(std::env::var_os("HOME").ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "HOME is unavailable")
                })?)
                .join(".local")
                .join("share")
            };

        Ok(base.join("AegisOS").join("agents"))
    }

    pub fn load_default() -> io::Result<Self> {
        Self::load(Self::default_directory()?)
    }

    /// Load the complete credential set. Any malformed record or symlink causes
    /// startup/request authentication to fail closed rather than skipping it.
    pub fn load(directory: impl Into<PathBuf>) -> io::Result<Self> {
        let directory = directory.into();
        fs::create_dir_all(&directory)?;
        set_private_directory_permissions(&directory)?;

        let mut records = Vec::new();
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let path = entry.path();

            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            if file_type.is_symlink() || !file_type.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "agent record is not a regular file",
                ));
            }

            // Bound disk input before parsing so a malformed local record cannot
            // force an unbounded allocation during gateway startup or auth.
            let mut bytes = Vec::with_capacity(MAX_AGENT_RECORD_BYTES);
            OpenOptions::new()
                .read(true)
                .open(&path)?
                .take((MAX_AGENT_RECORD_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_AGENT_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "agent record exceeds the maximum size",
                ));
            }
            let record: AgentRecord = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            let stem = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or_default();
            validate_record(&record)?;
            if record.id != stem {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "agent record id/path mismatch",
                ));
            }
            records.push(record);
            if records.len() > MAX_ENROLLED_AGENTS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "agent record limit exceeded",
                ));
            }
        }

        records.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(Self { directory, records })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn records(&self) -> &[AgentRecord] {
        &self.records
    }

    pub fn create_agent(
        &mut self,
        name: &str,
        capabilities: &[Capability],
    ) -> io::Result<EnrolledAgent> {
        self.create_agent_with_roots(name, capabilities, &[])
    }

    pub fn create_agent_with_roots(
        &mut self,
        name: &str,
        capabilities: &[Capability],
        filesystem_roots: &[PathBuf],
    ) -> io::Result<EnrolledAgent> {
        self.create_agent_with_fault_and_roots(
            name,
            capabilities,
            filesystem_roots,
            EnrollmentFault::None,
        )
    }

    #[cfg(test)]
    fn create_agent_with_fault(
        &mut self,
        name: &str,
        capabilities: &[Capability],
        fault: EnrollmentFault,
    ) -> io::Result<EnrolledAgent> {
        self.create_agent_with_fault_and_roots(name, capabilities, &[], fault)
    }

    fn create_agent_with_fault_and_roots(
        &mut self,
        name: &str,
        capabilities: &[Capability],
        filesystem_roots: &[PathBuf],
        fault: EnrollmentFault,
    ) -> io::Result<EnrolledAgent> {
        let name = name.trim();
        if self.records.len() >= MAX_ENROLLED_AGENTS {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "agent limit reached",
            ));
        }
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agent name must be 1-64 printable bytes",
            ));
        }
        if capabilities.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one read-only capability is required",
            ));
        }
        if capabilities.iter().any(|cap| {
            !matches!(
                cap,
                Capability::SystemInfoRead
                    | Capability::ProcessListRead
                    | Capability::FileMetadataRead
                    | Capability::FilePreviewRead
            )
        }) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "requested capability is not enabled for enrollment",
            ));
        }

        let filesystem_roots = validate_filesystem_roots(capabilities, filesystem_roots)?;
        let capabilities = capabilities
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let (id, token, token_hash_hex) = generate_credentials()?;
        let record = AgentRecord {
            id: id.clone(),
            name: name.to_owned(),
            enabled: true,
            capabilities,
            filesystem_roots,
            token_hash_hex,
        };

        let final_path = self.directory.join(format!("{id}.json"));
        if final_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "agent id collision; retry enrollment",
            ));
        }
        let temp_path = self.directory.join(format!(".{id}.tmp"));
        let mut temp_created = false;
        let write_result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            temp_created = true;
            if fault == EnrollmentFault::AfterTempCreate {
                return Err(io::Error::other("injected failure after temp creation"));
            }
            if fault == EnrollmentFault::DuringWrite {
                file.write_all(b"{")?;
                return Err(io::Error::other(
                    "injected disk-full during enrollment write",
                ));
            }
            serde_json::to_writer(&mut file, &record).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            set_private_file_permissions(&temp_path)?;
            if fault == EnrollmentFault::BeforeRename {
                return Err(io::Error::other("injected enrollment rename failure"));
            }
            fs::rename(&temp_path, &final_path)?;
            Ok::<(), io::Error>(())
        })();

        if let Err(error) = write_result {
            // Never remove a pre-existing temp path when create_new itself
            // failed. Cleanup is limited to the file created by this attempt.
            if temp_created {
                let _ = fs::remove_file(&temp_path);
            }
            return Err(error);
        }

        self.records.push(record);
        self.records.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(EnrolledAgent {
            id,
            name: name.to_owned(),
            token,
        })
    }

    /// Revocation removes the credential record. The local CLI must require an
    /// explicit confirmation before calling this method.
    pub fn revoke_agent(&mut self, agent_id: &str) -> io::Result<bool> {
        if !is_valid_id(agent_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid agent id",
            ));
        }
        let path = self.directory.join(format!("{agent_id}.json"));
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(path)?;
        self.records.retain(|record| record.id != agent_id);
        Ok(true)
    }

    /// Authenticate by comparing SHA-256 digests in constant time. The token
    /// itself is high-entropy random data and is never stored on disk.
    pub fn authenticate(&self, token: &str) -> Option<&AgentRecord> {
        let token_bytes = decode_hex_32(token)?;
        let presented_hash: [u8; 32] = Sha256::digest(token_bytes).into();

        let mut matched = None;
        for record in &self.records {
            let Some(stored_hash) = decode_hex_32(&record.token_hash_hex) else {
                continue;
            };
            let is_match = bool::from(stored_hash.ct_eq(&presented_hash));
            if is_match && record.enabled {
                matched = Some(record);
            }
        }
        matched
    }

    pub fn policy_engine(&self) -> Result<PolicyEngine, &'static str> {
        let mut policy = PolicyEngine::new();
        for record in &self.records {
            policy.register_agent(
                record.id.clone(),
                AgentPolicy {
                    enabled: record.enabled,
                    capabilities: record.capabilities.iter().copied().collect(),
                    filesystem_roots: record.filesystem_roots.clone(),
                },
            )?;
        }
        Ok(policy)
    }
}

fn validate_filesystem_roots(
    capabilities: &[Capability],
    roots: &[PathBuf],
) -> io::Result<Vec<PathBuf>> {
    let has_filesystem_capability = capabilities.contains(&Capability::FileMetadataRead)
        || capabilities.contains(&Capability::FilePreviewRead);
    if roots.len() > MAX_FILESYSTEM_ROOTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many filesystem roots",
        ));
    }
    if has_filesystem_capability != !roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "filesystem capability requires approved filesystem roots",
        ));
    }

    let mut canonical_roots = roots
        .iter()
        .map(|root| {
            if !root.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "filesystem roots must be absolute",
                ));
            }
            let canonical = fs::canonicalize(root)?;
            if !canonical.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "filesystem roots must be directories",
                ));
            }
            Ok(canonical)
        })
        .collect::<io::Result<Vec<_>>>()?;
    canonical_roots.sort();
    canonical_roots.dedup();
    Ok(canonical_roots)
}

fn generate_credentials() -> io::Result<(String, String, String)> {
    let mut id_bytes = [0u8; 16];
    let mut token_bytes = [0u8; 32];
    getrandom::fill(&mut id_bytes).map_err(|error| io::Error::other(error.to_string()))?;
    getrandom::fill(&mut token_bytes).map_err(|error| io::Error::other(error.to_string()))?;

    let id = encode_hex(&id_bytes);
    let token = encode_hex(&token_bytes);
    let token_hash: [u8; 32] = Sha256::digest(token_bytes).into();
    Ok((id, token, encode_hex(&token_hash)))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut output = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(output)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn is_valid_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_record(record: &AgentRecord) -> io::Result<()> {
    let roots = validate_filesystem_roots(&record.capabilities, &record.filesystem_roots)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid filesystem roots"))?;
    if roots != record.filesystem_roots
        || !is_valid_id(&record.id)
        || record.name.trim().is_empty()
        || record.name.len() > 64
        || record.name.chars().any(char::is_control)
        || decode_hex_32(&record.token_hash_hex).is_none()
        || record.capabilities.is_empty()
        || record.capabilities.iter().any(|cap| {
            !matches!(
                cap,
                Capability::SystemInfoRead
                    | Capability::ProcessListRead
                    | Capability::FileMetadataRead
                    | Capability::FilePreviewRead
            )
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid agent record",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_directory_permissions(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_directory: &Path) -> io::Result<()> {
    // On Windows the directory inherits the current user's LocalAppData ACL.
    Ok(())
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> io::Result<()> {
    // On Windows the file inherits the current user's LocalAppData ACL.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let counter = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aegisos-agent-store-{}-{nonce}-{counter}",
            std::process::id(),
        ))
    }

    #[test]
    fn enrollment_persists_only_token_hash_and_authenticates() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        let enrolled = store
            .create_agent("Local Test Agent", &[Capability::SystemInfoRead])
            .unwrap();
        assert_eq!(enrolled.token.len(), 64);
        assert_eq!(store.authenticate(&enrolled.token).unwrap().id, enrolled.id);
        let record_file = fs::read_to_string(dir.join(format!("{}.json", enrolled.id))).unwrap();
        assert!(!record_file.contains(&enrolled.token));
        assert!(record_file.contains("token_hash_hex"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn revoked_agent_cannot_authenticate() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        let enrolled = store
            .create_agent("Revocation Test", &[Capability::ProcessListRead])
            .unwrap();
        assert!(store.revoke_agent(&enrolled.id).unwrap());
        assert!(store.authenticate(&enrolled.token).is_none());
        assert!(store.records().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_rejects_oversized_agent_records_before_parsing() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let oversized = format!("{{\"padding\":\"{}\"}}", "x".repeat(MAX_AGENT_RECORD_BYTES));
        fs::write(dir.join("oversized.json"), oversized).unwrap();

        let result = AgentStore::load(&dir);
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_rejects_malformed_agent_json() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("malformed.json"), "{").unwrap();

        assert!(AgentStore::load(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_recovers_from_interrupted_enrollment_temp_file() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();

        // Simulate a crash while the atomic enrollment temp file is incomplete.
        fs::write(
            dir.join(".0123456789abcdef0123456789abcdef.tmp"),
            b"{\"id\":\"incomplete\"",
        )
        .unwrap();

        let mut store = AgentStore::load(&dir).unwrap();
        assert!(store.records().is_empty());

        let enrolled = store
            .create_agent("Recovery Test", &[Capability::SystemInfoRead])
            .unwrap();
        drop(store);

        // Only the atomically renamed, complete JSON record is loaded after restart.
        let restarted = AgentStore::load(&dir).unwrap();
        assert_eq!(restarted.records().len(), 1);
        assert_eq!(restarted.records()[0].id, enrolled.id);
        assert_eq!(
            restarted.authenticate(&enrolled.token).unwrap().id,
            enrolled.id
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enrollment_write_and_rename_failures_leave_no_partial_record() {
        for fault in [
            EnrollmentFault::AfterTempCreate,
            EnrollmentFault::DuringWrite,
            EnrollmentFault::BeforeRename,
        ] {
            let dir = temp_dir();
            let mut store = AgentStore::load(&dir).unwrap();
            let result = store.create_agent_with_fault(
                "Injected Enrollment Failure",
                &[Capability::SystemInfoRead],
                fault,
            );
            assert!(result.is_err());
            assert!(store.records().is_empty());
            assert!(fs::read_dir(&dir).unwrap().next().is_none());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn load_rejects_agent_record_id_path_mismatch() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        let enrolled = store
            .create_agent("Path Mismatch", &[Capability::SystemInfoRead])
            .unwrap();
        fs::rename(
            dir.join(format!("{}.json", enrolled.id)),
            dir.join("00000000000000000000000000000000.json"),
        )
        .unwrap();

        assert!(AgentStore::load(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_rejects_tampered_unimplemented_capability() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        let enrolled = store
            .create_agent("Tampered Capability", &[Capability::SystemInfoRead])
            .unwrap();
        let record_path = dir.join(format!("{}.json", enrolled.id));
        let record = fs::read_to_string(&record_path).unwrap();
        fs::write(
            &record_path,
            record.replace("system_info_read", "file_metadata_read"),
        )
        .unwrap();

        assert!(AgentStore::load(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enrollment_accepts_file_metadata_with_existing_directory_root() {
        let dir = temp_dir();
        let root = temp_dir();
        fs::create_dir_all(&root).unwrap();
        let mut store = AgentStore::load(&dir).unwrap();

        let enrolled = store
            .create_agent_with_roots(
                "Metadata Capability",
                &[Capability::FileMetadataRead],
                std::slice::from_ref(&root),
            )
            .unwrap();
        drop(store);

        let restarted = AgentStore::load(&dir).unwrap();
        assert_eq!(restarted.records().len(), 1);
        assert_eq!(
            restarted.records()[0].filesystem_roots,
            vec![fs::canonicalize(&root).unwrap()]
        );
        assert_eq!(
            restarted.authenticate(&enrolled.token).unwrap().id,
            enrolled.id
        );

        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enrollment_accepts_file_preview_with_existing_directory_root() {
        let dir = temp_dir();
        let root = temp_dir();
        fs::create_dir_all(&root).unwrap();
        let mut store = AgentStore::load(&dir).unwrap();

        let enrolled = store
            .create_agent_with_roots(
                "Preview Capability",
                &[Capability::FilePreviewRead],
                std::slice::from_ref(&root),
            )
            .unwrap();
        assert_eq!(
            store.records()[0].filesystem_roots,
            vec![fs::canonicalize(&root).unwrap()]
        );
        assert_eq!(store.authenticate(&enrolled.token).unwrap().id, enrolled.id);

        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enrollment_rejects_unimplemented_capabilities() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        assert!(
            store
                .create_agent("Unsafe Capability", &[Capability::FileMetadataRead])
                .is_err()
        );
        assert!(store.records().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enrollment_rejects_file_mutation_capability() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        assert!(
            store
                .create_agent("Mutation Capability", &[Capability::FileMutation])
                .is_err()
        );
        assert!(store.records().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_revocation_keeps_in_memory_credential_usable() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        let enrolled = store
            .create_agent("Revocation Failure", &[Capability::SystemInfoRead])
            .unwrap();
        let record_path = dir.join(format!("{}.json", enrolled.id));

        // Simulate a filesystem object that cannot be removed as a file. The
        // failed delete must not silently revoke only the in-memory copy.
        fs::remove_file(&record_path).unwrap();
        fs::create_dir(&record_path).unwrap();
        let error = store.revoke_agent(&enrolled.id).unwrap_err();

        assert!(matches!(
            error.kind(),
            io::ErrorKind::IsADirectory | io::ErrorKind::PermissionDenied | io::ErrorKind::Other
        ));
        assert_eq!(store.records().len(), 1);
        assert_eq!(store.authenticate(&enrolled.token).unwrap().id, enrolled.id);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn policy_engine_is_built_from_enrolled_records() {
        let dir = temp_dir();
        let mut store = AgentStore::load(&dir).unwrap();
        let enrolled = store
            .create_agent("Policy Test", &[Capability::SystemInfoRead])
            .unwrap();
        let engine = store.policy_engine().unwrap();
        let request = aegis_core::OperationRequest {
            request_id: "policy-test".into(),
            agent_id: enrolled.id,
            capability: Capability::SystemInfoRead,
            target: None,
            destination: None,
            preview_action: None,
            mutation_action: None,
        };
        assert!(engine.evaluate(&request).is_allowed());
        fs::remove_dir_all(dir).unwrap();
    }
}
