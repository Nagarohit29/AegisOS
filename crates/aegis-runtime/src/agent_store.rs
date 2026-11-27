use aegis_core::{AgentPolicy, Capability, PolicyEngine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const MAX_ENROLLED_AGENTS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub capabilities: Vec<Capability>,
    #[serde(default)]
    filesystem_roots: Vec<PathBuf>,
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

            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            if file_type.is_symlink() || !file_type.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "agent record is not a regular file",
                ));
            }

            let record: AgentRecord =
                serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
            let stem = path
                .file_stem()
                .and_then(|v| v.to_str())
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
                Capability::SystemInfoRead | Capability::ProcessListRead
            )
        }) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "requested capability is not enabled for enrollment",
            ));
        }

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
            filesystem_roots: Vec::new(),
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
        let write_result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            serde_json::to_writer(&mut file, &record).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            set_private_file_permissions(&temp_path)?;
            fs::rename(&temp_path, &final_path)?;
            Ok::<(), io::Error>(())
        })();

        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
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
    if !is_valid_id(&record.id)
        || record.name.trim().is_empty()
        || record.name.len() > 64
        || record.name.chars().any(char::is_control)
        || decode_hex_32(&record.token_hash_hex).is_none()
        || !record.filesystem_roots.is_empty()
        || record.capabilities.is_empty()
        || record.capabilities.iter().any(|cap| {
            !matches!(
                cap,
                Capability::SystemInfoRead | Capability::ProcessListRead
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
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-agent-store-{}-{nonce}",
            std::process::id()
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
        };
        assert!(engine.evaluate(&request).is_allowed());
        fs::remove_dir_all(dir).unwrap();
    }
}
