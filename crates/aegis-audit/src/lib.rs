//! Broker-owned authenticated audit storage.
//!
//! The store expects its directory and key material to be protected by the
//! broker's OS identity/ACL. It is not safe to place the checkpoint beside the
//! journal in a directory writable by the gateway identity.

#[cfg(windows)]
pub mod identity;
#[cfg(feature = "managed-journal")]
pub mod managed;
pub mod pipe;
#[cfg(windows)]
mod segment;
#[cfg(windows)]
pub mod service;

use aegis_core::AuditEvent;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const FORMAT_VERSION: u8 = 1;
const GENESIS_MAC: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_RECORD_BYTES: usize = 64 * 1024;
const DEFAULT_SEGMENT_RECORDS: u64 = 1024;
const DOMAIN_RECORD: &[u8] = b"AegisOS audit HMAC record v1\0";
const DOMAIN_HEAD: &[u8] = b"AegisOS audit checkpoint v1\0";

#[cfg(test)]
use std::cell::Cell;

#[cfg(test)]
std::thread_local! {
    static HEAD_PERSIST_FAILURE_AFTER: Cell<Option<usize>> = const { Cell::new(None) };
    static FAIL_RECORD_SYNC: Cell<bool> = const { Cell::new(false) };
}

fn sync_record(file: &File) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_RECORD_SYNC.with(|fail| fail.replace(false)) {
        return Err(io::Error::other("injected journal sync failure"));
    }
    file.sync_all()
}

#[cfg(test)]
fn fail_head_persist_after_for_test(successful_persists: usize) {
    HEAD_PERSIST_FAILURE_AFTER.with(|remaining| remaining.set(Some(successful_persists)));
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    version: u8,
    segment_id: u64,
    sequence: u64,
    previous_mac: String,
    event: AuditEvent,
    mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Head {
    version: u8,
    segment_id: u64,
    sequence: u64,
    byte_offset: u64,
    last_mac: String,
    pending: Option<PendingAppend>,
    mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingAppend {
    sequence: u64,
    byte_offset: u64,
    record_len: u64,
    mac: String,
}

#[derive(Serialize)]
struct HeadUnsigned<'a> {
    version: u8,
    segment_id: u64,
    sequence: u64,
    byte_offset: u64,
    last_mac: &'a str,
    pending: &'a Option<PendingAppend>,
}

// Zero-sized in ordinary builds. Keep timings local to this publication so
// recovery and rotation cannot be mistaken for an append's two checkpoints.
struct CheckpointTiming {
    #[cfg(feature = "soak-timings")]
    flush: std::time::Duration,
    #[cfg(feature = "soak-timings")]
    publish: std::time::Duration,
}

#[derive(Clone, Copy, PartialEq)]
enum ArchiveAccess {
    ReadOnly,
    Recovery,
}

/// A bounded-segment HMAC journal. Callers must provide a secret key obtained
/// from a broker-protected key store; never accept a key from the gateway.
pub struct AuditStore {
    directory: PathBuf,
    key: [u8; 32],
    head: Head,
    segment_records: u64,
    segment_start_sequence: u64,
    segment_start_mac: String,
    #[cfg(windows)]
    segment_identity: Option<segment::Identity>,
    _lock: File,
}

impl AuditStore {
    pub fn open(directory: impl Into<PathBuf>, key: [u8; 32]) -> io::Result<Self> {
        Self::open_with_segment_limit(directory, key, DEFAULT_SEGMENT_RECORDS)
    }

    pub fn open_with_segment_limit(
        directory: impl Into<PathBuf>,
        key: [u8; 32],
        segment_records: u64,
    ) -> io::Result<Self> {
        if segment_records == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "segment limit must be nonzero",
            ));
        }
        let directory = directory.into();
        fs::create_dir_all(&directory)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("broker.lock"))?;
        lock.lock_exclusive()?;
        let head_path = directory.join("head.json");
        let store = if head_path.exists() {
            let mut store = Self::load_checkpoint(directory, key, segment_records, lock)?;
            store.recover_and_verify()?;
            store
        } else {
            let head = Head {
                version: FORMAT_VERSION,
                segment_id: 1,
                sequence: 0,
                byte_offset: 0,
                last_mac: GENESIS_MAC.to_owned(),
                pending: None,
                mac: String::new(),
            };
            let mut store = Self {
                directory,
                key,
                head,
                segment_records,
                segment_start_sequence: 0,
                segment_start_mac: GENESIS_MAC.to_owned(),
                #[cfg(windows)]
                segment_identity: None,
                _lock: lock,
            };
            let path = store.segment_path(1);
            if path.exists() {
                if fs::metadata(&path)?.len() != 0 {
                    return Err(invalid_data(
                        "journal data exists without a trusted checkpoint",
                    ));
                }
            } else {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)?
                    .sync_all()?;
            }
            store.persist_head()?;
            store
        };
        store.check_orphan_segments(ArchiveAccess::Recovery)?;
        Ok(store)
    }

    fn load_checkpoint(
        directory: PathBuf,
        key: [u8; 32],
        segment_records: u64,
        lock: File,
    ) -> io::Result<Self> {
        let bytes = read_bounded(&directory.join("head.json"), MAX_RECORD_BYTES)?;
        let store = Self {
            directory,
            key,
            head: serde_json::from_slice(&bytes).map_err(invalid_data)?,
            segment_records,
            segment_start_sequence: 0,
            segment_start_mac: GENESIS_MAC.to_owned(),
            #[cfg(windows)]
            segment_identity: None,
            _lock: lock,
        };
        store.verify_checkpoint()?;
        Ok(store)
    }

    /// Authenticate an existing, quiescent archive without creating files,
    /// promoting a pending tail or removing an orphan. Never return a writable
    /// store to the caller holding only a shared lock.
    pub fn verify_read_only(directory: impl Into<PathBuf>, key: [u8; 32]) -> io::Result<u64> {
        let directory = directory.into();
        let lock = File::open(directory.join("broker.lock"))?;
        FileExt::try_lock_shared(&lock)?;
        let mut store = Self::load_checkpoint(directory, key, DEFAULT_SEGMENT_RECORDS, lock)?;
        if store.head.pending.is_some() || store.directory.join("head.json.tmp").try_exists()? {
            return Err(invalid_data("archive requires recovery"));
        }
        let (_active, actual_len) = store.scan_committed(ArchiveAccess::ReadOnly, |_| Ok(()))?;
        if actual_len != store.head.byte_offset {
            return Err(invalid_data("unexpected bytes after committed records"));
        }
        store.check_orphan_segments(ArchiveAccess::ReadOnly)?;
        Ok(store.head.sequence)
    }

    pub fn append(&mut self, event: &AuditEvent) -> io::Result<()> {
        #[cfg(feature = "soak-timings")]
        let started = std::time::Instant::now();
        if self.head.pending.is_some() {
            self.recover_and_verify()?;
        }
        let event_bytes = serde_json::to_vec(event).map_err(invalid_data)?;
        if event_bytes.len() > MAX_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "audit event exceeds limit",
            ));
        }

        #[cfg(feature = "soak-timings")]
        let opening = started.elapsed();
        #[cfg(windows)]
        let mut file = segment::open(
            &self.segment_path(self.head.segment_id),
            &mut self.segment_identity,
        )?;
        #[cfg(windows)]
        let reader = &file;
        #[cfg(not(windows))]
        let reader = &File::open(self.segment_path(self.head.segment_id))?;
        #[cfg(feature = "soak-timings")]
        let opened = started.elapsed();
        let current_count = self.verify_active_segment(reader)?;
        #[cfg(feature = "soak-timings")]
        let verified = started.elapsed();
        if current_count >= self.segment_records {
            self.rotate_segment()?;
            #[cfg(windows)]
            {
                file = segment::open(
                    &self.segment_path(self.head.segment_id),
                    &mut self.segment_identity,
                )?;
            }
        }

        let sequence = self
            .head
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("audit sequence exhausted"))?;
        let mut envelope = Envelope {
            version: FORMAT_VERSION,
            segment_id: self.head.segment_id,
            sequence,
            previous_mac: self.head.last_mac.clone(),
            event: event.clone(),
            mac: String::new(),
        };
        envelope.mac = record_mac(&self.key, &envelope)?;
        let mut bytes = serde_json::to_vec(&envelope).map_err(invalid_data)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized audit record exceeds limit",
            ));
        }

        self.head.pending = Some(PendingAppend {
            sequence,
            byte_offset: self.head.byte_offset,
            record_len: bytes.len() as u64,
            mac: envelope.mac.clone(),
        });
        #[cfg(feature = "soak-timings")]
        let prepared = started.elapsed();
        let _intent = self.persist_head()?;
        #[cfg(feature = "soak-timings")]
        let intended = started.elapsed();
        let pending_head = self.head.clone();

        #[cfg(not(windows))]
        let mut file = OpenOptions::new()
            .append(true)
            .read(true)
            .open(self.segment_path(self.head.segment_id))?;
        if file.metadata()?.len() != self.head.byte_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "active segment offset differs from trusted checkpoint",
            ));
        }
        file.write_all(&bytes)?;
        #[cfg(feature = "soak-timings")]
        let written = started.elapsed();
        sync_record(&file)?;
        #[cfg(feature = "soak-timings")]
        let recorded = started.elapsed();

        self.head.sequence = sequence;
        self.head.byte_offset = self
            .head
            .byte_offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("audit offset exhausted"))?;
        self.head.last_mac = envelope.mac;
        self.head.pending = None;
        let _commit = self.persist_head().inspect_err(|_| {
            self.head = pending_head;
        })?;
        // Only the isolated timing build emits durations. A diagnostic write
        // must never change the result of an already committed append.
        #[cfg(feature = "soak-timings")]
        let _ = writeln!(
            io::stdout(),
            "soak_store_us={} {} {} {}\nsoak_sync_us={} {} {} {} {} {} {}",
            prepared.as_micros(),
            intended.saturating_sub(prepared).as_micros(),
            recorded.saturating_sub(intended).as_micros(),
            started.elapsed().saturating_sub(recorded).as_micros(),
            opened.saturating_sub(opening).as_micros(),
            verified.saturating_sub(opened).as_micros(),
            _intent.flush.as_micros(),
            _intent.publish.as_micros(),
            recorded.saturating_sub(written).as_micros(),
            _commit.flush.as_micros(),
            _commit.publish.as_micros(),
        );
        Ok(())
    }

    pub fn sequence(&self) -> u64 {
        self.head.sequence
    }
    pub fn head_mac(&self) -> &str {
        &self.head.last_mac
    }
    pub fn active_segment(&self) -> u64 {
        self.head.segment_id
    }

    fn verify_checkpoint(&self) -> io::Result<()> {
        if self.head.version != FORMAT_VERSION {
            return Err(invalid_data("unsupported checkpoint version"));
        }
        let expected = head_mac(&self.key, &self.head)?;
        if !constant_time_eq(expected.as_bytes(), self.head.mac.as_bytes()) {
            return Err(invalid_data("checkpoint authentication failed"));
        }
        Ok(())
    }

    fn recover_and_verify(&mut self) -> io::Result<()> {
        let (active, actual_len) = self.visit_committed(|_| Ok(()))?;
        self.recover_pending_tail(active, actual_len)
    }

    fn visit_committed(
        &mut self,
        visit: impl FnMut(&AuditEvent) -> io::Result<()>,
    ) -> io::Result<(File, u64)> {
        self.scan_committed(ArchiveAccess::Recovery, visit)
    }

    fn scan_committed(
        &mut self,
        access: ArchiveAccess,
        mut visit: impl FnMut(&AuditEvent) -> io::Result<()>,
    ) -> io::Result<(File, u64)> {
        let mut expected_sequence = 0_u64;
        let mut previous_mac = GENESIS_MAC.to_owned();
        let mut active = None;
        for segment_id in 1..=self.head.segment_id {
            let path = self.segment_path(segment_id);
            let is_active = segment_id == self.head.segment_id;
            let committed_len = if is_active {
                self.head.byte_offset
            } else {
                fs::metadata(&path)?.len()
            };
            #[cfg(windows)]
            let mut file = if access == ArchiveAccess::ReadOnly {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
                File::options()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(&path)?
            } else if is_active {
                segment::open_for_recovery(&path, &mut self.segment_identity)?
            } else {
                File::open(&path)?
            };
            #[cfg(not(windows))]
            let mut file = OpenOptions::new()
                .read(true)
                .write(is_active && access == ArchiveAccess::Recovery)
                .open(&path)?;
            let actual_len = file.metadata()?.len();
            if actual_len < committed_len {
                return Err(invalid_data(
                    "journal segment is shorter than trusted checkpoint",
                ));
            }
            if is_active {
                self.segment_start_sequence = expected_sequence;
                self.segment_start_mac = previous_mac.clone();
            }
            file.seek(SeekFrom::Start(0))?;
            let mut reader = io::BufReader::new((&mut file).take(committed_len));
            let mut line = Vec::new();
            let mut offset = 0_u64;
            loop {
                line.clear();
                let count = reader
                    .by_ref()
                    .take(MAX_RECORD_BYTES as u64 + 1)
                    .read_until(b'\n', &mut line)?;
                if count == 0 {
                    break;
                }
                if line.len() > MAX_RECORD_BYTES || line.last() != Some(&b'\n') {
                    return Err(invalid_data("invalid or oversized committed audit record"));
                }
                let envelope: Envelope = serde_json::from_slice(&line).map_err(invalid_data)?;
                if envelope.version != FORMAT_VERSION
                    || envelope.segment_id != segment_id
                    || envelope.sequence != expected_sequence + 1
                    || envelope.previous_mac != previous_mac
                {
                    return Err(invalid_data("audit sequence or chain linkage mismatch"));
                }
                let expected_mac = record_mac(&self.key, &envelope)?;
                if !constant_time_eq(expected_mac.as_bytes(), envelope.mac.as_bytes()) {
                    return Err(invalid_data("audit record authentication failed"));
                }
                visit(&envelope.event)?;
                expected_sequence = envelope.sequence;
                previous_mac = envelope.mac;
                offset = offset
                    .checked_add(count as u64)
                    .ok_or_else(|| io::Error::other("audit offset exhausted"))?;
            }
            if is_active && offset != self.head.byte_offset {
                return Err(invalid_data(
                    "checkpoint byte offset does not match active segment",
                ));
            }
            // Preserve the verified handle through any tail repair and the
            // checkpoint update. Never reopen a path to truncate a record.
            if is_active {
                active = Some((file, actual_len));
            }
        }
        if expected_sequence != self.head.sequence || previous_mac != self.head.last_mac {
            return Err(invalid_data(
                "trusted checkpoint does not match journal head",
            ));
        }
        active.ok_or_else(|| invalid_data("missing active audit segment"))
    }

    fn recover_pending_tail(&mut self, mut file: File, actual_len: u64) -> io::Result<()> {
        let Some(pending) = self.head.pending.clone() else {
            if actual_len != self.head.byte_offset {
                return Err(invalid_data(
                    "journal contains bytes beyond trusted checkpoint without an append intent",
                ));
            }
            return Ok(());
        };
        if Some(pending.sequence) != self.head.sequence.checked_add(1)
            || pending.byte_offset != self.head.byte_offset
            || pending.record_len == 0
            || pending.record_len > MAX_RECORD_BYTES as u64
        {
            return Err(invalid_data("invalid pending append checkpoint"));
        }
        let expected_end = pending
            .byte_offset
            .checked_add(pending.record_len)
            .ok_or_else(|| io::Error::other("pending audit offset exhausted"))?;
        if actual_len < pending.byte_offset {
            return Err(invalid_data(
                "journal is shorter than pending append offset",
            ));
        }
        if actual_len > expected_end {
            return Err(invalid_data("unexpected bytes follow pending audit append"));
        }
        if file.metadata()?.len() != actual_len {
            return Err(invalid_data("segment length changed during recovery"));
        }
        let mut recovered = self.head.clone();
        recovered.pending = None;
        if actual_len < expected_end {
            file.set_len(pending.byte_offset)?;
            sync_record(&file)?;
            return self.publish_recovery(recovered);
        }

        file.seek(SeekFrom::Start(pending.byte_offset))?;
        let mut bytes = vec![0_u8; pending.record_len as usize];
        file.read_exact(&mut bytes)?;
        if bytes.last() != Some(&b'\n') {
            return Err(invalid_data(
                "pending audit record is not newline terminated",
            ));
        }
        let envelope: Envelope = serde_json::from_slice(&bytes).map_err(invalid_data)?;
        if envelope.version != FORMAT_VERSION
            || envelope.segment_id != self.head.segment_id
            || envelope.sequence != pending.sequence
            || envelope.previous_mac != self.head.last_mac
            || envelope.mac != pending.mac
        {
            return Err(invalid_data(
                "pending audit record does not match authenticated append intent",
            ));
        }
        let expected_mac = record_mac(&self.key, &envelope)?;
        if !constant_time_eq(expected_mac.as_bytes(), envelope.mac.as_bytes()) {
            return Err(invalid_data("pending audit record authentication failed"));
        }
        // A complete authenticated record may only be in the OS cache if the
        // original process stopped between write_all and a successful sync.
        sync_record(&file)?;
        recovered.sequence = envelope.sequence;
        recovered.byte_offset = expected_end;
        recovered.last_mac = envelope.mac;
        self.publish_recovery(recovered)
    }

    fn publish_recovery(&mut self, recovered: Head) -> io::Result<()> {
        let pending = std::mem::replace(&mut self.head, recovered);
        if let Err(error) = self.persist_head() {
            // Retain the intent even if replacement succeeded but the final
            // directory sync failed. A retry must re-verify before appending.
            self.head = pending;
            return Err(error);
        }
        Ok(())
    }

    fn verify_active_segment(&self, file: &File) -> io::Result<u64> {
        if file.metadata()?.len() != self.head.byte_offset {
            return Err(invalid_data(
                "active segment length differs from trusted checkpoint",
            ));
        }
        let mut reader = io::BufReader::new(file);
        let mut line = Vec::new();
        let mut count = 0_u64;
        let mut sequence = self.segment_start_sequence;
        let mut previous_mac = self.segment_start_mac.clone();
        while reader.read_until(b'\n', &mut line)? != 0 {
            if line.len() > MAX_RECORD_BYTES || line.last() != Some(&b'\n') {
                return Err(invalid_data("invalid active segment record framing"));
            }
            let envelope: Envelope = serde_json::from_slice(&line).map_err(invalid_data)?;
            if envelope.version != FORMAT_VERSION
                || envelope.segment_id != self.head.segment_id
                || envelope.sequence != sequence + 1
                || envelope.previous_mac != previous_mac
            {
                return Err(invalid_data("active segment chain linkage mismatch"));
            }
            let expected = record_mac(&self.key, &envelope)?;
            if !constant_time_eq(expected.as_bytes(), envelope.mac.as_bytes()) {
                return Err(invalid_data("active segment record authentication failed"));
            }
            sequence = envelope.sequence;
            previous_mac = envelope.mac;
            count += 1;
            line.clear();
        }
        if sequence != self.head.sequence || previous_mac != self.head.last_mac {
            return Err(invalid_data("active segment does not match trusted head"));
        }
        Ok(count)
    }

    fn rotate_segment(&mut self) -> io::Result<()> {
        let next_id = self
            .head
            .segment_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("segment id exhausted"))?;
        let next_path = self.segment_path(next_id);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&next_path)?
            .sync_all()?;
        let previous_head = self.head.clone();
        let previous_start_sequence = self.segment_start_sequence;
        let previous_start_mac = self.segment_start_mac.clone();
        self.segment_start_sequence = self.head.sequence;
        self.segment_start_mac = self.head.last_mac.clone();
        let mut next = self.head.clone();
        next.segment_id = next_id;
        next.byte_offset = 0;
        self.head = next;
        if let Err(error) = self.persist_head() {
            self.head = previous_head;
            self.segment_start_sequence = previous_start_sequence;
            self.segment_start_mac = previous_start_mac;
            return Err(error);
        }
        #[cfg(windows)]
        {
            self.segment_identity = None;
        }
        Ok(())
    }

    fn check_orphan_segments(&self, access: ArchiveAccess) -> io::Result<()> {
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(id) = name
                .strip_prefix("segment-")
                .and_then(|s| s.strip_suffix(".jsonl"))
                .and_then(|s| s.parse::<u64>().ok())
            {
                if id > self.head.segment_id && access == ArchiveAccess::ReadOnly {
                    return Err(invalid_data("unexpected uncommitted audit segment"));
                }
                if id > self.head.segment_id && entry.metadata()?.len() == 0 {
                    fs::remove_file(entry.path())?;
                } else if id > self.head.segment_id {
                    return Err(invalid_data(
                        "unexpected uncommitted non-empty audit segment",
                    ));
                }
            }
        }
        Ok(())
    }

    fn segment_path(&self, id: u64) -> PathBuf {
        self.directory.join(format!("segment-{id:020}.jsonl"))
    }

    fn persist_head(&mut self) -> io::Result<CheckpointTiming> {
        #[cfg(test)]
        if HEAD_PERSIST_FAILURE_AFTER.with(|remaining| match remaining.get() {
            Some(0) => {
                remaining.set(None);
                true
            }
            Some(count) => {
                remaining.set(Some(count - 1));
                false
            }
            None => false,
        }) {
            return Err(io::Error::other("injected checkpoint persistence failure"));
        }

        let unsigned = HeadUnsigned {
            version: self.head.version,
            segment_id: self.head.segment_id,
            sequence: self.head.sequence,
            byte_offset: self.head.byte_offset,
            last_mac: &self.head.last_mac,
            pending: &self.head.pending,
        };
        let bytes = serde_json::to_vec(&unsigned).map_err(invalid_data)?;
        self.head.mac = hmac_sha256(&self.key, DOMAIN_HEAD, &bytes);
        let encoded = serde_json::to_vec(&self.head).map_err(invalid_data)?;
        let temp = self.directory.join("head.json.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&encoded)?;
        #[cfg(feature = "soak-timings")]
        let written = std::time::Instant::now();
        file.sync_all()?;
        #[cfg(feature = "soak-timings")]
        let flushed = std::time::Instant::now();
        replace_file(&temp, &self.directory.join("head.json"))?;
        sync_directory(&self.directory)?;
        Ok(CheckpointTiming {
            #[cfg(feature = "soak-timings")]
            flush: flushed.saturating_duration_since(written),
            #[cfg(feature = "soak-timings")]
            publish: flushed.elapsed(),
        })
    }
}

fn record_mac(key: &[u8; 32], envelope: &Envelope) -> io::Result<String> {
    #[derive(Serialize)]
    struct Unsigned<'a> {
        version: u8,
        segment_id: u64,
        sequence: u64,
        previous_mac: &'a str,
        event: &'a AuditEvent,
    }
    let bytes = serde_json::to_vec(&Unsigned {
        version: envelope.version,
        segment_id: envelope.segment_id,
        sequence: envelope.sequence,
        previous_mac: &envelope.previous_mac,
        event: &envelope.event,
    })
    .map_err(invalid_data)?;
    Ok(hmac_sha256(key, DOMAIN_RECORD, &bytes))
}

fn head_mac(key: &[u8; 32], head: &Head) -> io::Result<String> {
    let unsigned = HeadUnsigned {
        version: head.version,
        segment_id: head.segment_id,
        sequence: head.sequence,
        byte_offset: head.byte_offset,
        last_mac: &head.last_mac,
        pending: &head.pending,
    };
    let bytes = serde_json::to_vec(&unsigned).map_err(invalid_data)?;
    Ok(hmac_sha256(key, DOMAIN_HEAD, &bytes))
}

fn hmac_sha256(key: &[u8], domain: &[u8], message: &[u8]) -> String {
    let mut block = [0_u8; 64];
    block[..key.len().min(64)].copy_from_slice(&key[..key.len().min(64)]);
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..64 {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(domain);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    encode_hex(&outer.finalize())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn read_bounded(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len > max as u64 {
        return Err(invalid_data("checkpoint exceeds size limit"));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn invalid_data(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(windows)]
fn replace_file(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file(source: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(windows)]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    // MoveFileExW with WRITE_THROUGH is the Windows durability barrier used
    // for the atomic checkpoint replacement.
    Ok(())
}

#[cfg(not(windows))]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(windows)]
pub mod protected_key {
    use super::{invalid_data, read_bounded};
    use std::fs::OpenOptions;
    use std::io::{self, Write};
    use std::path::Path;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    const ENTROPY: &[u8] = b"AegisOS audit broker key v1";

    pub fn load_existing(directory: &Path) -> io::Result<[u8; 32]> {
        unprotect(&read_bounded(&directory.join("audit-key.dpapi"), 4096)?)
    }

    pub fn load_or_create(directory: &Path) -> io::Result<[u8; 32]> {
        let path = directory.join("audit-key.dpapi");
        if path.exists() {
            return load_existing(directory);
        }
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).map_err(|error| io::Error::other(error.to_string()))?;
        let encrypted = protect(&key)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        file.write_all(&encrypted)?;
        file.sync_all()?;
        Ok(key)
    }

    fn protect(key: &[u8; 32]) -> io::Result<Vec<u8>> {
        let input = blob(key);
        let entropy = blob(ENTROPY);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
        unsafe {
            LocalFree(output.pbData as *mut core::ffi::c_void);
        }
        Ok(bytes)
    }

    fn unprotect(encrypted: &[u8]) -> io::Result<[u8; 32]> {
        let input = blob(encrypted);
        let entropy = blob(ENTROPY);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = if output.cbData == 32 {
            let mut key = [0_u8; 32];
            unsafe {
                key.copy_from_slice(std::slice::from_raw_parts(output.pbData, 32));
            }
            Ok(key)
        } else {
            Err(invalid_data("DPAPI key has invalid length"))
        };
        unsafe {
            LocalFree(output.pbData as *mut core::ffi::c_void);
        }
        result
    }

    fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::{AuditPhase, Capability, PolicyDecision};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegis-audit-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn event(id: &str) -> AuditEvent {
        AuditEvent {
            timestamp_unix_ms: 1_700_000_000_000,
            request_id: id.into(),
            agent_id: "test-agent".into(),
            capability: Capability::SystemInfoRead,
            phase: AuditPhase::Authorization,
            decision: PolicyDecision::Allow,
            outcome: None,
        }
    }

    #[test]
    #[ignore = "manual release benchmark; run with --release --ignored --nocapture"]
    fn broker_active_segment_append_scaling_benchmark() {
        use std::time::Instant;
        for count in [1_u64, 128, 512, 1_023] {
            let dir = temp_dir(&format!("broker-bench-{count}"));
            let mut store = AuditStore::open_with_segment_limit(&dir, [0xA7; 32], 1_024).unwrap();
            for index in 0..count {
                store.append(&event(&format!("warmup-{index}"))).unwrap();
            }
            let started = Instant::now();
            store.append(&event("measured-append")).unwrap();
            let elapsed = started.elapsed();
            println!(
                "active_segment_records_before_append={count} append_ms={:.3} segment={}",
                elapsed.as_secs_f64() * 1_000.0,
                store.active_segment()
            );
            drop(store);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vector() {
        let digest = hmac_sha256(b"key", b"", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            digest,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn appends_authenticated_records_and_reopens() {
        let dir = temp_dir("append");
        let key = [0x5a; 32];
        let mut store = AuditStore::open(&dir, key).unwrap();
        store.append(&event("one")).unwrap();
        store.append(&event("two")).unwrap();
        assert_eq!(store.sequence(), 2);
        drop(store);
        let reopened = AuditStore::open(&dir, key).unwrap();
        assert_eq!(reopened.sequence(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn active_segment_identity_change_is_rejected_even_with_matching_contents() {
        let dir = temp_dir("segment-identity");
        let mut store = AuditStore::open(&dir, [0x37; 32]).unwrap();
        store.append(&event("initial")).unwrap();
        let first = store.segment_path(1);
        let saved = dir.join("original");
        let bytes = fs::read(&first).unwrap();
        let checkpoint = fs::read(dir.join("head.json")).unwrap();
        fs::rename(&first, &saved).unwrap();
        fs::write(&first, &bytes).unwrap();
        assert_eq!(
            store.append(&event("swapped")).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(store.append(&event("still-swapped")).is_err());
        assert_eq!(fs::read(&first).unwrap(), bytes);
        assert_eq!(fs::read(&saved).unwrap(), bytes);
        assert_eq!(fs::read(dir.join("head.json")).unwrap(), checkpoint);
        assert_eq!(store.sequence(), 1);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn pending_recovery_rejects_replaced_segment_before_repair_or_promotion() {
        for partial in [false, true] {
            let dir = temp_dir("recovery-identity");
            let key = [0x34; 32];
            let mut store = AuditStore::open(&dir, key).unwrap();
            store.append(&event("first")).unwrap();
            fail_head_persist_after_for_test(1);
            assert!(store.append(&event("pending")).is_err());
            let path = store.segment_path(1);
            if partial {
                File::options()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(store.head.byte_offset + 1)
                    .unwrap();
            }
            let checkpoint = fs::read(dir.join("head.json")).unwrap();
            let bytes = fs::read(&path).unwrap();
            let saved = dir.join("original");
            fs::rename(&path, &saved).unwrap();
            fs::write(&path, &bytes).unwrap();
            assert!(store.append(&event("blocked")).is_err());
            assert_eq!(store.sequence(), 1);
            assert!(store.head.pending.is_some());
            assert_eq!(fs::read(dir.join("head.json")).unwrap(), checkpoint);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            fs::remove_file(&path).unwrap();
            fs::rename(&saved, &path).unwrap();
            store.append(&event("next")).unwrap();
            drop(store);
            assert_eq!(
                AuditStore::open(&dir, key).unwrap().sequence(),
                if partial { 2 } else { 3 }
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    #[cfg(windows)]
    fn recovery_excludes_writers_while_visiting_committed_entries() {
        let dir = temp_dir("recovery-sharing");
        let mut store = AuditStore::open(&dir, [0x35; 32]).unwrap();
        store.append(&event("first")).unwrap();
        let path = store.segment_path(1);
        let mut visited = false;
        store
            .visit_committed(|_| {
                visited = true;
                assert!(File::options().append(true).open(&path).is_err());
                Ok(())
            })
            .unwrap();
        assert!(visited);
        File::options().append(true).open(&path).unwrap();
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn competing_writer_blocks_before_intent_and_rotation_rebinds_the_segment() {
        let dir = temp_dir("segment-writer");
        let key = [0x38; 32];
        let mut store = AuditStore::open_with_segment_limit(&dir, key, 2).unwrap();
        store.append(&event("first")).unwrap();
        let checkpoint = fs::read(dir.join("head.json")).unwrap();
        let contender = OpenOptions::new()
            .append(true)
            .open(store.segment_path(1))
            .unwrap();
        let error = store.append(&event("contended")).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32)
        );
        assert!(store.head.pending.is_none());
        assert_eq!(fs::read(dir.join("head.json")).unwrap(), checkpoint);
        drop(contender);
        for label in ["second", "third", "fourth"] {
            store.append(&event(label)).unwrap();
        }
        assert_eq!(store.active_segment(), 2);
        drop(store);
        assert_eq!(AuditStore::open(&dir, key).unwrap().sequence(), 4);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn detects_same_length_active_segment_tamper_before_next_append() {
        let dir = temp_dir("live-tamper");
        let key = [0x32; 32];
        let mut store = AuditStore::open(&dir, key).unwrap();
        store.append(&event("first")).unwrap();
        let path = dir.join("segment-00000000000000000001.jsonl");
        let mut bytes = fs::read(&path).unwrap();
        let position = bytes
            .windows(5)
            .position(|window| window == b"first")
            .unwrap();
        bytes[position] = b'X';
        fs::write(&path, bytes).unwrap();
        assert!(store.append(&event("second")).is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn broker_lock_excludes_a_second_writer_process_handle() {
        use fs2::FileExt;
        let dir = temp_dir("lock");
        let store = AuditStore::open(&dir, [0x31; 32]).unwrap();
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("broker.lock"))
            .unwrap();
        assert!(contender.try_lock_exclusive().is_err());
        drop(contender);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn detects_record_edit_and_checkpoint_tamper() {
        let dir = temp_dir("tamper");
        let key = [0x33; 32];
        let mut store = AuditStore::open(&dir, key).unwrap();
        store.append(&event("auth")).unwrap();
        drop(store);
        let path = dir.join("segment-00000000000000000001.jsonl");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["event"]["request_id"] = "changed".into();
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(AuditStore::open(&dir, key).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn detects_checkpoint_rollback_and_journal_truncation() {
        let dir = temp_dir("rollback");
        let key = [0x11; 32];
        let mut store = AuditStore::open(&dir, key).unwrap();
        store.append(&event("one")).unwrap();
        let checkpoint_one = fs::read(dir.join("head.json")).unwrap();
        store.append(&event("two")).unwrap();
        drop(store);
        fs::write(dir.join("head.json"), checkpoint_one).unwrap();
        // Rolling back only the checkpoint is detected because its committed
        // offset/sequence no longer matches the journal's contents.
        assert!(AuditStore::open(&dir, key).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    fn prepare_interrupted_append(
        directory: &Path,
        key: [u8; 32],
        event: &AuditEvent,
        partial: bool,
    ) {
        let mut store = AuditStore::open(directory, key).unwrap();
        let sequence = store.head.sequence + 1;
        let mut envelope = Envelope {
            version: FORMAT_VERSION,
            segment_id: store.head.segment_id,
            sequence,
            previous_mac: store.head.last_mac.clone(),
            event: event.clone(),
            mac: String::new(),
        };
        envelope.mac = record_mac(&key, &envelope).unwrap();
        let mut bytes = serde_json::to_vec(&envelope).unwrap();
        bytes.push(b'\n');
        store.head.pending = Some(PendingAppend {
            sequence,
            byte_offset: store.head.byte_offset,
            record_len: bytes.len() as u64,
            mac: envelope.mac,
        });
        store.persist_head().unwrap();
        if partial {
            OpenOptions::new()
                .append(true)
                .open(store.segment_path(store.head.segment_id))
                .unwrap()
                .write_all(&bytes[..bytes.len() / 2])
                .unwrap();
        } else {
            OpenOptions::new()
                .append(true)
                .open(store.segment_path(store.head.segment_id))
                .unwrap()
                .write_all(&bytes)
                .unwrap();
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(store.segment_path(store.head.segment_id))
            .unwrap()
            .sync_all()
            .unwrap();
    }

    #[test]
    fn pending_recovery_retries_record_sync_before_promotion() {
        let dir = temp_dir("retry-sync");
        let key = [0x41; 32];
        let mut store = AuditStore::open(&dir, key).unwrap();
        store.append(&event("acknowledged")).unwrap();
        FAIL_RECORD_SYNC.with(|fail| fail.set(true));
        assert!(store.append(&event("uncertain")).is_err());
        let pending = fs::read(dir.join("head.json")).unwrap();
        assert_eq!(store.sequence(), 1);
        assert!(store.head.pending.is_some());
        drop(store);

        // A complete record can still be readable in the filesystem cache.
        FAIL_RECORD_SYNC.with(|fail| fail.set(true));
        assert!(AuditStore::open(&dir, key).is_err());
        assert_eq!(fs::read(dir.join("head.json")).unwrap(), pending);
        let mut store = AuditStore::open(&dir, key).unwrap();
        assert_eq!(store.sequence(), 2);
        store.append(&event("subsequent")).unwrap();
        drop(store);
        assert_eq!(AuditStore::open(&dir, key).unwrap().sequence(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_recovery_keeps_intent_when_checkpoint_publication_fails() {
        for partial in [false, true] {
            let dir = temp_dir("retry-head");
            let key = [0x42; 32];
            let mut store = AuditStore::open(&dir, key).unwrap();
            store.append(&event("first")).unwrap();
            let first_mac = store.head_mac().to_owned();
            fail_head_persist_after_for_test(1);
            assert!(store.append(&event("second")).is_err());
            if partial {
                let file = OpenOptions::new()
                    .write(true)
                    .open(store.segment_path(1))
                    .unwrap();
                file.set_len(store.head.byte_offset + 1).unwrap();
            }
            let pending = fs::read(dir.join("head.json")).unwrap();
            fail_head_persist_after_for_test(0);
            assert!(store.append(&event("blocked")).is_err());
            assert_eq!(fs::read(dir.join("head.json")).unwrap(), pending);
            assert_eq!(store.sequence(), 1);
            assert_eq!(store.head_mac(), first_mac);
            assert!(store.head.pending.is_some());
            store.append(&event("next")).unwrap();
            drop(store);
            let mut ids = Vec::new();
            let mut reopened = AuditStore::open(&dir, key).unwrap();
            reopened
                .visit_committed(|record| {
                    ids.push(record.request_id.clone());
                    Ok(())
                })
                .unwrap();
            if partial {
                assert_eq!(ids, ["first", "next"]);
            } else {
                assert_eq!(ids, ["first", "second", "next"]);
            }
            drop(reopened);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn inspect_authenticates_rotated_history_and_refuses_a_live_writer() {
        let dir = temp_dir("inspect-rotated");
        let key = [0x72; 32];
        assert!(AuditStore::verify_read_only(&dir, key).is_err());
        assert!(!dir.exists());
        let mut store = AuditStore::open_with_segment_limit(&dir, key, 1).unwrap();
        store.append(&event("first")).unwrap();
        store.append(&event("second")).unwrap();
        let first = store.segment_path(1);
        let active = store.segment_path(2);
        assert!(AuditStore::verify_read_only(&dir, key).is_err());
        drop(store);
        assert!(AuditStore::verify_read_only(&dir, [1; 32]).is_err());
        #[cfg(windows)]
        let reader = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
            File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&active)
                .unwrap()
        };
        assert_eq!(AuditStore::verify_read_only(&dir, key).unwrap(), 2);
        #[cfg(windows)]
        drop(reader);
        let bytes = fs::read(&first).unwrap();
        let altered = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("first", "other");
        fs::write(&first, &altered).unwrap();
        assert!(AuditStore::verify_read_only(&dir, key).is_err());
        assert_eq!(fs::read(&first).unwrap(), altered.as_bytes());
        fs::write(&first, bytes).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&active)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(AuditStore::verify_read_only(&dir, key).is_err());
        assert!(fs::read(active).unwrap().ends_with(b"x"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn inspect_preserves_both_interrupted_tails_for_normal_recovery() {
        for partial in [false, true] {
            let dir = temp_dir("inspect-pending");
            let key = [0x73; 32];
            prepare_interrupted_append(&dir, key, &event("pending"), partial);
            let head = dir.join("head.json");
            let segment = dir.join("segment-00000000000000000001.jsonl");
            let checkpoint = fs::read(&head).unwrap();
            let tail = fs::read(&segment).unwrap();
            assert!(AuditStore::verify_read_only(&dir, key).is_err());
            assert_eq!(fs::read(head).unwrap(), checkpoint);
            assert_eq!(fs::read(segment).unwrap(), tail);
            let recovered = AuditStore::open(&dir, key).unwrap();
            let count = u64::from(!partial);
            assert_eq!(recovered.sequence(), count);
            drop(recovered);
            assert_eq!(AuditStore::verify_read_only(&dir, key).unwrap(), count);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn inspect_rejects_unpublished_files_without_cleaning_them_up() {
        let dir = temp_dir("inspect-orphan");
        let key = [0x74; 32];
        let store = AuditStore::open(&dir, key).unwrap();
        let orphan = store.segment_path(2);
        drop(store);
        for (path, bytes) in [
            (dir.join("head.json.tmp"), &b"incomplete"[..]),
            (orphan.clone(), &b"unexpected"[..]),
            (orphan, &b""[..]),
        ] {
            fs::write(&path, bytes).unwrap();
            assert!(AuditStore::verify_read_only(&dir, key).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovers_fully_flushed_pending_append_after_crash() {
        let dir = temp_dir("crash-full");
        let key = [0x77; 32];
        prepare_interrupted_append(&dir, key, &event("committed-by-recovery"), false);
        let reopened = AuditStore::open(&dir, key).unwrap();
        assert_eq!(reopened.sequence(), 1);
        assert!(reopened.head.pending.is_none());
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovers_after_checkpoint_commit_failure() {
        let dir = temp_dir("checkpoint-failure");
        let key = [0x7a; 32];
        let mut store = AuditStore::open(&dir, key).unwrap();
        fail_head_persist_after_for_test(1);
        assert!(
            store
                .append(&event("recover-after-commit-failure"))
                .is_err()
        );
        drop(store);

        let reopened = AuditStore::open(&dir, key).unwrap();
        assert_eq!(reopened.sequence(), 1);
        assert!(reopened.head.pending.is_none());
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn truncates_partial_pending_append_after_crash() {
        let dir = temp_dir("crash-partial");
        let key = [0x78; 32];
        prepare_interrupted_append(&dir, key, &event("partial"), true);
        let reopened = AuditStore::open(&dir, key).unwrap();
        assert_eq!(reopened.sequence(), 0);
        assert_eq!(
            fs::metadata(dir.join("segment-00000000000000000001.jsonl"))
                .unwrap()
                .len(),
            0
        );
        assert!(reopened.head.pending.is_none());
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_journal_extension_without_authenticated_intent() {
        let dir = temp_dir("unexpected-tail");
        let key = [0x79; 32];
        let store = AuditStore::open(&dir, key).unwrap();
        drop(store);
        let path = dir.join("segment-00000000000000000001.jsonl");
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"untrusted extension\n")
            .unwrap();
        assert!(AuditStore::open(&dir, key).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rotates_segments_and_preserves_global_chain() {
        let dir = temp_dir("rotation");
        let key = [0x88; 32];
        let mut store = AuditStore::open_with_segment_limit(&dir, key, 2).unwrap();
        for n in 0..5 {
            store.append(&event(&format!("event-{n}"))).unwrap();
        }
        assert_eq!(store.sequence(), 5);
        assert_eq!(store.active_segment(), 3);
        drop(store);
        let reopened = AuditStore::open_with_segment_limit(&dir, key, 2).unwrap();
        assert_eq!(reopened.sequence(), 5);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn preserves_chain_across_deterministic_append_sequences_and_reopens() {
        let dir = temp_dir("property-sequence");
        let key = [0x42; 32];
        let segment_limit = 7;
        let mut state = 0x9e37_79b9_u64;
        let mut store = AuditStore::open_with_segment_limit(&dir, key, segment_limit).unwrap();

        for index in 0..257_u64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let id = format!("sequence-{index}-{:016x}", state);
            store.append(&event(&id)).unwrap();

            if index % 23 == 22 {
                assert_eq!(store.sequence(), index + 1);
                drop(store);
                store = AuditStore::open_with_segment_limit(&dir, key, segment_limit).unwrap();
                assert_eq!(store.sequence(), index + 1);
            }
        }

        assert_eq!(store.sequence(), 257);
        assert_eq!(store.active_segment(), 37);
        drop(store);

        let reopened = AuditStore::open_with_segment_limit(&dir, key, segment_limit).unwrap();
        assert_eq!(reopened.sequence(), 257);
        assert_eq!(reopened.active_segment(), 37);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn detects_wrong_key_and_missing_committed_segment() {
        let dir = temp_dir("wrong-key");
        let mut store = AuditStore::open(&dir, [0x22; 32]).unwrap();
        store.append(&event("event")).unwrap();
        drop(store);
        assert!(AuditStore::open(&dir, [0x23; 32]).is_err());
        fs::remove_file(dir.join("segment-00000000000000000001.jsonl")).unwrap();
        assert!(AuditStore::open(&dir, [0x22; 32]).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
