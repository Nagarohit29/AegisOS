//! Windows active journal handles. Keep only an identity between appends.
use crate::invalid_data;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ID_INFO, FILE_SHARE_READ, FileIdInfo, GetFileInformationByHandleEx,
};

pub(super) type Identity = (u64, [u8; 16]);

fn identity(file: &File) -> io::Result<Option<Identity>> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the file stays open and the output buffer has the layout
    // and size required for FileIdInfo. No pointer survives this call.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error().map(|n| n as u32) {
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) => {
                Ok(None)
            }
            _ => Err(error),
        };
    }
    Ok((info.FileId.Identifier != [0; 16])
        .then_some((info.VolumeSerialNumber, info.FileId.Identifier)))
}

pub(super) fn open(path: &Path, prior: &mut Option<Identity>) -> io::Result<File> {
    open_checked(path, prior, OpenOptions::new().append(true))
}

pub(super) fn open_for_recovery(path: &Path, prior: &mut Option<Identity>) -> io::Result<File> {
    // Only recovery can truncate a verified, incomplete pending record.
    open_checked(path, prior, OpenOptions::new().write(true))
}

fn open_checked(
    path: &Path,
    prior: &mut Option<Identity>,
    options: &mut OpenOptions,
) -> io::Result<File> {
    // Obtain fresh rights by name and prevent replacement or concurrent writes
    // from before verification through publication of the committed checkpoint.
    let file = options.read(true).share_mode(FILE_SHARE_READ).open(path)?;
    check_identity(prior, identity(&file)?)?;
    Ok(file)
}

fn check_identity(prior: &mut Option<Identity>, current: Option<Identity>) -> io::Result<()> {
    // Some filesystems cannot supply FileIdInfo. We still reauthenticate the
    // entire active segment on the same handle used to append. Never accept a
    // downgrade after establishing an identity, even on a subsequent retry.
    if prior.is_some() && *prior != current {
        return Err(invalid_data("active segment identity changed"));
    }
    *prior = current;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::temp_dir;
    use std::fs;
    use std::io::{Read, Seek, Write};

    #[test]
    fn unsupported_identity_never_overrides_an_established_identity() {
        let mut prior = None;
        check_identity(&mut prior, None).unwrap();
        let known = Some((1, [2; 16]));
        check_identity(&mut prior, known).unwrap();
        for different in [None, Some((2, [2; 16])), Some((1, [3; 16]))] {
            assert!(check_identity(&mut prior, different).is_err());
            assert_eq!(prior, known);
        }
    }

    #[test]
    fn segment_handle_excludes_writers_and_renames_only_during_append() {
        let dir = temp_dir("segment-open");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("segment");
        fs::write(&path, b"prior").unwrap();
        let mut file = open(&path, &mut None).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"prior");
        file.rewind().unwrap();
        file.write_all(b"-next").unwrap();
        file.sync_all().unwrap();
        assert!(OpenOptions::new().append(true).open(&path).is_err());
        assert!(fs::rename(&path, dir.join("renamed")).is_err());
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"prior-next");
        File::options()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
