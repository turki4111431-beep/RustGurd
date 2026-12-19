//! Bound reads before parsing. Refuse symlinks, Windows reparse points and
//! special files. Open descendants relative to already opened directories.
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::error::{Error, READ, Result, WRITE};

pub fn linked(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

pub fn root_dir(root: &Path) -> Result<Dir> {
    let meta = root.symlink_metadata().map_err(|_| READ)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(READ);
        }
    }
    if !meta.is_dir() {
        return Err(READ);
    }
    Dir::open_ambient_dir(root, cap_std::ambient_authority()).map_err(|_| READ)
}

pub fn open(dir: &Dir, name: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &opts).map_err(|_| READ)?;
    let meta = file.metadata().map_err(|_| READ)?;
    if linked(&meta) || !meta.is_file() {
        return Err(READ);
    }
    Ok(file)
}

pub fn read_optional(dir: &Dir, name: &str, limit: u64, bad: Error) -> Result<Option<String>> {
    let meta = match dir.symlink_metadata(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(bad),
        Ok(meta) => meta,
    };
    if !meta.is_file() || linked(&meta) || meta.len() > limit {
        return Err(bad);
    }
    let file = open(dir, Path::new(name)).map_err(|_| bad)?;
    let mut text = String::new();
    file.take(limit + 1)
        .read_to_string(&mut text)
        .map_err(|_| bad)?;
    if text.len() as u64 != meta.len() || text.len() as u64 > limit {
        return Err(bad);
    }
    Ok(Some(text))
}

pub fn write_atomic(
    path: &Path,
    replace: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    root_dir(parent).map_err(|_| WRITE)?;
    if let Ok(meta) = path.symlink_metadata() {
        if !replace || !meta.is_file() {
            return Err(WRITE);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err(WRITE);
            }
        }
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|_| WRITE)?;
    {
        let mut output = io::BufWriter::new(tmp.as_file_mut());
        write(&mut output)?;
        output.flush().map_err(|_| WRITE)?;
    }
    tmp.as_file().sync_all().map_err(|_| WRITE)?;
    if replace {
        tmp.persist(path)
    } else {
        tmp.persist_noclobber(path)
    }
    .map_err(|_| WRITE)?;
    Ok(())
}
