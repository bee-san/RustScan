//! Files that are either complete or not there.

use anyhow::{bail, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// A file for the results of a scan.
///
/// The results are written to a temporary file next to it, which gets its real
/// name once it is complete. If the scan is interrupted, there is no file, and
/// one that was there before stays as it was.
#[derive(Debug)]
pub struct ResultFile {
    path: PathBuf,
    overwrite: bool,
    /// A pipe or a device, such as `/dev/null`. It holds nothing that could get
    /// lost, and must not be replaced by a file.
    is_stream: bool,
}

impl ResultFile {
    /// Checks that `path` can be written, to find out before a long scan and
    /// not after it. Changes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if there is already a file and `overwrite` is not set,
    /// or if no file can be created there.
    pub fn new(path: &Path, overwrite: bool) -> Result<Self> {
        let mut file = Self {
            path: path.to_owned(),
            overwrite,
            is_stream: false,
        };
        match fs::metadata(path) {
            Ok(found) if found.is_dir() => bail!("{} is a folder", path.display()),
            Ok(found) if !found.is_file() => {
                file.is_stream = true;
                return Ok(file);
            }
            // Replace what a link points to, not the link.
            Ok(_) if overwrite => file.path = fs::canonicalize(path)?,
            _ => file.check_is_free()?,
        }

        let (temporary, _) = file.create_temporary()?;
        fs::remove_file(temporary)?;
        Ok(file)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Fails if there is something that must not be replaced.
    fn check_is_free(&self) -> Result<()> {
        // This also finds a link to nowhere.
        if !self.overwrite && fs::symlink_metadata(&self.path).is_ok() {
            bail!(
                "{} already exists. Choose another name, or add --overwrite to replace it",
                self.path.display()
            );
        }
        Ok(())
    }

    /// Creates an empty file in the same folder.
    fn create_temporary(&self) -> Result<(PathBuf, File)> {
        let mut number = 0;
        loop {
            let name = format!("rustscan-{}-{number}.tmp", std::process::id());
            let path = self.path.with_file_name(name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((path, file)),
                // A RustScan in another container can have the same process ID.
                Err(e) if e.kind() == ErrorKind::AlreadyExists && number < 1000 => number += 1,
                Err(e) => {
                    return Err(e).with_context(|| format!("can't create {}", self.path.display()))
                }
            }
        }
    }

    /// Writes the whole file.
    ///
    /// # Errors
    ///
    /// Returns an error if that fails, or if somebody else has created the file
    /// since [`ResultFile::new`]. In the second case, the error says where the
    /// results are.
    pub fn write(&self, contents: &str) -> Result<()> {
        let context = || format!("can't write {}", self.path.display());
        if self.is_stream {
            let mut stream = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .with_context(context)?;
            return stream.write_all(contents.as_bytes()).with_context(context);
        }

        let (temporary, mut file) = self.create_temporary()?;
        let written = file
            .write_all(contents.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            let _ = fs::remove_file(&temporary);
            return Err(e).with_context(context);
        }

        let where_else = || format!("the results are in {}", temporary.display());
        self.check_is_free().with_context(where_else)?;
        if let Ok(old) = fs::metadata(&self.path) {
            // Results that only some users could read stay that way.
            let _ = fs::set_permissions(&temporary, old.permissions());
        }
        if fs::rename(&temporary, &self.path).is_err() {
            // A single file that is mounted into a container can't be replaced.
            fs::copy(&temporary, &self.path)
                .with_context(context)
                .with_context(where_else)?;
            let _ = fs::remove_file(&temporary);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new, empty folder.
    fn folder(name: &str) -> PathBuf {
        let name = format!("rustscan-output-{}-{name}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        folder
    }

    fn files(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_file_appears_when_it_is_complete() {
        let folder = folder("new");
        let path = folder.join("a.json");

        let file = ResultFile::new(&path, false).unwrap();
        assert!(files(&folder).is_empty());
        file.write("results").unwrap();

        assert_eq!(files(&folder), ["a.json"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "results");
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn an_old_file_is_only_replaced_if_asked_for() {
        let folder = folder("old");
        let path = folder.join("a.json");
        fs::write(&path, "old").unwrap();

        let error = ResultFile::new(&path, false).unwrap_err().to_string();
        assert!(error.contains("--overwrite"), "{}", error);

        let file = ResultFile::new(&path, true).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        file.write("new").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(files(&folder), ["a.json"]);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn results_are_kept_if_the_name_was_taken_during_the_scan() {
        let folder = folder("taken");
        let path = folder.join("a.json");
        let file = ResultFile::new(&path, false).unwrap();
        fs::write(&path, "other").unwrap();

        let error = file.write("results").unwrap_err().to_string();

        assert_eq!(fs::read_to_string(&path).unwrap(), "other");
        let names = files(&folder);
        assert_eq!(names.len(), 2);
        assert!(error.contains(&names[1]), "{}", error);
        let kept = fs::read_to_string(folder.join(&names[1])).unwrap();
        assert_eq!(kept, "results");
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn places_without_room_for_a_file_are_an_error() {
        let folder = folder("bad");
        for path in [folder.clone(), folder.join("missing").join("a.json")] {
            for overwrite in [false, true] {
                assert!(ResultFile::new(&path, overwrite).is_err());
            }
        }
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn links_devices_and_permissions_stay() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let folder = folder("unix");
        let (path, link) = (folder.join("a.json"), folder.join("latest"));
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        symlink("a.json", &link).unwrap();

        assert!(ResultFile::new(&link, false).is_err());
        let file = ResultFile::new(&link, true).unwrap();
        file.write("new").unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // A link to nowhere is not free either.
        symlink("nowhere", folder.join("dangling")).unwrap();
        assert!(ResultFile::new(&folder.join("dangling"), false).is_err());

        for overwrite in [false, true] {
            let null = ResultFile::new(Path::new("/dev/null"), overwrite).unwrap();
            null.write("results").unwrap();
            assert!(!fs::metadata("/dev/null").unwrap().is_file());
        }
        fs::remove_dir_all(folder).unwrap();
    }
}
