//! Workspace-relative, gated operations on regular text files.
mod text;

use crate::{
    config::{Config, Trust},
    gate::Gate,
};
use anyhow::{Context, Result, bail, ensure};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{ErrorKind, Read, Seek, Write},
    path::{Component, Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Forbidden(&'static str);

#[derive(Debug, PartialEq, Eq)]
struct Target {
    anchor: PathBuf,
    relative: PathBuf,
    label: String,
    exists: bool,
    force_ask: Option<&'static str>,
}

// Only '*' has special meaning. Match the entire name, not a substring.
fn glob(pattern: &str, value: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap();
    if first == pattern {
        return value == first;
    }
    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };
    let last = parts.next_back().unwrap();
    let Some(middle) = rest.strip_suffix(last) else {
        return false;
    };
    rest = middle;
    for part in parts {
        let Some((_, tail)) = rest.split_once(part) else {
            return false;
        };
        rest = tail;
    }
    true
}

fn policy_name(s: &str) -> String {
    if cfg!(windows) {
        s.replace('\\', "/").to_lowercase()
    } else {
        s.to_owned()
    }
}

fn sensitive(cfg: &Config, path: &Path) -> bool {
    let mut lexical = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => (),
            Component::ParentDir if lexical.file_name().is_some() => {
                lexical.pop();
            }
            _ => lexical.push(component.as_os_str()),
        }
    }
    let name = policy_name(&lexical.to_string_lossy());
    // An absolute request on Windows may omit canonicalize()'s verbatim prefix.
    let ordinary = |s: String| {
        if cfg!(windows)
            && let Some(unc) = s.strip_prefix("//?/unc/")
        {
            return format!("//{unc}");
        }
        if cfg!(windows)
            && let Some(disk) = s.strip_prefix("//?/")
        {
            return disk.to_string();
        }
        s
    };
    let name = ordinary(name);
    let root = ordinary(policy_name(&cfg.workspace.root.to_string_lossy()));
    let relative = name
        .strip_prefix(root.trim_end_matches('/'))
        .and_then(|s| s.strip_prefix('/'))
        .unwrap_or(&name);
    let basename = relative.rsplit('/').next().unwrap_or(relative);
    cfg.fs.sensitive_path_patterns.iter().any(|pat| {
        let pat = policy_name(pat);
        glob(&pat, relative) || glob(&pat, basename)
    })
}

#[cfg(windows)]
fn check_windows_path(cfg: &Config, path: &Path) -> Result<()> {
    use std::{ffi::OsStr, path::Prefix};
    fn share(path: &Path) -> Option<(&OsStr, &OsStr)> {
        match path.components().next()? {
            Component::Prefix(p) => match p.kind() {
                Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => Some((host, share)),
                _ => None,
            },
            _ => None,
        }
    }
    // Even a metadata probe can send credentials to an unrelated SMB server.
    if !cfg.workspace.allow_outside_workspace
        && let Some((host, name)) = share(path)
        && !share(&cfg.workspace.root)
            .is_some_and(|(h, n)| host.eq_ignore_ascii_case(h) && name.eq_ignore_ascii_case(n))
    {
        return Err(Forbidden("network share is outside workspace").into());
    }
    if !path.is_absolute()
        && (path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))))
    {
        return Err(Forbidden("use a workspace-relative or fully absolute path").into());
    }
    for part in path.components() {
        match part {
            Component::Prefix(p)
                if !matches!(
                    p.kind(),
                    Prefix::Disk(_)
                        | Prefix::UNC(_, _)
                        | Prefix::VerbatimDisk(_)
                        | Prefix::VerbatimUNC(_, _)
                ) =>
            {
                return Err(Forbidden("device paths are not allowed").into());
            }
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                let stem = name
                    .split('.')
                    .next()
                    .unwrap()
                    .trim_end()
                    .to_ascii_uppercase();
                let device = matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                ) || stem
                    .strip_prefix("COM")
                    .or_else(|| stem.strip_prefix("LPT"))
                    .is_some_and(|n| {
                        n.len() == 1 && n.as_bytes()[0].is_ascii_digit()
                            || matches!(n, "¹" | "²" | "³")
                    });
                if device || name.contains([':', '/', '\\']) || name.ends_with(['.', ' ']) {
                    return Err(Forbidden(
                        "ambiguous Windows path, alternate stream or device name",
                    )
                    .into());
                }
            }
            _ => (),
        }
    }
    Ok(())
}

fn resolve(cfg: &Config, request: &Path) -> Result<Target> {
    #[cfg(windows)]
    check_windows_path(cfg, request)?;
    // Config::load canonicalizes the root once. Do not silently adopt a redirected root.
    let root = &cfg.workspace.root;
    let joined = root.join(request);
    let mut ancestor = joined.as_path();
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                ancestor = ancestor.parent().context("cannot resolve file ancestor")?
            }
            Err(e) => return Err(e).context("cannot inspect file path"),
        }
    }
    let exists = ancestor == joined;
    if !exists && request.components().any(|c| c == Component::ParentDir) {
        return Err(Forbidden("a missing file path cannot contain '..' components").into());
    }
    // A dangling symlink is an existing directory entry, NOT a safe missing leaf.
    let base = ancestor
        .canonicalize()
        .context("cannot resolve file path or its nearest existing ancestor")?;
    if !cfg.workspace.allow_outside_workspace && !base.starts_with(root) {
        return Err(Forbidden("target is outside workspace").into());
    }
    if !exists && !fs::metadata(&base)?.is_dir() {
        bail!(Forbidden("nearest existing ancestor is not a directory"));
    }
    let resolved = if exists {
        base
    } else {
        base.join(joined.strip_prefix(ancestor)?)
    };
    #[cfg(windows)]
    check_windows_path(cfg, &resolved)?;
    let anchor = if resolved.starts_with(root) {
        root.as_path()
    } else {
        resolved
            .ancestors()
            .last()
            .context("missing filesystem root")?
    };
    let relative = resolved.strip_prefix(anchor)?.to_owned();
    if relative.file_name().is_none() || (exists && !fs::metadata(&resolved)?.is_file()) {
        bail!(Forbidden("target is not a regular file"));
    }
    let label_path = resolved.strip_prefix(root).unwrap_or(&resolved);
    let force_ask =
        if sensitive(cfg, &resolved) || sensitive(cfg, &joined) || sensitive(cfg, request) {
            Some("[SENSITIVE PATH] file policy requires manual approval")
        } else if resolved.to_str().is_none() {
            Some("cannot evaluate path policy on a non-Unicode target")
        } else {
            None
        };
    Ok(Target {
        anchor: anchor.into(),
        relative,
        exists,
        label: label_path.to_string_lossy().into_owned(),
        force_ask,
    })
}

async fn target(cfg: &Config, gate: &Gate, tool: &str, path: &str) -> Result<Target> {
    match resolve(cfg, Path::new(path)) {
        Ok(t) => Ok(t),
        Err(e) if e.is::<Forbidden>() => Err(e),
        Err(e) => {
            gate.approve_fs(
                cfg,
                Trust::Ask,
                Some(if sensitive(cfg, &cfg.workspace.root.join(path)) {
                    "[SENSITIVE PATH] path resolution failed; retry requires manual approval"
                } else {
                    "path resolution failed; retry requires manual approval"
                }),
                tool,
                path,
                json!({"error":e.to_string()}),
            )
            .await?;
            // Approval permits retrying, never using an unresolved path.
            resolve(cfg, Path::new(path))
        }
    }
}

impl Target {
    // Open canonical components relative to pinned directory handles. A symlink
    // substituted while the prompt was open cannot redirect a later open/mkdir.
    fn open(&self, options: &mut OpenOptions, make_dirs: bool) -> Result<fs::File> {
        let volume = self
            .anchor
            .ancestors()
            .last()
            .context("missing filesystem root")?;
        let mut dir = Dir::open_ambient_dir(volume, ambient_authority())?;
        // The workspace root itself may have been replaced since canonicalization.
        for part in self.anchor.strip_prefix(volume)?.components() {
            let Component::Normal(name) = part else {
                bail!("invalid canonical workspace root");
            };
            dir = dir.open_dir_nofollow(name)?;
        }
        for component in self
            .relative
            .parent()
            .context("missing parent directory")?
            .components()
        {
            let Component::Normal(name) = component else {
                bail!("invalid resolved path");
            };
            dir = match dir.open_dir_nofollow(name) {
                Err(e) if make_dirs && e.kind() == ErrorKind::NotFound => {
                    if let Err(e) = dir.create_dir(name)
                        && e.kind() != ErrorKind::AlreadyExists
                    {
                        return Err(e.into());
                    }
                    dir.open_dir_nofollow(name)?
                }
                result => result.context("cannot open target parent directory")?,
            };
        }
        let file = dir
            .open_with(
                self.relative.file_name().context("missing filename")?,
                options.follow(FollowSymlinks::No),
            )?
            .into_std();
        ensure!(file.metadata()?.is_file(), "target is not a regular file");
        Ok(file)
    }
}

pub async fn read(
    cfg: &Config,
    gate: &Gate,
    path: &str,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    let t = target(cfg, gate, "read", path).await?;
    ensure!(t.exists, "file does not exist");
    gate.approve_fs(
        cfg,
        cfg.fs.read_trust,
        t.force_ask,
        "read",
        &t.label,
        json!({"action":"read", "offset":offset, "limit":limit}),
    )
    .await?;
    ensure!(
        t == target(cfg, gate, "read", path).await?,
        "target changed during approval; retry read"
    );
    let cap = cfg.fs.max_read_bytes;
    tokio::task::spawn_blocking(move || {
        text::read(
            t.open(OpenOptions::new().read(true), false)?,
            &t.label,
            offset,
            limit,
            cap,
        )
    })
    .await?
}

pub async fn write(
    cfg: &Config,
    gate: &Gate,
    path: &str,
    content: &str,
    create_dirs: bool,
) -> Result<Value> {
    let t = target(cfg, gate, "write", path).await?;
    let lines = content.lines().count();
    gate.approve_fs(cfg, cfg.fs.write_trust, t.force_ask, "write", &t.label, json!({"action":if t.exists {"overwrite"} else {"create"}, "bytes":content.len(), "lines":lines, "createDirs":create_dirs, "preview":text::preview(content)})).await?;
    ensure!(
        t == target(cfg, gate, "write", path).await?,
        "target changed during approval; retry write"
    );
    let content = content.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut file = t.open(OpenOptions::new().write(true).create_new(!t.exists), !t.exists && create_dirs)?;
        file.try_lock().context("write target is busy or cannot be locked")?;
        if t.exists { file.set_len(0)?; }
        file.write_all(content.as_bytes())?;
        Ok(json!({"path":t.label,"created":!t.exists,"bytes_written":content.len(),"lines_written":lines}))
    }).await?
}

pub async fn edit(
    cfg: &Config,
    gate: &Gate,
    path: &str,
    old: &str,
    new: &str,
    replace_all: bool,
) -> Result<Value> {
    let t = target(cfg, gate, "edit", path).await?;
    ensure!(t.exists, "file does not exist");
    let mut file = t.open(OpenOptions::new().read(true), false)?;
    let (old, new) = (old.to_owned(), new.to_owned());
    let (original, old, new, plan) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut original = String::new();
        file.read_to_string(&mut original)
            .context("cannot read edit target as UTF-8")?;
        let plan = text::plan_edit(&original, &old, &new, replace_all)?;
        Ok((original, old, new, plan))
    })
    .await??;
    gate.approve_fs(
        cfg,
        cfg.fs.edit_trust,
        t.force_ask,
        "edit",
        &t.label,
        json!({"action":"edit", "replacements":plan.replacements,"bytes":plan.bytes, "preview":plan.preview}),
    )
    .await?;
    ensure!(
        t == target(cfg, gate, "edit", path).await?,
        "target changed during approval; retry edit"
    );
    tokio::task::spawn_blocking(move || {
        let mut file = t.open(OpenOptions::new().read(true).write(true), false)?;
        file.try_lock()
            .context("edit target is busy or cannot be locked")?;
        // Check the approved snapshot through the handle that will be modified.
        ensure!(
            file.metadata()?.len() == original.len() as u64,
            "file changed during approval; retry edit"
        );
        let mut buf = [0; 8192];
        for chunk in original.as_bytes().chunks(buf.len()) {
            let buf = &mut buf[..chunk.len()];
            file.read_exact(buf)?;
            ensure!(buf == chunk, "file changed during approval; retry edit");
        }
        file.rewind()?;
        text::apply_edit(
            std::io::BufWriter::new(&mut file),
            &original,
            &old,
            &new,
            replace_all,
        )?;
        file.set_len(plan.bytes)?;
        Ok(json!({"path":t.label,"replacements":plan.replacements,"bytes_written":plan.bytes}))
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::IsTerminal;

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn setup() -> (Temp, Config, Gate) {
        let temp = Temp(std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()));
        let workspace = temp.0.join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let mut cfg = Config::default();
        cfg.workspace.root = workspace.canonicalize().unwrap();
        cfg.fs.write_trust = Trust::Auto;
        cfg.fs.edit_trust = Trust::Auto;
        (temp, cfg, Gate::new().unwrap())
    }

    #[test]
    fn containment_and_missing_ancestors() {
        let (temp, mut cfg, _gate) = setup();
        let outside = temp.0.join("escape.txt");
        fs::write(&outside, b"").unwrap();
        for path in [
            Path::new("../escape.txt"),
            &outside,
            Path::new("nested/../missing.txt"),
        ] {
            assert!(resolve(&cfg, path).unwrap_err().is::<Forbidden>());
        }
        assert!(
            resolve(&cfg, &temp.0.join("other/new.txt"))
                .unwrap_err()
                .is::<Forbidden>()
        );
        cfg.workspace.allow_outside_workspace = true;
        assert!(resolve(&cfg, &outside).unwrap().exists);
    }

    #[test]
    fn sensitive_names_and_patterns_force_local_review() {
        let (_temp, mut cfg, _) = setup();
        cfg.fs
            .sensitive_path_patterns
            .push("private/*/notes".into());
        for path in [
            ".env",
            ".env.local",
            "certs/server.key",
            "state.json",
            "private/a/notes",
        ] {
            assert!(
                resolve(&cfg, Path::new(path))
                    .unwrap()
                    .force_ask
                    .unwrap()
                    .contains("[SENSITIVE PATH]")
            );
        }
        assert!(
            resolve(&cfg, Path::new("ordinary.txt"))
                .unwrap()
                .force_ask
                .is_none()
        );
        #[cfg(windows)]
        assert!(
            resolve(&cfg, Path::new(r"certs\SERVER.KEY"))
                .unwrap()
                .force_ask
                .is_some()
        );
    }

    #[tokio::test]
    async fn paged_reads_reject_binary() {
        let (_temp, mut cfg, g) = setup();
        let p = cfg.workspace.root.join("notes");
        fs::write(&p, "first\nsecond\nthird").unwrap();
        let page = read(&cfg, &g, "notes", 2, 1).await.unwrap();
        assert_eq!(
            page,
            json!({"path":"notes","total_lines":3,"offset":2,"returned_lines":1,"truncated":true,"content":"second\n"})
        );
        cfg.fs.max_read_bytes = 3;
        assert_eq!(
            read(&cfg, &g, "notes", 2, 2).await.unwrap()["content"],
            "sec"
        );
        for bytes in [b"a\0b".as_slice(), &[0xff]] {
            fs::write(&p, bytes).unwrap();
            assert!(read(&cfg, &g, "notes", 1, 1).await.is_err());
        }
    }

    #[tokio::test]
    async fn create_overwrite_and_edit() {
        let (_temp, cfg, g) = setup();
        let p = "nested/deeper/notes";
        assert!(write(&cfg, &g, p, "", false).await.is_err());
        assert!(!cfg.workspace.root.join("nested").exists());
        assert_eq!(
            write(&cfg, &g, p, "first", true).await.unwrap()["created"],
            true
        );
        let result = write(&cfg, &g, p, "a\r\nb\r\nb", false).await.unwrap();
        assert_eq!(
            (
                result["created"].as_bool(),
                result["bytes_written"].as_u64(),
                result["lines_written"].as_u64()
            ),
            (Some(false), Some(7), Some(3))
        );
        assert!(
            edit(&cfg, &g, p, "absent", "x", false)
                .await
                .unwrap_err()
                .to_string()
                .contains("0 times")
        );
        assert!(
            edit(&cfg, &g, p, "b", "x", false)
                .await
                .unwrap_err()
                .to_string()
                .contains("2 times")
        );
        assert_eq!(
            fs::read(cfg.workspace.root.join(p)).unwrap(),
            b"a\r\nb\r\nb"
        );
        assert_eq!(
            edit(&cfg, &g, p, "a\nb", "b\nc", false).await.unwrap()["replacements"],
            1
        );
        assert_eq!(
            edit(&cfg, &g, p, "b", "B", true).await.unwrap()["replacements"],
            2
        );
        assert_eq!(
            fs::read(cfg.workspace.root.join(p)).unwrap(),
            b"B\r\nc\r\nB"
        );
    }

    #[tokio::test]
    async fn denied_approval_has_no_side_effects() {
        if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
            return;
        }
        let (_temp, mut cfg, g) = setup();
        assert!(write(&cfg, &g, "new/.env", "secret", true).await.is_err());
        cfg.fs.write_trust = Trust::Decision;
        cfg.decision_api.enabled = false;
        assert!(write(&cfg, &g, "new/ordinary", "data", true).await.is_err());
        assert!(!cfg.workspace.root.join("new").exists());
    }

    #[cfg(windows)]
    #[test]
    fn reject_devices_streams_and_unrelated_shares_before_io() {
        let (_temp, cfg, _) = setup();
        for path in [
            r"C:relative",
            r"\\remote.invalid\share\file",
            r"\\.\pipe\example",
            "state.json:stream",
            "dir/CON.txt",
            ".env.",
        ] {
            assert!(
                check_windows_path(&cfg, Path::new(path))
                    .unwrap_err()
                    .is::<Forbidden>()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn junction_cannot_redirect_an_approved_create() {
        let (temp, cfg, _) = setup();
        let target = resolve(&cfg, Path::new(r"bridge\new.txt")).unwrap();
        fs::create_dir(temp.0.join("outside")).unwrap();
        let junction = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J", r"workspace\bridge", "outside"])
            .current_dir(&temp.0)
            .output()
            .unwrap();
        assert!(
            junction.status.success(),
            "{}",
            String::from_utf8_lossy(&junction.stderr)
        );
        assert!(
            resolve(&cfg, Path::new(r"bridge\new.txt"))
                .unwrap_err()
                .is::<Forbidden>()
        );
        assert!(
            target
                .open(OpenOptions::new().write(true).create_new(true), true)
                .is_err()
        );
        assert!(!temp.0.join("outside/new.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn links_cannot_bypass_containment_or_sensitive_policy() {
        use std::os::unix::fs::symlink;
        let (temp, cfg, _) = setup();
        let root = &cfg.workspace.root;
        symlink(&temp.0, root.join("outside")).unwrap();
        assert!(
            resolve(&cfg, Path::new("outside/new"))
                .unwrap_err()
                .is::<Forbidden>()
        );
        fs::write(root.join(".env"), b"").unwrap();
        symlink(".env", root.join("alias")).unwrap();
        assert!(
            resolve(&cfg, Path::new("alias"))
                .unwrap()
                .force_ask
                .is_some()
        );
        symlink("missing", root.join("dangling")).unwrap();
        assert!(resolve(&cfg, Path::new("dangling")).is_err());
    }
}
