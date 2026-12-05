//! File access inside the assigned worktree.
//!
//! Nothing here is allowed to lose information quietly. A read that does not
//! reach the end of a file says so and says where to continue; a listing or a
//! search that does not fit says how much more there is.

use crate::config::{validate_relative, Config, JResult};
use crate::process::unique_id;
use crate::types::sha256_hex;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Largest file `write` will create or replace in one call.
pub const MAX_WRITE_BYTES: u64 = 180_000;
/// Largest file that can be read in pages or changed with `edit`.
pub const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;
/// Room for one page of a read, measured as it will be sent (JSON escaped).
/// It leaves space for the envelope inside the agent's tool output limit.
const READ_PAGE_BYTES: usize = 52_000;
pub const MAX_LIST_ENTRIES: usize = 240;
const PROJECT_PAGE_SIZE: usize = 80;
const MAX_LIST_DEPTH: u8 = 2;
const MAX_SCAN_ENTRIES: usize = 50_000;
pub const MAX_SEARCH_MATCHES: usize = 100;
const MAX_SEARCH_FILE_BYTES: u64 = 1024 * 1024;
const MAX_MATCH_CHARS: usize = 240;
const MAX_SEARCH_PAGE_BYTES: usize = 40_000;
const MAX_PATTERN_CHARS: usize = 500;

/// One page of a text file.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub contents: String,
    /// 1-based line numbers of the first and last line returned; 0 and 0 when
    /// nothing was returned.
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    /// Where to continue, when the file goes on.
    pub next_offset: Option<usize>,
    /// A single line was longer than a whole page, so part of it is missing.
    pub cut_line: bool,
    /// Digest of the whole file as it was read.
    pub digest: String,
}

/// One page of a listing.
#[derive(Debug, Default)]
pub struct Listing {
    pub entries: Vec<String>,
    pub total: usize,
    pub next_offset: Option<usize>,
    /// Entries left out because `.gitignore` or `.ignore` names them.
    pub ignored: usize,
    /// The walk stopped before seeing everything.
    pub incomplete: bool,
}

/// One page of search results.
#[derive(Debug, Default)]
pub struct Found {
    pub matches: Vec<String>,
    pub next_offset: Option<usize>,
    pub files_searched: usize,
    /// Files not searched: too large, not text, or not readable under the rules.
    pub files_skipped: usize,
    pub incomplete: bool,
}

/// The change an `edit` call would make.
#[derive(Debug)]
pub struct PlannedEdit {
    pub before: String,
    pub after: String,
    pub replacements: usize,
}

struct Walked {
    files: Vec<(String, bool)>,
    ignored: usize,
    incomplete: bool,
}

fn ignore_matcher(dir: &Path, root: &Path) -> Option<Gitignore> {
    let mut builder = GitignoreBuilder::new(dir);
    let mut any = false;
    let mut names = vec![dir.join(".gitignore"), dir.join(".ignore")];
    if dir == root {
        names.insert(0, root.join(".git").join("info").join("exclude"));
    }
    for name in names {
        // Never follow a symlinked ignore file out of the worktree.
        if fs::symlink_metadata(&name).is_ok_and(|meta| meta.is_file()) {
            any |= builder.add(&name).is_none();
        }
    }
    any.then(|| builder.build().ok()).flatten()
}

fn is_ignored(stack: &[Rc<Gitignore>], path: &Path, directory: bool) -> bool {
    for matcher in stack.iter().rev() {
        let found = matcher.matched(path, directory);
        if found.is_ignore() {
            return true;
        }
        if found.is_whitelist() {
            return false;
        }
    }
    false
}

/// Match a `list`/`search` glob. A pattern without `/` matches file names at any
/// depth, and a leading `**/` also matches at the top level.
pub fn path_matches(pattern: &str, relative: &str) -> bool {
    if !pattern.contains('/') {
        let name = relative.rsplit('/').next().unwrap_or(relative);
        return crate::schema::glob_match(pattern, name);
    }
    crate::schema::glob_match(pattern, relative)
        || pattern
            .strip_prefix("**/")
            .is_some_and(|rest| crate::schema::glob_match(rest, relative))
}

fn escaped_len(text: &str) -> usize {
    serde_json::to_string(text).map_or(text.len() * 2, |quoted| quoted.len().saturating_sub(2))
}

/// Cut `text` into a page starting at 1-based line `offset`.
pub fn page(text: &str, offset: usize, limit: Option<usize>, digest: String) -> JResult<Page> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let total = lines.len();
    let start = offset.max(1);
    if start > total.max(1) {
        return Err(format!(
            "offset {start} is past the end of the file ({total} lines)"
        ));
    }
    let mut contents = String::new();
    let mut used = 0;
    let mut taken = 0;
    let mut cut_line = false;
    for line in lines.iter().skip(start - 1) {
        if limit.is_some_and(|max| taken >= max) {
            break;
        }
        let cost = escaped_len(line);
        if used + cost > READ_PAGE_BYTES {
            if taken == 0 {
                let mut spent = 0;
                for c in line.chars() {
                    spent += escaped_len(c.encode_utf8(&mut [0; 4]));
                    if spent > READ_PAGE_BYTES {
                        break;
                    }
                    contents.push(c);
                }
                taken = 1;
                cut_line = true;
            }
            break;
        }
        used += cost;
        contents.push_str(line);
        taken += 1;
    }
    let end = if taken == 0 { 0 } else { start + taken - 1 };
    Ok(Page {
        contents,
        start_line: if taken == 0 { 0 } else { start },
        end_line: end,
        total_lines: total,
        next_offset: (end > 0 && end < total).then_some(end + 1),
        cut_line,
        digest,
    })
}

pub struct Workspace<'a> {
    pub cfg: &'a Config,
}

fn is_secret(p: &Path) -> bool {
    p.components().any(|component| {
        crate::config::protected_component(&component.as_os_str().to_string_lossy())
    })
}

impl<'a> Workspace<'a> {
    fn target(&self, name: &str, must_exist: bool) -> JResult<PathBuf> {
        let path = Path::new(name);
        validate_relative(path)?;
        if is_secret(path) {
            return Err("path is protected or potentially sensitive".into());
        }
        let target = self.cfg.root.join(path);
        // Resolve every existing path component; deny symlink traversal. Avoids ordinary
        // escape-through-symlink paths, but is not atomic against hostile racing processes.
        let canon_root = self
            .cfg
            .root
            .canonicalize()
            .map_err(|e| format!("invalid worktree root: {e}"))?;
        let mut cursor = self.cfg.root.clone();
        for component in path.components() {
            cursor.push(component.as_os_str());
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err("symlinked path component refused".into());
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        if meta.file_attributes() & 0x400 != 0 {
                            return Err("reparse-point path component refused".into());
                        }
                    }
                    let real = cursor.canonicalize().map_err(|e| e.to_string())?;
                    if !real.starts_with(&canon_root) {
                        return Err("path resolves outside worktree".into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        }
        if must_exist && !target.is_file() {
            return Err(format!("file not found: {name}"));
        }
        Ok(target)
    }

    /// A directory the model may name: inside the worktree and not protected.
    fn directory(&self, dir: &str) -> JResult<PathBuf> {
        let dir = dir.trim_start_matches("./").trim_end_matches('/');
        let base = if dir.is_empty() || dir == "." {
            self.cfg.root.clone()
        } else {
            self.target(dir, false)?
        };
        if !base.is_dir() {
            return Err("not a directory".into());
        }
        Ok(base)
    }

    /// Whether settings rules let this entry be seen at all.
    fn visible(&self, relative: &str, directory: bool) -> bool {
        let Some(policy) = &self.cfg.permissions else {
            return true;
        };
        let request = crate::permissions::Request::Read {
            path: relative,
            directory,
        };
        !matches!(
            policy.check(Some(&request), crate::types::Effect::Read),
            crate::permissions::Verdict::Deny { .. } | crate::permissions::Verdict::Ask { .. }
        )
    }

    /// Breadth-first walk of `base`, nearest entries first. Protected and
    /// symlinked entries, Jani's own state and ignored files are left out. A
    /// directory the caller named is listed even if it is itself ignored.
    fn walk(&self, base: &Path, max_depth: Option<u8>, project_tree: bool) -> JResult<Walked> {
        let root = &self.cfg.root;
        let project_state = project_tree
            .then(|| self.cfg.state_dir.canonicalize().ok())
            .flatten();
        let mut stack: Vec<Rc<Gitignore>> = Vec::new();
        if base != root {
            let mut ancestor = root.clone();
            let inside = base.strip_prefix(root).map_err(|e| e.to_string())?;
            stack.extend(ignore_matcher(&ancestor, root).map(Rc::new));
            for part in inside.components() {
                ancestor.push(part.as_os_str());
                if project_tree {
                    let relative = ancestor.strip_prefix(root).map_err(|e| e.to_string())?;
                    if project_state.as_deref() == Some(ancestor.as_path())
                        || !self.project_path_visible(relative, &ancestor, true)
                        || is_ignored(&stack, &ancestor, true)
                    {
                        return Err("folder is outside the project tree".into());
                    }
                }
                if ancestor == base {
                    break;
                }
                stack.extend(ignore_matcher(&ancestor, root).map(Rc::new));
            }
            if is_ignored(&stack, base, true) {
                stack.clear();
            }
        }
        let mut walked = Walked {
            files: Vec::new(),
            ignored: 0,
            incomplete: false,
        };
        let mut queue = std::collections::VecDeque::from([(base.to_path_buf(), 0u8, stack)]);
        while let Some((path, depth, mut stack)) = queue.pop_front() {
            stack.extend(ignore_matcher(&path, root).map(Rc::new));
            let mut entries = match fs::read_dir(&path) {
                Ok(entries) => entries.flatten().collect::<Vec<_>>(),
                // The directory asked for must open; unreadable ones below it
                // are reported as an incomplete walk instead of failing it.
                Err(error) if path == base => return Err(error.to_string()),
                Err(_) => {
                    walked.incomplete = true;
                    continue;
                }
            };
            entries.sort_by_key(|e| e.path());
            for e in entries {
                if walked.files.len() >= MAX_SCAN_ENTRIES {
                    walked.incomplete = true;
                    return Ok(walked);
                }
                let p = e.path();
                let name = p.strip_prefix(root).map_err(|e| e.to_string())?;
                if is_secret(name)
                    || p == self.cfg.state_dir
                    || project_state.as_deref() == Some(p.as_path())
                {
                    continue;
                }
                let kind = e.file_type().map_err(|e| e.to_string())?;
                if kind.is_symlink() || !(kind.is_dir() || kind.is_file()) {
                    continue;
                }
                let relative = name.to_string_lossy().replace('\\', "/");
                if project_tree {
                    if !self.project_path_visible(name, &p, kind.is_dir()) {
                        continue;
                    }
                } else if !self.visible(&relative, kind.is_dir()) {
                    continue;
                }
                if is_ignored(&stack, &p, kind.is_dir()) {
                    walked.ignored += 1;
                    continue;
                }
                if kind.is_dir() {
                    walked.files.push((relative, true));
                    if max_depth.is_none_or(|max| depth < max) {
                        queue.push_back((p, depth.saturating_add(1), stack.clone()));
                    }
                } else {
                    walked.files.push((relative, false));
                }
            }
        }
        Ok(walked)
    }

    pub(crate) fn inventory_paths(&self) -> JResult<impl Iterator<Item = String>> {
        let walked = self.walk(&self.cfg.root, None, true)?;
        if walked.incomplete {
            return Err("The workspace could not be fully listed for this goal.".into());
        }
        Ok(walked
            .files
            .into_iter()
            .filter_map(|(path, directory)| (!directory).then_some(path)))
    }

    fn project_path_visible(&self, relative: &Path, path: &Path, directory: bool) -> bool {
        let Some(name) = relative.to_str() else {
            return false;
        };
        if name.chars().any(char::is_control) || (!cfg!(windows) && name.contains('\\')) {
            return false;
        }
        if path == self.cfg.state_dir
            || relative.components().any(|part| {
                crate::config::ignored_component(
                    &part.as_os_str().to_string_lossy().to_ascii_lowercase(),
                )
            })
        {
            return false;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if !fs::symlink_metadata(path).is_ok_and(|meta| meta.file_attributes() & 0x400 == 0) {
                return false;
            }
        }
        self.visible(&name.replace('\\', "/"), directory)
    }

    /// Immediate children for the project browser. Folders must be reachable
    /// through the same filtered tree, including when requested by URL.
    pub fn project_children(&self, directory: &str, offset: usize) -> JResult<Listing> {
        if offset > MAX_SCAN_ENTRIES {
            return Err("project page offset is out of range".into());
        }
        let base = self.directory(directory)?;
        let mut listing = self.walk(&base, Some(0), true)?;
        listing
            .files
            .sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let total = listing.files.len();
        let entries: Vec<_> = listing
            .files
            .into_iter()
            .skip(offset)
            .take(PROJECT_PAGE_SIZE)
            .map(|(path, directory)| if directory { format!("{path}/") } else { path })
            .collect();
        let reached = offset + entries.len();
        Ok(Listing {
            entries,
            total,
            next_offset: (reached < total).then_some(reached),
            ignored: listing.ignored,
            incomplete: listing.incomplete,
        })
    }

    /// Without a glob: the entries near `dir`. With one: every matching file below it.
    pub fn list(&self, dir: &str, glob: Option<&str>, offset: usize) -> JResult<Listing> {
        let base = self.directory(dir)?;
        let depth = glob.is_none().then_some(MAX_LIST_DEPTH);
        let walked = self.walk(&base, depth, false)?;
        let all: Vec<String> = walked
            .files
            .into_iter()
            .filter(|(path, directory)| {
                glob.is_none_or(|pattern| !directory && path_matches(pattern, path))
            })
            .map(|(path, directory)| if directory { format!("{path}/") } else { path })
            .collect();
        let total = all.len();
        let entries: Vec<String> = all
            .into_iter()
            .skip(offset)
            .take(MAX_LIST_ENTRIES)
            .collect();
        let reached = offset + entries.len();
        Ok(Listing {
            entries,
            total,
            next_offset: (reached < total).then_some(reached),
            ignored: walked.ignored,
            incomplete: walked.incomplete,
        })
    }

    /// Lines matching a regular expression in the text files below `dir`.
    /// `may_read` is asked about every file before it is opened.
    pub fn search(
        &self,
        pattern: &str,
        dir: &str,
        glob: Option<&str>,
        offset: usize,
        may_read: &dyn Fn(&str) -> bool,
    ) -> JResult<Found> {
        if pattern.is_empty() || pattern.chars().count() > MAX_PATTERN_CHARS {
            return Err(format!(
                "pattern must be 1..={MAX_PATTERN_CHARS} characters"
            ));
        }
        let regex = regex::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| format!("invalid search pattern: {e}"))?;
        let base = self.directory(dir)?;
        let walked = self.walk(&base, None, false)?;
        let mut found = Found {
            incomplete: walked.incomplete,
            ..Default::default()
        };
        let mut seen = 0usize;
        let mut bytes = 0usize;
        for (relative, directory) in walked.files {
            if directory || glob.is_some_and(|g| !path_matches(g, &relative)) {
                continue;
            }
            if !may_read(&relative) {
                found.files_skipped += 1;
                continue;
            }
            let Ok(text) = self.read_text(&relative, MAX_SEARCH_FILE_BYTES) else {
                found.files_skipped += 1;
                continue;
            };
            if text.contains('\0') {
                found.files_skipped += 1;
                continue;
            }
            found.files_searched += 1;
            for (index, line) in text.lines().enumerate() {
                if !regex.is_match(line) {
                    continue;
                }
                seen += 1;
                if seen <= offset {
                    continue;
                }
                let mut shown: String = line.chars().take(MAX_MATCH_CHARS).collect();
                if shown.len() < line.len() {
                    shown.push_str(" [line cut]");
                }
                let entry = format!("{relative}:{}: {shown}", index + 1);
                bytes += escaped_len(&entry) + 2;
                if found.matches.len() >= MAX_SEARCH_MATCHES || bytes > MAX_SEARCH_PAGE_BYTES {
                    found.next_offset = Some(offset + found.matches.len());
                    return Ok(found);
                }
                found.matches.push(entry);
            }
        }
        Ok(found)
    }

    pub fn read_bytes(&self, name: &str, limit: u64) -> JResult<Vec<u8>> {
        let target = self.target(name, true)?;
        let info = fs::metadata(&target).map_err(|e| e.to_string())?;
        if info.len() > limit {
            return Err(format!("file too large; limit {} KB", limit.div_ceil(1000)));
        }
        fs::read(target).map_err(|e| e.to_string())
    }

    fn read_text(&self, name: &str, limit: u64) -> JResult<String> {
        String::from_utf8(self.read_bytes(name, limit)?)
            .map_err(|_| format!("{name} is not UTF-8 text"))
    }

    /// The whole of a modest file, for showing an operator what would change.
    pub fn read(&self, name: &str) -> JResult<String> {
        self.read_text(name, MAX_READ_BYTES)
    }

    /// One page of a file, starting at 1-based line `offset`.
    pub fn read_page(&self, name: &str, offset: usize, limit: Option<usize>) -> JResult<Page> {
        let text = self.read_text(name, MAX_READ_BYTES)?;
        let digest = sha256_hex(text.as_bytes());
        page(&text, offset, limit, digest)
    }

    /// Digest of the file at `name`, or `None` when there is no file there.
    pub fn digest(&self, name: &str) -> JResult<Option<String>> {
        let target = self.target(name, false)?;
        if !target.exists() {
            return Ok(None);
        }
        Ok(Some(sha256_hex(&self.read_bytes(name, MAX_READ_BYTES)?)))
    }

    /// What is at `name` now: `None` when there is no file there.
    pub fn current(&self, name: &str) -> JResult<Option<Vec<u8>>> {
        let target = self.target(name, false)?;
        if !target.exists() {
            return Ok(None);
        }
        self.read_bytes(name, MAX_READ_BYTES).map(Some)
    }

    /// Everything `write` would refuse, without writing.
    pub fn check_write(&self, name: &str, length: usize) -> JResult<()> {
        if length as u64 > MAX_WRITE_BYTES {
            return Err("write exceeds 180 KB limit; change large files with edit".into());
        }
        self.writable(name).map(|_| ())
    }

    /// The operator putting a file back (undo). It needs no write grant, but the
    /// same paths stay off limits, and the file must still be `expected`.
    pub fn restore(&self, name: &str, expected: Option<&str>, bytes: Option<&[u8]>) -> JResult<()> {
        let target = self.target(name, false)?;
        if self.digest(name)?.as_deref() != expected {
            return Err(format!("{name} changed while it was being restored"));
        }
        match bytes {
            Some(bytes) => replace_file(&target, bytes),
            None => fs::remove_file(&target).map_err(|e| e.to_string()),
        }
    }

    fn writable(&self, name: &str) -> JResult<PathBuf> {
        if !self.cfg.writes_enabled() {
            return Err(crate::config::Config::WRITE_DISABLED_MESSAGE.into());
        }
        if !self.cfg.write_scope_allows(Path::new(name)) {
            return Err(self.cfg.write_scope_denial(name));
        }
        self.target(name, false)
    }

    /// Work out an exact-text replacement without making it. `old` must name one
    /// place unless `replace_all` is set.
    pub fn plan_edit(
        &self,
        name: &str,
        old: &str,
        new: &str,
        replace_all: bool,
    ) -> JResult<PlannedEdit> {
        if old.is_empty() {
            return Err("old_text must not be empty; use write to create a file".into());
        }
        if old == new {
            return Err("old_text and new_text are the same, so nothing would change".into());
        }
        let before = self.read_text(name, MAX_READ_BYTES)?;
        let (mut old, mut new) = (old.to_string(), new.to_string());
        // Models write `\n`; match files that use CRLF without rewriting them.
        if !before.contains(&old) && before.contains("\r\n") && !old.contains('\r') {
            old = old.replace('\n', "\r\n");
            new = new.replace("\r\n", "\n").replace('\n', "\r\n");
        }
        let count = before.matches(&old).count();
        if count == 0 {
            return Err(format!(
                "old_text was not found in {name}. Read the file again and copy the text exactly, including indentation"
            ));
        }
        if count > 1 && !replace_all {
            return Err(format!(
                "old_text appears {count} times in {name}. Include more surrounding lines so it names one place, or set replace_all"
            ));
        }
        let after = before.replace(&old, &new);
        if after.len() as u64 > MAX_READ_BYTES {
            return Err("edit would make the file too large".into());
        }
        Ok(PlannedEdit {
            before,
            after,
            replacements: count,
        })
    }

    /// Replace the file with an edit already planned against its current text.
    pub fn apply_edit(&self, name: &str, plan: &PlannedEdit) -> JResult<()> {
        let target = self.writable(name)?;
        if self.read_text(name, MAX_READ_BYTES)? != plan.before {
            return Err(format!("{name} changed while the edit was being applied"));
        }
        replace_file(&target, plan.after.as_bytes())
    }

    pub fn write(&self, name: &str, text: &str) -> JResult<String> {
        if !self.cfg.writes_enabled() {
            return Err(crate::config::Config::WRITE_DISABLED_MESSAGE.into());
        }
        if text.len() as u64 > MAX_WRITE_BYTES {
            return Err("write exceeds 180 KB limit; change large files with edit".into());
        }
        let target = self.writable(name)?;
        replace_file(&target, text.as_bytes())?;
        Ok(format!(
            "wrote {name} ({} bytes); not proof of task completion",
            text.len()
        ))
    }
}

/// Atomically put `bytes` at `target`, keeping the permissions of a file that
/// was already there (an executable script stays executable).
pub fn replace_file(target: &Path, bytes: &[u8]) -> JResult<()> {
    let parent = target.parent().ok_or("invalid file path")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let existing = fs::symlink_metadata(target)
        .ok()
        .filter(|meta| meta.is_file())
        .map(|meta| meta.permissions());
    let temp = parent.join(format!(".jani-{}.tmp", unique_id()));
    let result = (|| -> JResult<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&temp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        if let Some(permissions) = existing.filter(|p| !p.readonly()) {
            f.set_permissions(permissions).map_err(|e| e.to_string())?;
        }
        f.sync_all().map_err(|e| e.to_string())?;
        // std::fs::rename replaces the destination on both POSIX and Windows
        // (MoveFileExW with MOVEFILE_REPLACE_EXISTING).
        fs::rename(&temp, target).map_err(|e| e.to_string())?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn test_config(root: PathBuf) -> Config {
        Config {
            command: "run".into(),
            root,
            allow_write: true,
            allow_exec: false,
            write_paths: vec![PathBuf::from("src")],
            exec_programs: vec![],
            ..Config::baseline()
        }
    }

    fn temp_root() -> PathBuf {
        let root = std::env::temp_dir().join(format!("jani-workspace-{}", unique_id()));
        fs::create_dir_all(root.join("src")).unwrap();
        root
    }

    #[test]
    fn secrets_are_blocked() {
        assert!(is_secret(Path::new("config/.env.production")));
        assert!(is_secret(Path::new(".git/config")));
        assert!(is_secret(Path::new("certs/server.key")));
        assert!(is_secret(Path::new("home/.netrc")));
        assert!(!is_secret(Path::new("src/main.rs")));
    }

    #[test]
    fn root_listings_filter_permission_denied_subtrees() {
        let root = temp_root();
        fs::create_dir_all(root.join("src/private")).unwrap();
        fs::write(root.join("src/private/hidden.txt"), "fixture-hidden").unwrap();
        fs::write(root.join("src/public.txt"), "public").unwrap();
        let mut cfg = test_config(root.clone());
        cfg.permissions = Some(
            crate::permissions::Policy::compile(
                crate::permissions::Mode::Manual,
                &[],
                &[],
                &["Read(./src/private/**)".into()],
            )
            .unwrap(),
        );
        let ws = Workspace { cfg: &cfg };
        for directory in ["", ".", "src"] {
            let listing = ws.list(directory, None, 0).unwrap().entries.join("\n");
            assert!(listing.contains("public.txt"), "{listing}");
            assert!(!listing.contains("private"), "{listing}");
            assert!(!listing.contains("hidden.txt"), "{listing}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn ntfs_default_stream_cannot_alias_a_protected_file() {
        let root = temp_root();
        fs::write(root.join(".env"), "fixture-env-content").unwrap();
        assert_eq!(
            fs::read_to_string(root.join(".env::$DATA")).unwrap(),
            "fixture-env-content"
        );
        let cfg = test_config(root.clone());
        let ws = Workspace { cfg: &cfg };
        for path in [".env", ".ENV", ".env::$DATA", ".ENV::$DATA"] {
            assert!(ws.read(path).is_err(), "{path}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_plain_workspace_supports_goal_inventory() {
        let root = temp_root();
        fs::create_dir_all(root.join("notes")).unwrap();
        fs::write(root.join("notes/guide.md"), "A guide").unwrap();
        fs::write(root.join(".gitignore"), "scratch.md\n").unwrap();
        fs::write(root.join("scratch.md"), "ignored").unwrap();
        fs::write(root.join(".env.md"), "protected").unwrap();
        let cfg = test_config(root.clone());
        let inventory = crate::goal::inventory(&cfg).unwrap();
        assert_eq!(
            inventory
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>(),
            ["notes/guide.md"]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn overwrites_existing_file_in_scope() {
        let root = temp_root();
        let cfg = test_config(root.clone());
        let ws = Workspace { cfg: &cfg };
        ws.write("src/lib.rs", "first").unwrap();
        ws.write("src/lib.rs", "second").unwrap();
        assert_eq!(
            fs::read_to_string(root.join("src/lib.rs")).unwrap(),
            "second"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn disabled_write_explains_required_startup_grant() {
        let root = temp_root();
        let mut cfg = test_config(root.clone());
        cfg.allow_write = false;
        let ws = Workspace { cfg: &cfg };
        let error = ws.write("src/lib.rs", "x").unwrap_err();
        assert!(error.contains("restart Jani"));
        assert!(error.contains("--allow-write"));
        assert!(error.contains("--write-path"));
        assert!(!root.join("src/lib.rs").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn write_outside_scope_is_refused() {
        let root = temp_root();
        let cfg = test_config(root.clone());
        let ws = Workspace { cfg: &cfg };
        let error = ws.write("tests/escape.rs", "x").unwrap_err();
        assert!(error.contains("tests/escape.rs"));
        assert!(error.contains("configured scopes: \"src\""));
        assert!(error.contains("restart Jani"));
        assert!(ws.write("src/../escape.rs", "x").is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn long_files_are_read_in_pages_that_join_back_exactly() {
        let root = temp_root();
        let cfg = test_config(root.clone());
        let text: String = (0..6000)
            .map(|i| format!("line {i} \"quoted\"\n"))
            .collect();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/big.txt"), &text).unwrap();
        let ws = Workspace { cfg: &cfg };
        let mut offset = 1;
        let mut joined = String::new();
        let mut pages = 0;
        loop {
            let page = ws.read_page("src/big.txt", offset, None).unwrap();
            assert_eq!(page.total_lines, 6000);
            assert!(escaped_len(&page.contents) <= READ_PAGE_BYTES);
            joined.push_str(&page.contents);
            pages += 1;
            match page.next_offset {
                Some(next) => offset = next,
                None => break,
            }
        }
        assert!(pages > 1);
        assert_eq!(joined, text);
        let one = ws.read_page("src/big.txt", 10, Some(2)).unwrap();
        assert_eq!(
            (one.start_line, one.end_line, one.next_offset),
            (10, 11, Some(12))
        );
        assert!(ws.read_page("src/big.txt", 6001, None).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_over_long_line_is_marked_as_cut() {
        let page = page(&"x".repeat(200_000), 1, None, "d".into()).unwrap();
        assert!(page.cut_line);
        assert!(page.contents.len() <= READ_PAGE_BYTES);
    }

    #[test]
    fn listings_say_what_they_leave_out_and_respect_gitignore() {
        let root = temp_root();
        let cfg = test_config(root.clone());
        fs::create_dir_all(root.join("a")).unwrap();
        for i in 0..300 {
            fs::write(root.join(format!("a/f{i:03}.txt")), "x").unwrap();
        }
        fs::create_dir_all(root.join("zz")).unwrap();
        fs::write(root.join("zz/main.rs"), "fn main() {}").unwrap();
        fs::create_dir_all(root.join("target/deep")).unwrap();
        fs::write(root.join("target/deep/out.rs"), "x").unwrap();
        fs::write(root.join(".gitignore"), "target/\n*.log\n!keep.log\n").unwrap();
        fs::write(root.join("drop.log"), "x").unwrap();
        fs::write(root.join("keep.log"), "x").unwrap();
        let ws = Workspace { cfg: &cfg };
        let first = ws.list(".", None, 0).unwrap();
        assert_eq!(first.entries.len(), MAX_LIST_ENTRIES);
        assert!(first.total > MAX_LIST_ENTRIES);
        // Nearest entries come first, so a large directory cannot hide its neighbours.
        assert!(first.entries.contains(&"zz/".to_string()));
        assert!(first.entries.contains(&"keep.log".to_string()));
        assert!(!first
            .entries
            .iter()
            .any(|e| e.starts_with("target") || e == "drop.log"));
        assert_eq!(first.ignored, 2);
        let mut all = first.entries.clone();
        let mut next = first.next_offset;
        while let Some(offset) = next {
            let page = ws.list(".", None, offset).unwrap();
            all.extend(page.entries);
            next = page.next_offset;
        }
        assert_eq!(all.len(), first.total);
        assert!(all.contains(&"zz/main.rs".to_string()));
        let globbed = ws.list(".", Some("*.rs"), 0).unwrap();
        assert_eq!(globbed.entries, vec!["zz/main.rs"]);
        // Naming an ignored directory is a deliberate request to look.
        assert!(ws
            .list("target", None, 0)
            .unwrap()
            .entries
            .contains(&"target/deep/out.rs".to_string()));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn search_finds_deep_matches_and_skips_protected_and_unreadable_files() {
        let root = temp_root();
        let cfg = test_config(root.clone());
        fs::create_dir_all(root.join("a/b/c/d/e")).unwrap();
        fs::write(root.join("a/b/c/d/e/deep.rs"), "one\nlet needle = 1;\n").unwrap();
        fs::write(root.join(".env"), "needle=hidden").unwrap();
        fs::write(root.join("private.txt"), "needle").unwrap();
        fs::write(root.join("blob.bin"), [0u8, 1, 2]).unwrap();
        let ws = Workspace { cfg: &cfg };
        let found = ws
            .search("need+le", ".", None, 0, &|path| path != "private.txt")
            .unwrap();
        assert_eq!(found.matches, vec!["a/b/c/d/e/deep.rs:2: let needle = 1;"]);
        assert_eq!(found.files_skipped, 2);
        assert!(ws.search("(", ".", None, 0, &|_| true).is_err());
        fs::write(root.join("many.txt"), "needle\n".repeat(250)).unwrap();
        let page = ws
            .search("needle", ".", Some("many.txt"), 0, &|_| true)
            .unwrap();
        assert_eq!(page.matches.len(), MAX_SEARCH_MATCHES);
        assert_eq!(page.next_offset, Some(MAX_SEARCH_MATCHES));
        let last = ws
            .search("needle", ".", Some("many.txt"), 200, &|_| true)
            .unwrap();
        assert_eq!((last.matches.len(), last.next_offset), (50, None));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn edits_replace_one_exact_place() {
        let root = temp_root();
        let cfg = test_config(root.clone());
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.txt"), "a\r\nb\r\na\r\n").unwrap();
        let ws = Workspace { cfg: &cfg };
        assert!(ws
            .plan_edit("src/a.txt", "zzz", "y", false)
            .unwrap_err()
            .contains("not found"));
        assert!(ws
            .plan_edit("src/a.txt", "a", "y", false)
            .unwrap_err()
            .contains("2 times"));
        let plan = ws.plan_edit("src/a.txt", "b\na", "B\nA", false).unwrap();
        ws.apply_edit("src/a.txt", &plan).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("src/a.txt")).unwrap(),
            "a\r\nB\r\nA\r\n"
        );
        // A plan made against old text is not applied over a newer file.
        assert!(ws
            .apply_edit("src/a.txt", &plan)
            .unwrap_err()
            .contains("changed"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replacing_a_file_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root();
        let cfg = test_config(root.clone());
        fs::create_dir_all(root.join("src")).unwrap();
        let script = root.join("src/run.sh");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        Workspace { cfg: &cfg }
            .write("src/run.sh", "#!/bin/sh\necho ok\n")
            .unwrap();
        assert_eq!(
            fs::metadata(&script).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_dir_all(root).unwrap();
    }
}
