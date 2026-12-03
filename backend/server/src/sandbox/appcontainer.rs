//! Windows confinement in an AppContainer.
//!
//! A process in an AppContainer can open only what grants its container. For
//! each command Jani makes a new container, grants it the worktree for reading
//! and the approved scopes and a scratch directory for writing, and takes all
//! of that back afterwards. A rule denying a container is not honoured, so the
//! credential files in the worktree are instead made to stop inheriting before
//! the grants are made, and their access lists are put back afterwards.
//! Without the internet capability it has no network. Tools installed for one
//! user only (under the profile directory) are not readable unless the operator
//! grants them. The command is started by a small launcher, which is Jani
//! itself, because the standard library cannot start a process in a container.
//! A Job Object around the launcher bounds the process tree.

#[cfg(any(windows, test))]
use crate::config::JResult;

/// First argument that turns this binary into the launcher.
#[cfg(windows)]
pub const LAUNCH: &str = "__appcontainer-launch";

/// Join arguments the way the Microsoft C runtime splits them again.
#[cfg(any(windows, test))]
pub fn command_line(argv: &[String]) -> JResult<String> {
    let mut line = String::new();
    for arg in argv {
        if arg.contains('\0') {
            return Err("command argument contains a null byte".into());
        }
        if !line.is_empty() {
            line.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '"']) {
            line.push_str(arg);
            continue;
        }
        line.push('"');
        let mut slashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    line.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                    line.push('"');
                    slashes = 0;
                }
                other => {
                    line.extend(std::iter::repeat_n('\\', slashes));
                    line.push(other);
                    slashes = 0;
                }
            }
        }
        line.extend(std::iter::repeat_n('\\', slashes * 2));
        line.push('"');
    }
    Ok(line)
}

#[cfg(windows)]
pub use windows::{launch, probe, Access, Container};

#[cfg(windows)]
mod windows {
    use super::{command_line, LAUNCH};
    use crate::config::JResult;
    use crate::process::{execute_with, unique_id, ProcessIsolation};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
        DeriveAppContainerSidFromAppContainerName,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, FreeSid, WinCapabilityInternetClientSid, PSID, SECURITY_CAPABILITIES,
        SID_AND_ATTRIBUTES,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
        EXTENDED_STARTUPINFO_PRESENT, INFINITE, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    /// Exit code of the launcher when it could not start the command.
    const LAUNCH_FAILED: i32 = 125;
    const SE_GROUP_ENABLED: u32 = 0x4;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Access<'a> {
        pub root: &'a Path,
        pub writable: &'a [PathBuf],
        pub hidden: &'a [PathBuf],
    }

    /// One command's container. Dropping it takes every grant back.
    pub struct Container {
        name: String,
        sid: String,
        changed: Vec<PathBuf>,
        /// Paths set apart from inheritance, each with its saved access list.
        apart: Vec<(PathBuf, PathBuf)>,
        saved: PathBuf,
        pub scratch: PathBuf,
    }

    fn container_sid(name: &str) -> JResult<PSID> {
        let name = wide(name);
        let mut sid: PSID = null_mut();
        // SAFETY: both strings are null-terminated and outlive the calls; `sid`
        // receives an allocation that the caller frees with FreeSid.
        let created = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if created < 0 {
            // It may already exist, which is how the launcher finds it.
            // SAFETY: as above.
            let derived =
                unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
            if derived < 0 {
                return Err(format!(
                    "cannot create an AppContainer (HRESULT {created:#x})"
                ));
            }
        }
        Ok(sid)
    }

    fn sid_text(sid: PSID) -> JResult<String> {
        let mut raw: *mut u16 = null_mut();
        // SAFETY: `sid` is valid; on success `raw` is a null-terminated string
        // released with LocalFree.
        unsafe {
            if ConvertSidToStringSidW(sid, &mut raw) == 0 {
                return Err("cannot format the AppContainer SID".into());
            }
            let length = (0..).take_while(|&i| *raw.add(i) != 0).count();
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(raw, length));
            LocalFree(raw.cast());
            Ok(text)
        }
    }

    /// A path without the `\\?\` prefix canonicalization adds, which `icacls`
    /// and `cmd.exe` do not accept.
    fn plain(path: &Path) -> PathBuf {
        match path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
            Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
            _ => path.to_path_buf(),
        }
    }

    fn icacls(path: &Path, arguments: &[&str]) -> JResult<()> {
        let system = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let mut command = Command::new(PathBuf::from(system).join("System32\\icacls.exe"));
        command.arg(plain(path)).args(arguments).arg("/Q");
        let out = execute_with(&mut command, Path::new("."), 120, ProcessIsolation::Direct)?;
        if out.timed_out || out.code != Some(0) {
            return Err(format!(
                "cannot change access to {}: {}",
                path.display(),
                out.stderr.trim()
            ));
        }
        Ok(())
    }

    impl Container {
        pub fn create(access: &Access<'_>) -> JResult<Self> {
            let id = unique_id();
            let name = format!("jani.sbx.{id}");
            let sid = container_sid(&name)?;
            let text = sid_text(sid);
            // SAFETY: `sid` came from the profile call above.
            unsafe { FreeSid(sid) };
            let scratch = std::env::temp_dir().join(format!("jani-sbx-{id}"));
            let mut container = Self {
                name,
                sid: text?,
                changed: Vec::new(),
                apart: Vec::new(),
                // Kept apart from the scratch directory, which the command can write.
                saved: std::env::temp_dir().join(format!("jani-sbx-acl-{id}")),
                scratch,
            };
            std::fs::create_dir_all(&container.scratch).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&container.saved).map_err(|e| e.to_string())?;
            // Before any grant, so that none of them reaches these.
            for path in access.hidden {
                container.set_apart(path)?;
            }
            container.grant(access.root, "RX")?;
            for path in access.writable {
                container.grant(path, "M")?;
            }
            let scratch = container.scratch.clone();
            container.grant(&scratch, "M")?;
            Ok(container)
        }

        /// Keep this path's access as it is while its parents are granted.
        fn set_apart(&mut self, path: &Path) -> JResult<()> {
            let saved = self.saved.join(self.apart.len().to_string());
            let target = saved.to_str().ok_or("temporary path is not valid text")?;
            icacls(path, &["/save", target])?;
            self.apart.push((path.to_path_buf(), saved.clone()));
            icacls(path, &["/inheritance:d"])
        }

        fn grant(&mut self, path: &Path, rights: &str) -> JResult<()> {
            let inherit = if path.is_dir() { "(OI)(CI)" } else { "" };
            let rule = format!("*{}:{inherit}({rights})", self.sid);
            self.changed.push(path.to_path_buf());
            icacls(path, &["/grant", &rule])
        }

        /// The command that runs `argv` inside this container, with an
        /// environment that points home and temporary files at the scratch
        /// directory.
        pub fn command(&self, argv: &[String], internet: bool) -> JResult<Command> {
            let launcher = std::env::current_exe().map_err(|e| e.to_string())?;
            let mut command = Command::new(launcher);
            command
                .arg(LAUNCH)
                .arg(&self.name)
                .arg(if internet { "internet" } else { "offline" })
                .arg("--")
                .args(argv)
                .env_clear();
            for name in [
                "SystemRoot",
                "SystemDrive",
                "windir",
                "ComSpec",
                "PATH",
                "PATHEXT",
                "NUMBER_OF_PROCESSORS",
                "PROCESSOR_ARCHITECTURE",
                "ProgramFiles",
                "ProgramData",
            ] {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
            for name in [
                "TEMP",
                "TMP",
                "USERPROFILE",
                "HOME",
                "LOCALAPPDATA",
                "APPDATA",
            ] {
                command.env(name, &self.scratch);
            }
            Ok(command)
        }
    }

    impl Drop for Container {
        fn drop(&mut self) {
            let who = format!("*{}", self.sid);
            for path in self.changed.iter().rev() {
                if let Err(error) = icacls(path, &["/remove", &who]) {
                    eprintln!("jani: sandbox cleanup: {error}");
                }
            }
            for (path, saved) in self.apart.iter().rev() {
                // A saved list names its path relative to the parent.
                let restored = path.parent().zip(saved.to_str()).map_or_else(
                    || Err(format!("cannot restore access to {}", path.display())),
                    |(parent, saved)| icacls(parent, &["/restore", saved]),
                );
                if let Err(error) = restored {
                    eprintln!("jani: sandbox cleanup: {error}");
                }
            }
            let name = wide(&self.name);
            // SAFETY: the name is null-terminated.
            unsafe { DeleteAppContainerProfile(name.as_ptr()) };
            let _ = std::fs::remove_dir_all(&self.scratch);
            let _ = std::fs::remove_dir_all(&self.saved);
        }
    }

    /// The launcher: `NAME internet|offline -- PROGRAM ARGS...`. Standard
    /// handles and the environment are passed through.
    pub fn launch(args: &[String]) -> i32 {
        match try_launch(args) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("jani sandbox: {error}");
                LAUNCH_FAILED
            }
        }
    }

    /// Only real executables are started: batch files would be re-read by
    /// `cmd.exe` with different quoting rules.
    fn find_program(name: &str) -> JResult<PathBuf> {
        let direct = Path::new(name);
        let named = if direct.extension().is_some() {
            direct.to_path_buf()
        } else {
            direct.with_extension("exe")
        };
        let extension = named
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase());
        if !matches!(extension.as_deref(), Some("exe" | "com")) {
            return Err(format!("'{name}' is not an executable"));
        }
        if named.components().count() > 1 {
            return Ok(named);
        }
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(&named))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| format!("'{name}' was not found on PATH"))
    }

    fn try_launch(args: &[String]) -> JResult<i32> {
        let (name, network, argv) = match args {
            [name, network, separator, argv @ ..] if separator == "--" && !argv.is_empty() => {
                (name, network, argv)
            }
            _ => return Err("bad launcher arguments".into()),
        };
        if !name.starts_with("jani.sbx.") {
            return Err("bad container name".into());
        }
        let program = find_program(&argv[0])?;
        let program = wide(program.to_str().ok_or("program path is not valid text")?);
        let mut line = wide(&command_line(argv)?);
        let here = plain(&std::env::current_dir().map_err(|e| e.to_string())?);
        let here = wide(here.to_str().ok_or("worktree path is not valid text")?);
        let sid = container_sid(name)?;

        let mut internet = [0u64; 9]; // SECURITY_MAX_SID_SIZE is 68 bytes.
        let mut size = std::mem::size_of_val(&internet) as u32;
        let mut capability = SID_AND_ATTRIBUTES {
            Sid: internet.as_mut_ptr().cast(),
            Attributes: SE_GROUP_ENABLED,
        };
        let online = network == "internet";
        if online {
            // SAFETY: the buffer is large enough for any SID and `size` says so.
            let made = unsafe {
                CreateWellKnownSid(
                    WinCapabilityInternetClientSid,
                    null_mut(),
                    capability.Sid,
                    &mut size,
                )
            };
            if made == 0 {
                return Err("cannot build the internet capability".into());
            }
        }
        let mut security = SECURITY_CAPABILITIES {
            AppContainerSid: sid,
            Capabilities: if online { &mut capability } else { null_mut() },
            CapabilityCount: u32::from(online),
            Reserved: 0,
        };

        let mut needed = 0usize;
        // SAFETY: a null list asks only for the size.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut needed) };
        let mut buffer = vec![0usize; needed.div_ceil(std::mem::size_of::<usize>()).max(1)];
        let list = buffer.as_mut_ptr().cast();
        // SAFETY: `buffer` holds at least `needed` bytes, suitably aligned.
        if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut needed) } == 0 {
            return Err("cannot prepare process attributes".into());
        }
        // SAFETY: `security` and what it points to outlive the process creation.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&mut security as *mut SECURITY_CAPABILITIES).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            )
        };
        if updated == 0 {
            return Err("cannot attach the AppContainer to the process".into());
        }
        // SAFETY: zero is a valid starting value for these plain structures.
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.lpAttributeList = list;
        // SAFETY: querying and flagging this process's own standard handles.
        unsafe {
            let handles = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| {
                let handle = GetStdHandle(which);
                if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
                handle
            });
            startup.StartupInfo.hStdInput = handles[0];
            startup.StartupInfo.hStdOutput = handles[1];
            startup.StartupInfo.hStdError = handles[2];
        }
        // SAFETY: every pointer refers to a live, correctly sized value, and the
        // command line buffer is mutable as the API requires.
        let started = unsafe {
            CreateProcessW(
                program.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT,
                null(),
                here.as_ptr(),
                (&startup as *const STARTUPINFOEXW).cast(),
                &mut info,
            )
        };
        let error = std::io::Error::last_os_error();
        // SAFETY: releasing what was set up above.
        unsafe {
            DeleteProcThreadAttributeList(list);
            FreeSid(sid);
        }
        if started == 0 {
            return Err(format!(
                "cannot start the command in the container: {error}"
            ));
        }
        let mut code = 0u32;
        // SAFETY: the handles are valid until closed here.
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            let known = GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
            if known == 0 {
                return Err("cannot read the exit code".into());
            }
        }
        Ok(code as i32)
    }

    /// Show on this host that a container reads what it is granted and nothing
    /// else, before any confinement is claimed.
    pub fn probe() -> JResult<()> {
        static RESULT: OnceLock<JResult<()>> = OnceLock::new();
        RESULT
            .get_or_init(|| {
                let base =
                    std::env::temp_dir().join(format!("jani-appcontainer-probe-{}", unique_id()));
                let outcome = (|| -> JResult<()> {
                    let inside = base.join("inside");
                    std::fs::create_dir_all(&inside).map_err(|e| e.to_string())?;
                    std::fs::write(inside.join("seen"), "seen").map_err(|e| e.to_string())?;
                    std::fs::write(base.join("unseen"), "unseen").map_err(|e| e.to_string())?;
                    let secret = inside.join(".env");
                    std::fs::write(&secret, "secret").map_err(|e| e.to_string())?;
                    let container = Container::create(&Access {
                        root: &inside,
                        writable: &[],
                        hidden: std::slice::from_ref(&secret),
                    })?;
                    let read = |file: &Path| -> JResult<(bool, String)> {
                        let argv = [
                            "cmd.exe".to_string(),
                            "/d".to_string(),
                            "/c".to_string(),
                            "type".to_string(),
                            file.display().to_string(),
                        ];
                        let mut command = container.command(&argv, false)?;
                        let out =
                            execute_with(&mut command, &inside, 30, ProcessIsolation::JobObject)?;
                        Ok((!out.timed_out && out.code == Some(0), out.stderr))
                    };
                    let (permitted, why) = read(&inside.join("seen"))?;
                    if !permitted {
                        return Err(format!("a permitted read failed: {}", why.trim()));
                    }
                    if read(&base.join("unseen"))?.0 {
                        return Err("a read outside the container succeeded".into());
                    }
                    if read(&secret)?.0 {
                        return Err("a read of a file set apart succeeded".into());
                    }
                    Ok(())
                })();
                let _ = std::fs::remove_dir_all(&base);
                outcome.map_err(|why| {
                    format!(
                        "AppContainer readiness probe failed ({why}); refusing confinement claim"
                    )
                })
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_survive_the_windows_command_line() {
        let line = |args: &[&str]| {
            command_line(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap()
        };
        assert_eq!(line(&["a.exe", "b c"]), "a.exe \"b c\"");
        assert_eq!(line(&["a", ""]), "a \"\"");
        assert_eq!(line(&["say \"hi\""]), "\"say \\\"hi\\\"\"");
        assert_eq!(line(&[r"C:\dir with space\"]), "\"C:\\dir with space\\\\\"");
        assert_eq!(line(&[r"C:\plain\path"]), r"C:\plain\path");
        assert!(command_line(&["a\0".to_string()]).is_err());
    }
}
