use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum FilesystemIsolationMode {
    Off,
    #[default]
    WorkspaceOnly,
    AllowList,
}

impl FilesystemIsolationMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::WorkspaceOnly => "workspace-only",
            Self::AllowList => "allow-list",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SandboxConfig {
    pub enabled: Option<bool>,
    pub namespace_restrictions: Option<bool>,
    pub network_isolation: Option<bool>,
    pub filesystem_mode: Option<FilesystemIsolationMode>,
    pub allowed_mounts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SandboxRequest {
    pub enabled: bool,
    pub namespace_restrictions: bool,
    pub network_isolation: bool,
    pub filesystem_mode: FilesystemIsolationMode,
    pub allowed_mounts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ContainerEnvironment {
    pub in_container: bool,
    pub markers: Vec<String>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SandboxStatus {
    pub enabled: bool,
    pub requested: SandboxRequest,
    pub supported: bool,
    pub active: bool,
    pub namespace_supported: bool,
    pub namespace_active: bool,
    pub network_supported: bool,
    pub network_active: bool,
    pub filesystem_mode: FilesystemIsolationMode,
    pub filesystem_active: bool,
    pub allowed_mounts: Vec<String>,
    pub in_container: bool,
    pub container_markers: Vec<String>,
    pub fallback_reason: Option<String>,
    pub execution_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDetectionInputs<'a> {
    pub env_pairs: Vec<(String, String)>,
    pub dockerenv_exists: bool,
    pub containerenv_exists: bool,
    pub proc_1_cgroup: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSandboxCommand {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl SandboxConfig {
    #[must_use]
    pub fn resolve_request(
        &self,
        enabled_override: Option<bool>,
        namespace_override: Option<bool>,
        network_override: Option<bool>,
        filesystem_mode_override: Option<FilesystemIsolationMode>,
        allowed_mounts_override: Option<Vec<String>>,
    ) -> SandboxRequest {
        SandboxRequest {
            enabled: enabled_override.unwrap_or(self.enabled.unwrap_or(true)),
            namespace_restrictions: namespace_override
                .unwrap_or(self.namespace_restrictions.unwrap_or(true)),
            network_isolation: network_override.unwrap_or(self.network_isolation.unwrap_or(false)),
            filesystem_mode: filesystem_mode_override
                .or(self.filesystem_mode)
                .unwrap_or_default(),
            allowed_mounts: allowed_mounts_override.unwrap_or_else(|| self.allowed_mounts.clone()),
        }
    }
}

#[must_use]
pub fn detect_container_environment() -> ContainerEnvironment {
    let proc_1_cgroup = fs::read_to_string("/proc/1/cgroup").ok();
    detect_container_environment_from(SandboxDetectionInputs {
        env_pairs: env::vars().collect(),
        dockerenv_exists: Path::new("/.dockerenv").exists(),
        containerenv_exists: Path::new("/run/.containerenv").exists(),
        proc_1_cgroup: proc_1_cgroup.as_deref(),
    })
}

#[must_use]
pub fn detect_container_environment_from(
    inputs: SandboxDetectionInputs<'_>,
) -> ContainerEnvironment {
    let mut markers = Vec::new();
    if inputs.dockerenv_exists {
        markers.push("/.dockerenv".to_string());
    }
    if inputs.containerenv_exists {
        markers.push("/run/.containerenv".to_string());
    }
    for (key, value) in inputs.env_pairs {
        let normalized = key.to_ascii_lowercase();
        if matches!(
            normalized.as_str(),
            "container" | "docker" | "podman" | "kubernetes_service_host"
        ) && !value.is_empty()
        {
            markers.push(format!("env:{key}={value}"));
        }
    }
    if let Some(cgroup) = inputs.proc_1_cgroup {
        for needle in ["docker", "containerd", "kubepods", "podman", "libpod"] {
            if cgroup.contains(needle) {
                markers.push(format!("/proc/1/cgroup:{needle}"));
            }
        }
    }
    markers.sort();
    markers.dedup();
    ContainerEnvironment {
        in_container: !markers.is_empty(),
        markers,
    }
}

#[must_use]
pub fn resolve_sandbox_status(config: &SandboxConfig, cwd: &Path) -> SandboxStatus {
    let request = config.resolve_request(None, None, None, None, None);
    resolve_sandbox_status_for_request(&request, cwd)
}

#[must_use]
pub fn resolve_sandbox_status_for_request(request: &SandboxRequest, cwd: &Path) -> SandboxStatus {
    let container = detect_container_environment();
    let namespace_supported = cfg!(target_os = "linux") && bwrap_namespaces_work();
    let network_supported = namespace_supported && bwrap_network_namespace_works();
    let normalized_mounts = normalize_mounts(&request.allowed_mounts, cwd);
    let mounts_valid = request.filesystem_mode != FilesystemIsolationMode::AllowList
        || normalized_mounts.is_some();
    let allowed_mounts = normalized_mounts.unwrap_or_default();
    let filesystem_supported = cfg!(target_os = "linux")
        && mounts_valid
        && filesystem_enforcement_works(cwd, request.filesystem_mode, &allowed_mounts);
    let filesystem_active = request.enabled
        && request.filesystem_mode != FilesystemIsolationMode::Off
        && filesystem_supported;
    let mut fallback_reasons = Vec::new();

    if request.enabled && request.namespace_restrictions && !namespace_supported {
        fallback_reasons.push(
            "namespace isolation unavailable (requires Linux with a working `bwrap`)".to_string(),
        );
    }
    if request.enabled && request.network_isolation && !network_supported {
        fallback_reasons.push(
            "network isolation unavailable (requires Linux with a working `bwrap`)".to_string(),
        );
    }
    if request.enabled
        && request.filesystem_mode != FilesystemIsolationMode::Off
        && !filesystem_supported
    {
        fallback_reasons.push(
            "filesystem isolation unavailable (requires Linux bubblewrap and valid mounts)"
                .to_string(),
        );
    }
    if request.enabled
        && request.filesystem_mode == FilesystemIsolationMode::AllowList
        && request.allowed_mounts.is_empty()
    {
        fallback_reasons
            .push("filesystem allow-list requested without configured mounts".to_string());
    }

    let active = request.enabled
        && (!request.namespace_restrictions || namespace_supported)
        && (!request.network_isolation || network_supported)
        && (request.filesystem_mode == FilesystemIsolationMode::Off || filesystem_supported);

    SandboxStatus {
        enabled: request.enabled,
        requested: request.clone(),
        supported: namespace_supported,
        active,
        namespace_supported,
        namespace_active: request.enabled && request.namespace_restrictions && namespace_supported,
        network_supported,
        network_active: request.enabled && request.network_isolation && network_supported,
        filesystem_mode: request.filesystem_mode,
        filesystem_active,
        allowed_mounts: allowed_mounts.clone(),
        in_container: container.in_container,
        container_markers: container.markers,
        execution_allowed: !request.enabled || active,
        fallback_reason: (!fallback_reasons.is_empty()).then(|| fallback_reasons.join("; ")),
    }
}

#[must_use]
pub fn build_linux_sandbox_command(
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
) -> Option<LinuxSandboxCommand> {
    if !cfg!(target_os = "linux")
        || !status.enabled
        || !(status.filesystem_active || status.namespace_active || status.network_active)
    {
        return None;
    }

    let mut args = vec!["--die-with-parent".to_string(), "--new-session".to_string()];
    args.extend(BWRAP_NAMESPACE_FLAGS.iter().map(ToString::to_string));
    if status.network_active {
        args.push(BWRAP_NETWORK_FLAG.to_string());
    }
    let mut env = Vec::new();
    if status.filesystem_active {
        push_isolated_root(&mut args, cwd, status);
        env.push(("HOME".to_string(), "/tmp/home".to_string()));
        env.push(("TMPDIR".to_string(), "/tmp".to_string()));
    } else {
        // Filesystem isolation is off, but the requested namespaces must still
        // apply: expose the host root instead of falling back to a host shell.
        args.extend(["--dev-bind", "/", "/", "--proc", "/proc"].map(String::from));
    }
    args.extend([
        "--chdir".into(),
        cwd.display().to_string(),
        "sh".into(),
        "-lc".into(),
        command.into(),
    ]);
    if let Ok(path) = env::var("PATH") {
        env.push(("PATH".to_string(), path));
    }

    Some(LinuxSandboxCommand {
        program: "bwrap".to_string(),
        args,
        env,
    })
}

/// Append mounts for a root containing only the system runtime (read-only),
/// the workspace, and any allow-listed directories.
fn push_isolated_root(args: &mut Vec<String>, cwd: &Path, status: &SandboxStatus) {
    args.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"].map(String::from));
    // These are the interpreter's immutable runtime dependencies. Everything
    // else is absent from the new root unless explicitly mounted below.
    for path in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
        if Path::new(path).exists() {
            args.extend(["--ro-bind".into(), path.into(), path.into()]);
        }
    }
    args.extend([
        "--bind".into(),
        cwd.display().to_string(),
        cwd.display().to_string(),
    ]);
    if status.filesystem_mode == FilesystemIsolationMode::AllowList {
        for mount in &status.allowed_mounts {
            args.extend(["--ro-bind".into(), mount.clone(), mount.clone()]);
        }
    }
}

fn normalize_mounts(mounts: &[String], cwd: &Path) -> Option<Vec<String>> {
    let cwd = fs::canonicalize(cwd).ok()?;
    let mut result = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let raw = PathBuf::from(mount);
        if raw
            .components()
            .any(|component| component == std::path::Component::ParentDir)
        {
            return None;
        }
        let path = if raw.is_absolute() {
            raw
        } else {
            cwd.join(raw)
        };
        let canonical = fs::canonicalize(path).ok()?;
        if !canonical.is_dir() {
            return None;
        }
        let rendered = canonical.display().to_string();
        if !result.contains(&rendered) {
            result.push(rendered);
        }
    }
    Some(result)
}

fn filesystem_enforcement_works(
    _cwd: &Path,
    mode: FilesystemIsolationMode,
    mounts: &[String],
) -> bool {
    if mode == FilesystemIsolationMode::Off || !command_exists("bwrap") {
        return mode == FilesystemIsolationMode::Off;
    }
    if mode == FilesystemIsolationMode::AllowList && mounts.is_empty() {
        return false;
    }
    std::process::Command::new("bwrap")
        .args(["--unshare-user-try", "--ro-bind", "/", "/", "true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn command_exists(command: &str) -> bool {
    env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|path| path.join(command).exists()))
}

/// Namespace flags shared by the launcher and the startup probe, so that probe
/// success implies launch success. Probing another tool (e.g. `unshare`) is not
/// equivalent: Ubuntu's `AppArmor` policy denies user namespaces per binary and
/// ships an exemption for `bwrap` only.
const BWRAP_NAMESPACE_FLAGS: &[&str] = &[
    "--unshare-user-try",
    "--unshare-pid",
    "--unshare-uts",
    "--unshare-ipc",
];

/// Probed separately from [`BWRAP_NAMESPACE_FLAGS`]: some hosts block network
/// namespaces, which must not disable the sandbox when network isolation was
/// never requested.
const BWRAP_NETWORK_FLAG: &str = "--unshare-net";

/// Run a trivial program under `bwrap` with the launcher's namespace flags.
fn bwrap_probe(extra_flags: &[&str]) -> bool {
    std::process::Command::new("bwrap")
        .args(BWRAP_NAMESPACE_FLAGS)
        .args(extra_flags)
        .args(["--ro-bind", "/", "/", "--proc", "/proc", "true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether `bwrap` can create the launcher's namespaces on this host. Cached
/// for the process lifetime; a missing `bwrap` binary yields `false`.
fn bwrap_namespaces_work() -> bool {
    use std::sync::OnceLock;
    static RESULT: OnceLock<bool> = OnceLock::new();
    *RESULT.get_or_init(|| bwrap_probe(&[]))
}

/// Whether `bwrap` can additionally create a network namespace. Cached.
fn bwrap_network_namespace_works() -> bool {
    use std::sync::OnceLock;
    static RESULT: OnceLock<bool> = OnceLock::new();
    *RESULT.get_or_init(|| bwrap_probe(&[BWRAP_NETWORK_FLAG]))
}

#[cfg(test)]
mod tests {
    use super::{
        build_linux_sandbox_command, detect_container_environment_from, FilesystemIsolationMode,
        SandboxConfig, SandboxDetectionInputs,
    };
    use std::path::Path;

    #[test]
    fn detects_container_markers_from_multiple_sources() {
        let detected = detect_container_environment_from(SandboxDetectionInputs {
            env_pairs: vec![("container".to_string(), "docker".to_string())],
            dockerenv_exists: true,
            containerenv_exists: false,
            proc_1_cgroup: Some("12:memory:/docker/abc"),
        });

        assert!(detected.in_container);
        assert!(detected
            .markers
            .iter()
            .any(|marker| marker == "/.dockerenv"));
        assert!(detected
            .markers
            .iter()
            .any(|marker| marker == "env:container=docker"));
        assert!(detected
            .markers
            .iter()
            .any(|marker| marker == "/proc/1/cgroup:docker"));
    }

    #[test]
    fn resolves_request_with_overrides() {
        let config = SandboxConfig {
            enabled: Some(true),
            namespace_restrictions: Some(true),
            network_isolation: Some(false),
            filesystem_mode: Some(FilesystemIsolationMode::WorkspaceOnly),
            allowed_mounts: vec!["logs".to_string()],
        };

        let request = config.resolve_request(
            Some(true),
            Some(false),
            Some(true),
            Some(FilesystemIsolationMode::AllowList),
            Some(vec!["tmp".to_string()]),
        );

        assert!(request.enabled);
        assert!(!request.namespace_restrictions);
        assert!(request.network_isolation);
        assert_eq!(request.filesystem_mode, FilesystemIsolationMode::AllowList);
        assert_eq!(request.allowed_mounts, vec!["tmp"]);
    }

    fn status_for(
        namespace: bool,
        network: bool,
        filesystem_mode: FilesystemIsolationMode,
    ) -> super::SandboxStatus {
        super::resolve_sandbox_status_for_request(
            &SandboxConfig::default().resolve_request(
                Some(true),
                Some(namespace),
                Some(network),
                Some(filesystem_mode),
                None,
            ),
            Path::new("/workspace"),
        )
    }

    #[test]
    fn builds_linux_launcher_with_network_flag_when_requested() {
        let status = status_for(true, true, FilesystemIsolationMode::WorkspaceOnly);

        if let Some(launcher) =
            build_linux_sandbox_command("printf hi", Path::new("/workspace"), &status)
        {
            assert_eq!(launcher.program, "bwrap");
            for flag in super::BWRAP_NAMESPACE_FLAGS {
                assert!(launcher.args.iter().any(|arg| arg == flag));
            }
            assert_eq!(
                launcher
                    .args
                    .iter()
                    .any(|arg| arg == super::BWRAP_NETWORK_FLAG),
                status.network_active
            );
        }
    }

    #[test]
    fn filesystem_mode_off_still_launches_inside_requested_namespaces() {
        let status = status_for(true, false, FilesystemIsolationMode::Off);
        let launcher = build_linux_sandbox_command("true", Path::new("/workspace"), &status);

        // Either the namespaces are enforced or execution is refused; the
        // command must never be allowed to fall through to a host shell.
        assert_eq!(launcher.is_some(), status.execution_allowed);
        if let Some(launcher) = launcher {
            assert_eq!(launcher.program, "bwrap");
            assert!(launcher.args.iter().any(|arg| arg == "--unshare-pid"));
            assert!(!launcher.env.iter().any(|(key, _)| key == "HOME"));
        }
    }

    #[test]
    fn namespace_support_matches_launcher_capability() {
        let status = status_for(true, false, FilesystemIsolationMode::WorkspaceOnly);
        assert_eq!(
            status.namespace_supported,
            cfg!(target_os = "linux") && super::bwrap_probe(&[])
        );
    }
}
