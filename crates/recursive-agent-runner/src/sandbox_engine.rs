//! Runner-private, one-shot Bubblewrap/Bash/seccomp dispatch engine.

use recursive_agent_contracts::ToolCallSpecV1;
use recursive_agent_policy::{
    AuthorizedContextEvidenceV1, DurablePermitStore, ExecutableAuthorityV1, ForgeLaunchClaimV1,
    PermitEvidenceStateV1, PermitEvidenceV1,
};
use recursive_agent_sandbox::{
    EnforcementOutcome, EnforcementRecord, OperationRootEvidence, ResourceScopeEvidenceV1,
    SandboxError, SandboxFailureReason, SandboxMechanism, SandboxResult, SandboxSpec,
};
use serde::Serialize;
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::{AsFd, AsRawFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
#[cfg(test)]
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const DEFAULT_LAUNCHER: &str = "/usr/bin/bwrap";
/// R05 resource owner for Forge-root launches (P3).
const SCOPE_LAUNCHER: &str = "/usr/bin/systemd-run";
const RESOURCE_MECHANISM: &str = "systemd_user_scope_v1";
/// Fixed Forge ceilings (constants of the Forge layout, never read from the
/// request or the enrollment). Sizing evidence: a fmt+clippy+test run of a
/// small crate peaked at 66 MiB and 30 tasks (evidence/p3/sizing.txt).
const FORGE_MEMORY_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const FORGE_PIDS_MAX: u64 = 256;
const FORGE_CPU_QUOTA_PERCENT: u64 = 200;
const FORGE_TMP_BYTES: u64 = 512 * 1024 * 1024;
/// Bound on proving the scope empty after the launch returns.
const SCOPE_EMPTY_DEADLINE: Duration = Duration::from_secs(3);
/// Runs inside the scope, before bwrap. Reports the scope's own cgroup path
/// and limits on a private report fd and refuses (exit 126, bwrap never
/// executed) unless they equal the runner's expected values exactly. Only
/// then runs bwrap with the report fd and the systemd-run fd closed, and
/// reports exit status, oom kills and peaks.
/// Arguments: nonce, report fd, bwrap fd, systemd-run fd, the five expected
/// values (cgroup path, memory.max, memory.swap.max, pids.max, cpu.max), bwrap
/// argv. Every value is runner-rendered; nothing caller-supplied reaches this.
const SCOPE_INIT_SCRIPT: &str = r#"set -u
nonce=$1; rfd=$2; bfd=$3; sfd=$4; ecg=$5; emem=$6; eswap=$7; epids=$8; ecpu=$9; shift 9
case "$rfd$bfd$sfd" in ''|*[!0-9]*) exit 125 ;; esac
cg=$(sed -n 's/^0:://p' /proc/self/cgroup)
d=/sys/fs/cgroup$cg
mem=$(cat "$d/memory.max" 2>/dev/null); swp=$(cat "$d/memory.swap.max" 2>/dev/null)
pids=$(cat "$d/pids.max" 2>/dev/null); cpu=$(cat "$d/cpu.max" 2>/dev/null)
printf '%s pre|%s|%s|%s|%s|%s\n' "$nonce" "$cg" "$mem" "$swp" "$pids" "$cpu" >&"$rfd" || exit 125
[ "$cg" = "$ecg" ] && [ "$mem" = "$emem" ] && [ "$swp" = "$eswap" ] && [ "$pids" = "$epids" ] && [ "$cpu" = "$ecpu" ] || exit 126
eval "\"/proc/self/fd/$bfd\" \"\$@\" $rfd>&- $sfd<&-"
rc=$?
printf '%s post|%s|%s|%s|%s\n' "$nonce" "$rc" "$(sed -n 's/^oom_kill //p' "$d/memory.events")" "$(cat "$d/memory.peak")" "$(cat "$d/pids.peak")" >&"$rfd"
exit "$rc"
"#;
const BASH_TRAMPOLINE: &str = "/usr/bin/bash";
const FD_HYGIENE_SCRIPT: &str = r#"set -eu
preserved_fds=$1
bwrap_fd=$2
shift 2
for fd_path in /proc/self/fd/*; do
    fd_name=${fd_path##*/}
    case "$fd_name" in
        ''|*[!0-9]*) exit 126 ;;
    esac
    case ",$preserved_fds," in
        *,"$fd_name",*) ;;
        *)
            if [ "$fd_name" -gt 2 ]; then
                eval "exec ${fd_name}>&-"
            fi
            ;;
    esac
done
exec "/proc/self/fd/$bwrap_fd" "$@"
"#;
const OUTPUT_LIMIT_BYTES: usize = 64 * 1024;
const VERSION_OUTPUT_LIMIT: usize = 4 * 1024;
const MAX_EXECUTABLE_BYTES: u64 = 64 * 1024 * 1024;
const RUNTIME_ROOTS: &[&str] = &["/usr", "/etc/ld.so.cache"];
const NETWORK_SYSCALLS: &[&str] = &[
    "socket",
    "socketpair",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "sendmsg",
    "sendmmsg",
    "recvfrom",
    "recvmsg",
    "recvmmsg",
    "shutdown",
    "getsockname",
    "getpeername",
    "setsockopt",
    "getsockopt",
    "socketcall",
    "io_uring_setup",
];
/// Versioned network mechanism. v2 (R03 C3, operator-approved B-narrow) keeps
/// every NETWORK_SYSCALLS entry denied except two argument-conditional forms
/// Rust std's fork/exec spawn path needs for its CLOEXEC error channel:
/// `socketpair(AF_UNIX, ..)` and `recvfrom(.., src_addr = NULL, ..)` (plain
/// `recv`). Neither can create an addressable endpoint: `socket()` of every
/// family, `bind`, `connect`, `listen`, `accept*`, `sendto`, `sendmsg`,
/// address-carrying `recvfrom` and `recvmsg` stay EPERM.
const NETWORK_MECHANISM: &str = "shared_host_network_seccomp_socket_denial_v2_af_unix_pair";
/// Procfs and namespace layout inside the sandbox (R03 E-2, operator-approved,
/// Forge-only).
///
/// Every dispatch keeps the historical empty `/proc` directory and the shared
/// host network namespace (seccomp supplies the network denial) except a
/// consumed Forge-root claim, which gets a fresh procfs instance inside a
/// private PID *and* private network namespace. Both are required: procfs
/// shows the network namespace of the mounting process, so with a shared
/// network namespace `/proc/net/{unix,tcp,route}` would expose host sockets
/// and routes (re-review E2-1, measured). With a private one they are empty.
/// The user namespace makes host-global `/proc/sys` and `/proc/sysrq-trigger`
/// unwritable. The Rust toolchain needs procfs: glibc expands `$ORIGIN`
/// RUNPATHs and `std::env::current_exe()` reads `/proc/self/exe`. The layout
/// is derived from the dispatch authority, never from caller-supplied spec
/// fields, and is bound into the policy digest. Still readable and accepted as
/// LOW: `/proc/self/mountinfo` (host device and subvolume names),
/// `/proc/kallsyms` names with zeroed addresses, `/proc/config.gz`,
/// `/proc/modules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProcfsLayout {
    /// `--dir /proc`: an empty directory, no procfs; shared network namespace.
    EmptyDirV1,
    /// `--proc /proc` under mandatory private PID and network namespaces.
    PrivatePidNetNamespaceV2,
}

/// Network mechanism label for the Forge layout: a private network namespace
/// plus the unchanged v2 seccomp socket denial.
const FORGE_NETWORK_MECHANISM: &str =
    "private_network_namespace_and_seccomp_socket_denial_v2_af_unix_pair";

impl ProcfsLayout {
    /// Only the Forge layout runs inside a resource scope (P3, R05).
    fn resource_scoped(self) -> bool {
        matches!(self, Self::PrivatePidNetNamespaceV2)
    }

    fn network_mechanism(self) -> &'static str {
        match self {
            Self::EmptyDirV1 => NETWORK_MECHANISM,
            Self::PrivatePidNetNamespaceV2 => FORGE_NETWORK_MECHANISM,
        }
    }
}
/// `(syscall, argument index, value)`: the syscall is denied unless argument
/// `index` equals `value`. These are the only conditional rules.
const NARROW_NETWORK_EXCEPTIONS: &[(&str, u32, u64)] = &[
    ("socketpair", 0, nix::libc::AF_UNIX as u64),
    ("recvfrom", 4, 0),
];

#[derive(Debug)]
pub(super) struct DispatchToken {
    evidence: PermitEvidenceV1,
    started: Instant,
    trusted_started_at: chrono::DateTime<chrono::Utc>,
    parent_store: DurablePermitStore,
    authority: DispatchAuthority,
}

#[derive(Debug)]
enum DispatchAuthority {
    Parent {
        monotonic_deadline: Instant,
    },
    ForgeRoot {
        claim: ForgeLaunchClaimV1,
        preflight_receipt_digest: recursive_agent_contracts::ContentDigest,
        monotonic_deadline: Instant,
    },
}

impl DispatchToken {
    pub(super) fn from_consumed(
        evidence: PermitEvidenceV1,
        parent_store: DurablePermitStore,
        parent_monotonic_deadline: Instant,
    ) -> Result<Self, SandboxError> {
        evidence
            .validate()
            .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?;
        let trusted_started_at = match &evidence.state {
            PermitEvidenceStateV1::Consumed { at } => *at,
            _ => {
                return Err(SandboxError::AuthorizationDenied(
                    "runner dispatch requires durable consumed permit evidence".into(),
                ));
            }
        };
        Ok(Self {
            evidence,
            started: Instant::now(),
            trusted_started_at,
            parent_store,
            authority: DispatchAuthority::Parent {
                monotonic_deadline: parent_monotonic_deadline,
            },
        })
    }

    pub(super) fn from_forge_claim(
        evidence: PermitEvidenceV1,
        parent_store: DurablePermitStore,
        claim: ForgeLaunchClaimV1,
    ) -> Result<Self, SandboxError> {
        evidence
            .validate()
            .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?;
        let trusted_started_at = match &evidence.state {
            PermitEvidenceStateV1::Consumed { at } => *at,
            _ => {
                return Err(SandboxError::AuthorizationDenied(
                    "Forge dispatch requires durable consumed permit evidence".into(),
                ));
            }
        };
        if evidence.binding.tool != recursive_agent_policy::FORGE_EXECUTE_TOOL
            || evidence.binding.policy_version
                != recursive_agent_policy::FORGE_APPROVAL_POLICY_VERSION_V1
            || !evidence
                .binding
                .effect
                .scope_name
                .starts_with("forge-approval:")
            || evidence.binding.parent_permit_id.is_some()
            || evidence.binding.parent_operation_id.is_some()
            || claim.permit_id() != &evidence.permit_id
        {
            return Err(SandboxError::AuthorizationDenied(
                "Forge launch claim does not bind a Forge root permit".into(),
            ));
        }
        let preflight_receipt_digest = claim.preflight_receipt_digest().clone();
        let monotonic_deadline = claim.monotonic_deadline();
        Ok(Self {
            evidence,
            started: Instant::now(),
            trusted_started_at,
            parent_store,
            authority: DispatchAuthority::ForgeRoot {
                claim,
                preflight_receipt_digest,
                monotonic_deadline,
            },
        })
    }

    fn binding(&self) -> &recursive_agent_policy::PermitBindingV1 {
        &self.evidence.binding
    }

    fn validate_call(&self, call: &ToolCallSpecV1) -> Result<(), SandboxError> {
        let binding = self.binding();
        if binding.tool != call.tool
            || binding.action_digest
                != recursive_agent_contracts::content_digest(call)
                    .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?
            || binding.args_digest
                != recursive_agent_contracts::content_digest(&call.args)
                    .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?
        {
            return Err(SandboxError::AuthorizationDenied(
                "consumed permit does not bind the dispatched call".into(),
            ));
        }
        Ok(())
    }

    fn validate_shell_dispatch(
        &self,
        call: &ToolCallSpecV1,
        read_roots: &[String],
        write_roots: &[String],
        network_allowed: bool,
        timeout_ms: u64,
        max_output_bytes: u64,
    ) -> Result<(), SandboxError> {
        self.validate_call(call)?;
        let binding = self.binding();
        if call.tool != "shell"
            || binding.effect.scope_name != "shell"
            || binding.effect.read_roots != read_roots
            || binding.effect.write_roots != write_roots
            || binding.effect.network_allowed != network_allowed
        {
            return Err(SandboxError::AuthorizationDenied(
                "consumed permit effect binding changed before dispatch".into(),
            ));
        }
        if network_allowed {
            return Err(SandboxError::NetworkForbidden);
        }
        if timeout_ms == 0
            || timeout_ms > binding.budget.max_wall_time_ms
            || max_output_bytes == 0
            || max_output_bytes > binding.budget.max_output_bytes
        {
            return Err(SandboxError::AuthorizationDenied(
                "dispatch exceeds consumed permit budget".into(),
            ));
        }
        Ok(())
    }

    fn validate_forge_dispatch(
        &self,
        call: &ToolCallSpecV1,
        read_roots: &[String],
        write_roots: &[String],
        network_allowed: bool,
        timeout_ms: u64,
        max_output_bytes: u64,
    ) -> Result<(), SandboxError> {
        self.validate_call(call)?;
        let binding = self.binding();
        if call.tool != recursive_agent_policy::FORGE_EXECUTE_TOOL
            || binding.policy_version != recursive_agent_policy::FORGE_APPROVAL_POLICY_VERSION_V1
            || !binding.effect.scope_name.starts_with("forge-approval:")
            || binding.parent_permit_id.is_some()
            || binding.parent_operation_id.is_some()
            || binding.effect.read_roots != read_roots
            || binding.effect.write_roots != write_roots
            || binding.effect.network_allowed != network_allowed
        {
            return Err(SandboxError::AuthorizationDenied(
                "Forge dispatch does not match the consumed effect binding".into(),
            ));
        }
        if network_allowed {
            return Err(SandboxError::NetworkForbidden);
        }
        if timeout_ms == 0
            || timeout_ms > binding.budget.max_wall_time_ms
            || max_output_bytes == 0
            || max_output_bytes > binding.budget.max_output_bytes
        {
            return Err(SandboxError::AuthorizationDenied(
                "Forge dispatch exceeds consumed permit budget".into(),
            ));
        }
        if !matches!(self.authority, DispatchAuthority::ForgeRoot { .. }) {
            return Err(SandboxError::AuthorizationDenied(
                "Forge dispatch requires explicit root authority".into(),
            ));
        }
        Ok(())
    }

    /// The only source of the procfs layout. A parent dispatch can never
    /// obtain procfs; only a Forge-root token minted from a durable launch
    /// claim can.
    pub(crate) fn procfs_layout(&self) -> ProcfsLayout {
        match self.authority {
            DispatchAuthority::Parent { .. } => ProcfsLayout::EmptyDirV1,
            DispatchAuthority::ForgeRoot { .. } => ProcfsLayout::PrivatePidNetNamespaceV2,
        }
    }

    fn remaining_wall_time(&self) -> Result<Duration, SandboxError> {
        let child_remaining = Duration::from_millis(self.binding().budget.max_wall_time_ms)
            .checked_sub(self.started.elapsed())
            .ok_or_else(|| {
                SandboxError::AuthorizationDenied("authorized wall-time budget is exhausted".into())
            })?;
        let monotonic_deadline = match &self.authority {
            DispatchAuthority::Parent { monotonic_deadline }
            | DispatchAuthority::ForgeRoot {
                monotonic_deadline, ..
            } => monotonic_deadline,
        };
        let parent_remaining = monotonic_deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                SandboxError::AuthorizationDenied("parent monotonic authority is exhausted".into())
            })?;
        Ok(child_remaining.min(parent_remaining))
    }

    fn validate_parent(&self) -> Result<(), SandboxError> {
        let monotonic_deadline = match &self.authority {
            DispatchAuthority::Parent { monotonic_deadline }
            | DispatchAuthority::ForgeRoot {
                monotonic_deadline, ..
            } => monotonic_deadline,
        };
        if Instant::now() >= *monotonic_deadline {
            return Err(SandboxError::AuthorizationDenied(
                "parent monotonic authority is exhausted".into(),
            ));
        }
        let trusted_elapsed =
            chrono::TimeDelta::from_std(self.started.elapsed()).map_err(|_| {
                SandboxError::AuthorizationDenied("trusted dispatch time overflow".into())
            })?;
        let trusted_now = self
            .trusted_started_at
            .checked_add_signed(trusted_elapsed)
            .ok_or_else(|| {
                SandboxError::AuthorizationDenied("trusted dispatch deadline overflow".into())
            })?;
        match &self.authority {
            DispatchAuthority::Parent { .. } => self
                .parent_store
                .validate_parent_authority(&self.evidence.permit_id, trusted_now)
                .map(|_| ())
                .map_err(|error| SandboxError::AuthorizationDenied(error.to_string())),
            DispatchAuthority::ForgeRoot {
                claim,
                preflight_receipt_digest,
                ..
            } => {
                if claim.permit_id() != &self.evidence.permit_id
                    || claim.preflight_receipt_digest() != preflight_receipt_digest
                {
                    return Err(SandboxError::AuthorizationDenied(
                        "Forge launch claim identity changed".into(),
                    ));
                }
                self.parent_store
                    .validate_forge_root_authority(
                        &self.evidence.permit_id,
                        preflight_receipt_digest,
                        || trusted_now,
                    )
                    .map(|_| ())
                    .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))
            }
        }
    }

    fn evidence(&self) -> Result<AuthorizedContextEvidenceV1, SandboxError> {
        let binding = self.binding();
        Ok(AuthorizedContextEvidenceV1 {
            permit_id: self.evidence.permit_id.clone(),
            binding_digest: self.evidence.binding_digest.clone(),
            actor: binding.actor.clone(),
            run_id: binding.run_id.clone(),
            step_id: binding.step_id.clone(),
            tool: binding.tool.clone(),
            effect_digest: binding.effect_digest.clone(),
            budget: binding.budget.clone(),
            parent_permit_id: binding.parent_permit_id.clone(),
            executable_authority: self.evidence.executable_authority.clone(),
        })
    }
}

#[cfg(test)]
type PostSpawnTestHook = Box<dyn FnOnce(&DispatchToken)>;

#[cfg(test)]
thread_local! {
    static BWRAP_VERSION_TEST_OVERRIDE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static POST_SPAWN_TEST_HOOK: std::cell::RefCell<Option<PostSpawnTestHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
fn install_bwrap_version_test_override(version: impl Into<String>) {
    BWRAP_VERSION_TEST_OVERRIDE.with(|slot| {
        slot.replace(Some(version.into()));
    });
}

#[cfg(test)]
fn take_bwrap_version_test_override() -> Option<String> {
    BWRAP_VERSION_TEST_OVERRIDE.with(std::cell::RefCell::take)
}

#[cfg(test)]
fn install_post_spawn_test_hook(hook: impl FnOnce(&DispatchToken) + 'static) {
    POST_SPAWN_TEST_HOOK.with(|slot| {
        slot.replace(Some(Box::new(hook)));
    });
}

#[cfg(test)]
fn run_post_spawn_test_hook(context: &DispatchToken) {
    POST_SPAWN_TEST_HOOK.with(|slot| {
        if let Some(hook) = slot.take() {
            hook(context);
        }
    });
}

#[derive(Debug)]
struct PreparedSpec {
    command: PinnedSource,
    read_roots: Vec<PinnedSource>,
    write_roots: Vec<PinnedSource>,
    runtime_roots: Vec<PinnedSource>,
    policy_digest: String,
    procfs_layout: Option<ProcfsLayout>,
}

#[derive(Debug)]
pub(super) struct PreparedDispatch {
    prepared: PreparedSpec,
    launcher: PinnedSource,
    bash: PinnedSource,
    /// Pinned `systemd-run`, present only for a resource-scoped (Forge) dispatch.
    scope_launcher: Option<PinnedSource>,
}

impl PreparedDispatch {
    pub(super) fn executable_authority(&self) -> Vec<ExecutableAuthorityV1> {
        [&self.launcher, &self.bash, &self.prepared.command]
            .into_iter()
            .chain(self.scope_launcher.as_ref())
            .filter_map(|source| source.executable_authority.clone())
            .collect()
    }
}

#[derive(Debug)]
struct PinnedSource {
    destination: PathBuf,
    file: File,
    identity: String,
    executable_authority: Option<ExecutableAuthorityV1>,
}

#[derive(Debug)]
struct BoundedOutput {
    bytes: Vec<u8>,
    dropped: u64,
}

#[derive(Debug)]
struct ChildOutput {
    status: ExitStatus,
    stdout: BoundedOutput,
    stderr: BoundedOutput,
    timed_out: bool,
    authority_terminated: bool,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
enum SpawnedProcess {
    Posix(nix::unistd::Pid),
    #[cfg(test)]
    Std(Child),
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct SpawnedChild {
    process: SpawnedProcess,
    stdout: Option<File>,
    stderr: Option<File>,
}

#[cfg(target_os = "linux")]
impl SpawnedChild {
    fn from_posix(pid: nix::unistd::Pid, stdout: File, stderr: File) -> Self {
        Self {
            process: SpawnedProcess::Posix(pid),
            stdout: Some(stdout),
            stderr: Some(stderr),
        }
    }

    #[cfg(test)]
    fn from_std(child: Child) -> Self {
        Self {
            stdout: None,
            stderr: None,
            process: SpawnedProcess::Std(child),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match &mut self.process {
            SpawnedProcess::Posix(pid) => posix_try_wait(*pid),
            #[cfg(test)]
            SpawnedProcess::Std(child) => child.try_wait(),
        }
    }

    fn kill(&mut self) -> std::io::Result<()> {
        match &mut self.process {
            SpawnedProcess::Posix(pid) => {
                // The child is its own process-group leader (set via
                // `posix_spawnattr_setpgroup(0)`), so a negative PID kills the
                // whole launcher tree (bubblewrap + bash trampoline + command)
                // rather than only the direct child.
                nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid.as_raw()),
                    nix::sys::signal::Signal::SIGKILL,
                )
                .or_else(|_| {
                    // Fall back to the direct PID if the group is gone.
                    nix::sys::signal::kill(*pid, nix::sys::signal::Signal::SIGKILL)
                })
                .map_err(nix_io_error)
            }
            #[cfg(test)]
            SpawnedProcess::Std(child) => child.kill(),
        }
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match &mut self.process {
            SpawnedProcess::Posix(pid) => posix_wait(*pid),
            #[cfg(test)]
            SpawnedProcess::Std(child) => child.wait(),
        }
    }
}

#[cfg(target_os = "linux")]
fn nix_io_error(error: nix::errno::Errno) -> std::io::Error {
    std::io::Error::from_raw_os_error(error as i32)
}

#[cfg(target_os = "linux")]
fn wait_status(status: nix::sys::wait::WaitStatus) -> Option<ExitStatus> {
    match status {
        nix::sys::wait::WaitStatus::Exited(_, code) => Some(ExitStatus::from_raw(code << 8)),
        nix::sys::wait::WaitStatus::Signaled(_, signal, core_dumped) => Some(ExitStatus::from_raw(
            signal as i32 | if core_dumped { 0x80 } else { 0 },
        )),
        nix::sys::wait::WaitStatus::StillAlive
        | nix::sys::wait::WaitStatus::Stopped(_, _)
        | nix::sys::wait::WaitStatus::Continued(_)
        | nix::sys::wait::WaitStatus::PtraceEvent(_, _, _)
        | nix::sys::wait::WaitStatus::PtraceSyscall(_) => None,
    }
}

#[cfg(target_os = "linux")]
fn posix_try_wait(pid: nix::unistd::Pid) -> std::io::Result<Option<ExitStatus>> {
    loop {
        match nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
            Ok(status) => return Ok(wait_status(status)),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => return Err(nix_io_error(error)),
        }
    }
}

#[cfg(target_os = "linux")]
fn posix_wait(pid: nix::unistd::Pid) -> std::io::Result<ExitStatus> {
    loop {
        let status = match nix::sys::wait::waitpid(pid, None) {
            Ok(status) => status,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => return Err(nix_io_error(error)),
        };
        if let Some(status) = wait_status(status) {
            return Ok(status);
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ChildGuard {
    child: Option<SpawnedChild>,
}

#[cfg(target_os = "linux")]
impl ChildGuard {
    fn new(child: SpawnedChild) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> Result<&mut SpawnedChild, SandboxError> {
        self.child
            .as_mut()
            .ok_or_else(|| SandboxError::Wait("child is no longer supervised".into()))
    }

    fn disarm(&mut self) {
        self.child.take();
    }
}

#[cfg(target_os = "linux")]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

pub(super) fn execute(
    spec: &SandboxSpec,
    call: &ToolCallSpecV1,
    context: DispatchToken,
    prepared: PreparedDispatch,
) -> Result<SandboxResult, SandboxError> {
    validate_timeout_and_command(spec)?;
    context
        .validate_shell_dispatch(
            call,
            &spec.allowed_read_paths,
            &spec.allowed_write_paths,
            spec.allow_network,
            spec.timeout_ms,
            spec.max_output_bytes,
        )
        .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?;
    execute_validated(spec, context, prepared)
}

pub(super) fn execute_forge(
    spec: &SandboxSpec,
    call: &ToolCallSpecV1,
    context: DispatchToken,
    prepared: PreparedDispatch,
) -> Result<SandboxResult, SandboxError> {
    validate_timeout_and_command(spec)?;
    context
        .validate_forge_dispatch(
            call,
            &spec.allowed_read_paths,
            &spec.allowed_write_paths,
            spec.allow_network,
            spec.timeout_ms,
            spec.max_output_bytes,
        )
        .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?;
    execute_validated(spec, context, prepared)
}

fn execute_validated(
    spec: &SandboxSpec,
    context: DispatchToken,
    prepared: PreparedDispatch,
) -> Result<SandboxResult, SandboxError> {
    if spec.allow_network {
        return Err(SandboxError::NetworkForbidden);
    }
    if prepared.executable_authority() != context.evidence.executable_authority {
        return Err(SandboxError::AuthorizationDenied(
            "prepared executable bytes differ from consumed authority".into(),
        ));
    }
    context.validate_parent()?;
    let remaining = context
        .remaining_wall_time()
        .map_err(|error| SandboxError::AuthorizationDenied(error.to_string()))?;
    let remaining_ms = u64::try_from(remaining.as_millis())
        .map_err(|_| SandboxError::AuthorizationDenied("remaining wall time overflow".into()))?;
    if remaining_ms == 0 {
        return Err(SandboxError::AuthorizationDenied(
            "authorized wall time is exhausted".into(),
        ));
    }
    let mut effective = spec.clone();
    effective.timeout_ms = effective.timeout_ms.min(remaining_ms);
    execute_prepared_runtime(&effective, prepared, context)
}

fn execute_prepared_runtime(
    spec: &SandboxSpec,
    dispatch: PreparedDispatch,
    context: DispatchToken,
) -> Result<SandboxResult, SandboxError> {
    #[cfg(not(target_os = "linux"))]
    let launcher = Path::new(DEFAULT_LAUNCHER);
    let start = Instant::now();
    validate_timeout_and_command(spec)?;
    let authorization = context.evidence()?;
    let PreparedDispatch {
        prepared,
        launcher: pinned_launcher,
        bash,
        scope_launcher,
    } = dispatch;
    #[cfg(not(target_os = "linux"))]
    {
        let enforcement = failed_record(
            &prepared,
            launcher,
            None,
            Vec::new(),
            SandboxFailureReason::UnsupportedPlatform,
            EnforcementOutcome::Unavailable,
        );
        return Err(SandboxError::UnsupportedPlatform {
            enforcement: Box::new(enforcement),
        });
    }
    #[cfg(target_os = "linux")]
    {
        execute_linux(
            spec,
            prepared,
            pinned_launcher,
            bash,
            scope_launcher,
            start,
            authorization,
            context,
        )
    }
}

fn validate_timeout_and_command(spec: &SandboxSpec) -> Result<(), SandboxError> {
    if spec.command.trim().is_empty() {
        return Err(SandboxError::EmptyCommand);
    }
    if spec.timeout_ms == 0 {
        return Err(SandboxError::InvalidTimeout(0));
    }
    if spec.max_output_bytes == 0 {
        return Err(SandboxError::InvalidOutputLimit(0));
    }
    if spec.allow_network {
        return Err(SandboxError::NetworkForbidden);
    }
    Ok(())
}

pub(super) fn prepare_authority(spec: &SandboxSpec) -> Result<PreparedDispatch, SandboxError> {
    validate_timeout_and_command(spec)?;
    let prepared = prepare(spec)?;
    let launcher = pin_trusted_executable(Path::new(DEFAULT_LAUNCHER), "bubblewrap")?;
    let bash = pin_trusted_executable(Path::new(BASH_TRAMPOLINE), "bash_trampoline")?;
    Ok(PreparedDispatch {
        prepared,
        launcher,
        bash,
        scope_launcher: None,
    })
}

/// Forge-root preparation: additionally pins , so a swap after
/// issue changes the executable authority and refuses before consumption.
pub(super) fn prepare_forge_authority(
    spec: &SandboxSpec,
) -> Result<PreparedDispatch, SandboxError> {
    validate_timeout_and_command(spec)?;
    let prepared = prepare(spec)?;
    let launcher = pin_trusted_executable(Path::new(DEFAULT_LAUNCHER), "bubblewrap")?;
    let bash = pin_trusted_executable(Path::new(BASH_TRAMPOLINE), "bash_trampoline")?;
    check_user_manager(&forge_runtime_dir()?)?;
    let scope_launcher = Some(pin_trusted_executable(
        Path::new(SCOPE_LAUNCHER),
        "resource_scope_launcher",
    )?);
    Ok(PreparedDispatch {
        prepared,
        launcher,
        bash,
        scope_launcher,
    })
}

fn prepare(spec: &SandboxSpec) -> Result<PreparedSpec, SandboxError> {
    let command = pin_source(Path::new(&spec.command), Some("command"))?;
    let read_roots = pin_roots(&spec.allowed_read_paths, false)?;
    let write_roots = pin_roots(&spec.allowed_write_paths, false)?;
    for root in &write_roots {
        if RUNTIME_ROOTS.iter().any(|runtime| {
            root.destination.starts_with(runtime)
                || Path::new(runtime).starts_with(&root.destination)
        }) {
            return Err(SandboxError::InvalidPath(
                root.destination.display().to_string(),
            ));
        }
    }
    let runtime_roots = RUNTIME_ROOTS
        .iter()
        .filter(|path| Path::new(path).exists())
        .map(|path| pin_source(Path::new(path), None))
        .collect::<Result<Vec<_>, _>>()?;
    let policy_digest = recursive_agent_contracts::content_digest(spec)
        .map_err(|error| SandboxError::Io(error.to_string()))?
        .to_string();
    Ok(PreparedSpec {
        command,
        read_roots,
        write_roots,
        runtime_roots,
        policy_digest,
        procfs_layout: None,
    })
}

fn pin_roots(raw: &[String], executable: bool) -> Result<Vec<PinnedSource>, SandboxError> {
    let mut roots = BTreeSet::new();
    for value in raw {
        let path = PathBuf::from(value);
        if path == Path::new("/") || !roots.insert(path) {
            if value == "/" {
                return Err(SandboxError::InvalidPath(value.clone()));
            }
            continue;
        }
    }
    roots
        .iter()
        .map(|path| pin_source(path, executable.then_some("operation_root")))
        .collect()
}

#[cfg(target_os = "linux")]
fn pin_source(path: &Path, executable_role: Option<&str>) -> Result<PinnedSource, SandboxError> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};

    if !path.is_absolute() || path == Path::new("/") {
        return Err(SandboxError::InvalidPath(path.display().to_string()));
    }
    let start = rustix::fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| SandboxError::Io(error.to_string()))?;
    let mut current = File::from(start);
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(value) => components.push(value),
            std::path::Component::CurDir
            | std::path::Component::ParentDir
            | std::path::Component::Prefix(_) => {
                return Err(SandboxError::InvalidPath(path.display().to_string()));
            }
        }
    }
    if components.is_empty() {
        return Err(SandboxError::InvalidPath(path.display().to_string()));
    }
    for (index, component) in components.iter().enumerate() {
        let name = component
            .to_str()
            .ok_or_else(|| SandboxError::InvalidPath("non-UTF-8 path".into()))?;
        let final_component = index + 1 == components.len();
        let mut flags = OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if !final_component {
            flags |= OFlags::PATH | OFlags::DIRECTORY;
        } else if executable_role.is_none() {
            flags |= OFlags::PATH;
        } else {
            flags |= OFlags::RDONLY;
        }
        let fd = rustix::fs::openat2(
            current.as_fd(),
            name,
            flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|error| {
            let io = std::io::Error::from(error);
            if io.kind() == std::io::ErrorKind::NotFound {
                SandboxError::MissingAllowPath(path.display().to_string())
            } else {
                SandboxError::InvalidPath(path.display().to_string())
            }
        })?;
        current = File::from(fd);
    }
    let metadata = current
        .metadata()
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    if !(metadata.is_file() || metadata.is_dir())
        || (executable_role.is_some() && (!metadata.is_file() || metadata.mode() & 0o111 == 0))
    {
        return Err(SandboxError::InvalidPath(path.display().to_string()));
    }
    #[derive(Serialize)]
    struct Identity<'a> {
        path: &'a str,
        device: u64,
        inode: u64,
        owner: u32,
        mode: u32,
        kind: &'a str,
    }
    let path_text = path_to_string(path)?;
    let identity = recursive_agent_contracts::content_digest(&Identity {
        path: &path_text,
        device: metadata.dev(),
        inode: metadata.ino(),
        owner: metadata.uid(),
        mode: metadata.mode(),
        kind: if metadata.is_dir() {
            "directory"
        } else {
            "regular_file"
        },
    })
    .map_err(|error| SandboxError::Io(error.to_string()))?
    .to_string();
    let executable_authority = if let Some(role) = executable_role {
        let filesystem =
            rustix::fs::fstatvfs(&current).map_err(|error| SandboxError::Io(error.to_string()))?;
        let read_only_filesystem = filesystem
            .f_flag
            .contains(rustix::fs::StatVfsMountFlags::RDONLY);
        if metadata.len() == 0
            || metadata.len() > MAX_EXECUTABLE_BYTES
            || metadata.mode() & 0o022 != 0
            || (metadata.uid() != 0 && !read_only_filesystem)
        {
            return Err(SandboxError::InvalidPath(path.display().to_string()));
        }
        let byte_digest = hash_executable(&mut current, metadata.len())?;
        Some(ExecutableAuthorityV1 {
            role: role.into(),
            path: path_text.clone(),
            descriptor_identity: identity.clone(),
            byte_digest,
            byte_length: metadata.len(),
            owner: metadata.uid(),
            mode: metadata.mode(),
            read_only_filesystem,
        })
    } else {
        None
    };
    Ok(PinnedSource {
        destination: path.to_path_buf(),
        file: current,
        identity,
        executable_authority,
    })
}

#[cfg(not(target_os = "linux"))]
fn pin_source(path: &Path, executable_role: Option<&str>) -> Result<PinnedSource, SandboxError> {
    if !path.is_absolute() {
        return Err(SandboxError::InvalidPath(path.display().to_string()));
    }
    let file = File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            SandboxError::MissingAllowPath(path.display().to_string())
        } else {
            SandboxError::InvalidPath(path.display().to_string())
        }
    })?;
    Ok(PinnedSource {
        destination: path.into(),
        file,
        identity: "unsupported-platform".into(),
        executable_authority: executable_role.map(|role| ExecutableAuthorityV1 {
            role: role.into(),
            path: path.display().to_string(),
            descriptor_identity: "unsupported-platform".into(),
            byte_digest: recursive_agent_contracts::ContentDigest::compute(b"unsupported"),
            byte_length: 0,
            owner: u32::MAX,
            mode: 0,
            read_only_filesystem: false,
        }),
    })
}

#[cfg(target_os = "linux")]
fn hash_executable(
    file: &mut File,
    expected_length: u64,
) -> Result<recursive_agent_contracts::ContentDigest, SandboxError> {
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    let mut hasher = blake3::Hasher::new();
    let mut observed = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| SandboxError::Io(error.to_string()))?;
        if count == 0 {
            break;
        }
        observed = observed.saturating_add(count as u64);
        if observed > MAX_EXECUTABLE_BYTES || observed > expected_length {
            return Err(SandboxError::InvalidPath(
                "executable exceeds byte bound".into(),
            ));
        }
        hasher.update(&buffer[..count]);
    }
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    if observed != expected_length {
        return Err(SandboxError::InvalidPath(
            "executable length changed".into(),
        ));
    }
    recursive_agent_contracts::ContentDigest::from_hex(hasher.finalize().to_hex().as_str())
        .map_err(|error| SandboxError::Io(format!("executable digest: {error:?}")))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn execute_linux(
    spec: &SandboxSpec,
    mut prepared: PreparedSpec,
    bwrap: PinnedSource,
    init: PinnedSource,
    scope_launcher: Option<PinnedSource>,
    start: Instant,
    authorization: AuthorizedContextEvidenceV1,
    context: DispatchToken,
) -> Result<SandboxResult, SandboxError> {
    let launcher = Path::new(DEFAULT_LAUNCHER);
    let deadline = start + Duration::from_millis(spec.timeout_ms);
    // Bind the authority-derived layout before any failure record can be
    // produced, so a pre-launch failure is never digest-identical across
    // layouts (re-review P4-1). Replaced by the full effective digest below.
    let procfs = context.procfs_layout();
    #[derive(Serialize)]
    struct PreLaunchPolicy<'a> {
        declared_digest: &'a str,
        procfs_layout: ProcfsLayout,
        network_mechanism: &'a str,
    }
    prepared.policy_digest = recursive_agent_contracts::content_digest(&PreLaunchPolicy {
        declared_digest: &prepared.policy_digest,
        procfs_layout: procfs,
        network_mechanism: procfs.network_mechanism(),
    })
    .map_err(|error| SandboxError::Io(error.to_string()))?
    .to_string();
    prepared.procfs_layout = Some(procfs);
    if procfs.resource_scoped() != scope_launcher.is_some() {
        return Err(SandboxError::AuthorizationDenied(
            "resource scope launcher does not match the authority-derived layout".into(),
        ));
    }
    context.validate_parent()?;
    for source in [&bwrap, &init, &prepared.command]
        .into_iter()
        .chain(scope_launcher.as_ref())
    {
        validate_source_still_named(source)?;
    }
    let version = probe_version(&init, &bwrap, deadline).map_err(|reason| {
        let outcome = if matches!(reason, SandboxFailureReason::LauncherMissing) {
            EnforcementOutcome::Unavailable
        } else {
            EnforcementOutcome::Failed
        };
        SandboxError::SetupFailed {
            enforcement: Box::new(failed_record(
                &prepared,
                launcher,
                None,
                vec!["--version".into()],
                reason,
                outcome,
            )),
        }
    })?;
    if !bubblewrap_version_meets_minimum(&version) {
        return Err(SandboxError::SetupFailed {
            enforcement: Box::new(failed_record(
                &prepared,
                launcher,
                Some(version.clone()),
                vec!["--version".into()],
                SandboxFailureReason::LauncherSetupFailed,
                EnforcementOutcome::Failed,
            )),
        });
    }
    let seccomp = Some(
        build_network_seccomp().map_err(|_| SandboxError::SetupFailed {
            enforcement: Box::new(failed_record(
                &prepared,
                launcher,
                Some(version.clone()),
                Vec::new(),
                SandboxFailureReason::SeccompGenerationFailed,
                EnforcementOutcome::Failed,
            )),
        })?,
    );
    let nonce = setup_nonce()?;
    let argv = build_argv(
        spec,
        &prepared,
        &init,
        seccomp.as_ref(),
        &nonce,
        procfs,
        &[bwrap.file.as_raw_fd()],
    )?;
    #[derive(Serialize)]
    struct EffectivePolicy<'a> {
        declared: &'a SandboxSpec,
        operation_roots: Vec<(&'a str, &'a str, &'a str)>,
        runtime_roots: Vec<(&'a str, &'a str)>,
        command_identity: &'a str,
        command_byte_digest: &'a recursive_agent_contracts::ContentDigest,
        bash_trampoline_identity: &'a str,
        bash_trampoline_byte_digest: &'a recursive_agent_contracts::ContentDigest,
        launcher_identity: &'a str,
        launcher_byte_digest: &'a recursive_agent_contracts::ContentDigest,
        network_mechanism: &'a str,
        procfs_layout: ProcfsLayout,
        seccomp_policy_digest: Option<&'a str>,
        authorization_binding_digest: &'a recursive_agent_contracts::ContentDigest,
        setup_proof_digest: recursive_agent_contracts::ContentDigest,
        #[serde(skip_serializing_if = "Option::is_none")]
        resource_policy: Option<ForgeResourcePolicy>,
    }
    let read_root_material = prepared
        .read_roots
        .iter()
        .map(|root| {
            Ok((
                path_to_string(&root.destination)?,
                root.identity.as_str(),
                "read",
            ))
        })
        .collect::<Result<Vec<_>, SandboxError>>()?;
    let write_root_material = prepared
        .write_roots
        .iter()
        .map(|root| {
            Ok((
                path_to_string(&root.destination)?,
                root.identity.as_str(),
                "write",
            ))
        })
        .collect::<Result<Vec<_>, SandboxError>>()?;
    let runtime_root_material = prepared
        .runtime_roots
        .iter()
        .map(|root| Ok((path_to_string(&root.destination)?, root.identity.as_str())))
        .collect::<Result<Vec<_>, SandboxError>>()?;
    let command_authority = executable_authority(&prepared.command)?;
    let bash_authority = executable_authority(&init)?;
    let launcher_authority = executable_authority(&bwrap)?;
    prepared.policy_digest = recursive_agent_contracts::content_digest(&EffectivePolicy {
        declared: spec,
        operation_roots: read_root_material
            .iter()
            .chain(write_root_material.iter())
            .map(|(path, identity, mode)| (path.as_str(), *identity, *mode))
            .collect(),
        runtime_roots: runtime_root_material
            .iter()
            .map(|(path, identity)| (path.as_str(), *identity))
            .collect(),
        command_identity: &prepared.command.identity,
        command_byte_digest: &command_authority.byte_digest,
        bash_trampoline_identity: &init.identity,
        bash_trampoline_byte_digest: &bash_authority.byte_digest,
        launcher_identity: &bwrap.identity,
        launcher_byte_digest: &launcher_authority.byte_digest,
        network_mechanism: procfs.network_mechanism(),
        procfs_layout: procfs,
        seccomp_policy_digest: seccomp.as_ref().map(|policy| policy.digest.as_str()),
        authorization_binding_digest: &authorization.binding_digest,
        setup_proof_digest: recursive_agent_contracts::ContentDigest::compute(nonce.as_bytes()),
        resource_policy: procfs
            .resource_scoped()
            .then_some(ForgeResourcePolicy::FIXED),
    })
    .map_err(|error| SandboxError::Io(error.to_string()))?
    .to_string();
    if Instant::now() >= deadline {
        return Err(SandboxError::SetupFailed {
            enforcement: Box::new(failed_record(
                &prepared,
                launcher,
                Some(version),
                argv,
                SandboxFailureReason::LauncherTimedOut,
                EnforcementOutcome::Failed,
            )),
        });
    }
    for source in prepared
        .runtime_roots
        .iter()
        .chain(prepared.read_roots.iter())
        .chain(prepared.write_roots.iter())
        .chain(std::iter::once(&prepared.command))
        .chain(std::iter::once(&init))
        .chain(std::iter::once(&bwrap))
    {
        validate_source_still_named(source).map_err(|_| SandboxError::SetupFailed {
            enforcement: Box::new(failed_record(
                &prepared,
                launcher,
                Some(version.clone()),
                argv.clone(),
                SandboxFailureReason::DescriptorTransferFailed,
                EnforcementOutcome::Failed,
            )),
        })?;
    }
    let mut preserved = prepared
        .runtime_roots
        .iter()
        .chain(prepared.read_roots.iter())
        .chain(prepared.write_roots.iter())
        .map(|source| &source.file)
        .collect::<Vec<_>>();
    preserved.push(&prepared.command.file);
    preserved.push(&init.file);
    if let Some(policy) = &seccomp {
        preserved.push(&policy.file);
    }
    let mut scope = match (&scope_launcher, procfs.resource_scoped()) {
        (Some(_), true) => Some(ForgeScope::prepare(&nonce).map_err(|error| {
            let _ = error;
            SandboxError::SetupFailed {
                enforcement: Box::new(failed_record(
                    &prepared,
                    launcher,
                    Some(version.clone()),
                    argv.clone(),
                    SandboxFailureReason::ResourceScopeUnavailable,
                    EnforcementOutcome::Unavailable,
                )),
            }
        })?),
        _ => None,
    };
    let spawned = match (scope.as_mut(), scope_launcher.as_ref()) {
        (Some(forge_scope), Some(scope_source)) => {
            let report_write = forge_scope
                .report_write
                .take()
                .ok_or_else(|| SandboxError::Io("scope report pipe already consumed".into()))?;
            let mut keep = preserved.clone();
            keep.push(&bwrap.file);
            keep.push(&report_write);
            let scope_argv =
                forge_scope.argv(&init, &bwrap, scope_source, &report_write, &nonce, &argv);
            let env = [format!("XDG_RUNTIME_DIR={}", forge_scope.runtime_dir)];
            let result = spawn_bash_trampoline(&init, scope_source, &keep, &scope_argv, &env);
            drop(keep);
            drop(report_write);
            result
        }
        _ => spawn_bash_trampoline(&init, &bwrap, &preserved, &argv, &[]),
    };
    let child = spawned.map_err(|_| SandboxError::SetupFailed {
        enforcement: Box::new(failed_record(
            &prepared,
            launcher,
            Some(version.clone()),
            argv.clone(),
            SandboxFailureReason::LauncherSetupFailed,
            EnforcementOutcome::Failed,
        )),
    })?;
    #[cfg(test)]
    run_post_spawn_test_hook(&context);
    let output_limit = usize::try_from(spec.max_output_bytes)
        .map_err(|_| SandboxError::InvalidOutputLimit(spec.max_output_bytes))?
        .min(OUTPUT_LIMIT_BYTES);
    let stderr_limit = output_limit
        .checked_add(nonce.len() + 1)
        .ok_or(SandboxError::InvalidOutputLimit(spec.max_output_bytes))?;
    context
        .validate_parent()
        .map_err(|_| SandboxError::SetupFailed {
            enforcement: Box::new(failed_record(
                &prepared,
                launcher,
                Some(version.clone()),
                argv.clone(),
                SandboxFailureReason::AuthorizationExpired,
                EnforcementOutcome::Failed,
            )),
        })?;
    let supervised = supervise(child, deadline, output_limit, stderr_limit, Some(&context));
    // The scope is the kill domain: whatever happened, prove it empty before
    // any outcome is reported.
    let scope_evidence = scope
        .as_ref()
        .map(|forge_scope| forge_scope.finalize(&nonce));
    let mut output = match supervised {
        Ok(output) => output,
        Err(_) => {
            let mut record = failed_record(
                &prepared,
                launcher,
                Some(version),
                argv,
                SandboxFailureReason::LauncherTimedOut,
                EnforcementOutcome::Failed,
            );
            record.resource_scope = scope_evidence;
            return Err(SandboxError::SetupFailed {
                enforcement: Box::new(record),
            });
        }
    };
    if !consume_setup_proof(&mut output.stderr.bytes, &nonce) {
        let mut record = failed_record(
            &prepared,
            launcher,
            Some(version),
            argv,
            if output.timed_out {
                SandboxFailureReason::LauncherTimedOut
            } else if scope_evidence
                .as_ref()
                .is_some_and(|evidence| !evidence.limits_verified)
            {
                // The in-scope reporter refuses before bwrap whenever its
                // readback differs from the expected values the parent just
                // compared against, so the payload never started.
                SandboxFailureReason::ResourceScopeUnverified
            } else {
                SandboxFailureReason::LauncherSetupFailed
            },
            EnforcementOutcome::Failed,
        );
        record.resource_scope = scope_evidence;
        return Err(SandboxError::SetupFailed {
            enforcement: Box::new(record),
        });
    }
    // A resource-scoped launch is Enforced only when the limits were read back
    // exactly and the scope was proven empty afterwards.
    let scope_confirmed = scope_evidence.as_ref().map_or(true, |evidence| {
        evidence.limits_verified && evidence.emptiness_proven
    });
    enforce_retained_limit(&mut output.stderr, output_limit);
    let enforcement = EnforcementRecord {
        mechanism: SandboxMechanism::Bubblewrap,
        outcome: if scope_confirmed {
            EnforcementOutcome::Enforced
        } else {
            EnforcementOutcome::Failed
        },
        policy_digest: prepared.policy_digest,
        launcher_path: DEFAULT_LAUNCHER.into(),
        launcher_version: Some(version),
        bash_trampoline_path: Some(BASH_TRAMPOLINE.into()),
        launcher_argv: argv,
        private_pid_namespace: true,
        parent_death_control: true,
        network_isolated: seccomp.is_some(),
        network_mechanism: Some(procfs.network_mechanism().into()),
        seccomp_policy_digest: seccomp.as_ref().map(|policy| policy.digest.clone()),
        denied_network_syscalls: seccomp
            .as_ref()
            .map_or_else(Vec::new, |policy| policy.denied_syscalls.clone()),
        effective_operation_roots: prepared
            .read_roots
            .iter()
            .map(|root| OperationRootEvidence {
                path: root.destination.display().to_string(),
                descriptor_identity: root.identity.clone(),
                access_mode: "read".into(),
            })
            .chain(
                prepared
                    .write_roots
                    .iter()
                    .map(|root| OperationRootEvidence {
                        path: root.destination.display().to_string(),
                        descriptor_identity: root.identity.clone(),
                        access_mode: "write".into(),
                    }),
            )
            .collect(),
        effective_runtime_read_roots: prepared
            .runtime_roots
            .iter()
            .map(|root| root.destination.display().to_string())
            .collect(),
        trusted_executables: [&bwrap, &init, &prepared.command]
            .into_iter()
            .chain(scope_launcher.as_ref())
            .filter_map(|source| source.executable_authority.clone())
            .collect(),
        authorization: Some(authorization),
        setup_proof_digest: Some(
            recursive_agent_contracts::ContentDigest::compute(nonce.as_bytes()).to_string(),
        ),
        setup_proof_verified: true,
        reason_code: (!scope_confirmed).then_some(SandboxFailureReason::ResourceScopeUnverified),
        resource_scope: scope_evidence,
    };
    let wall_time_ms = u64::try_from(start.elapsed().as_millis())
        .map_err(|_| SandboxError::Wait("wall-time observation overflow".into()))?;
    Ok(SandboxResult {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr.bytes).into_owned(),
        stdout_truncated: output.stdout.dropped > 0,
        stderr_truncated: output.stderr.dropped > 0,
        stdout_dropped_bytes: output.stdout.dropped,
        stderr_dropped_bytes: output.stderr.dropped,
        timed_out: output.timed_out,
        authority_terminated: output.authority_terminated,
        wall_time_ms,
        enforcement,
    })
}

#[cfg(target_os = "linux")]
// This minimum is a measured fail-closed policy, not a generic Bubblewrap
// feature check: 0.9.0-1ubuntu0.3 produced attacker bytes in the pinned-FD
// race differential, while 0.13.1 was the tested positive launcher. Do not
// lower this floor without rerunning the exact source-bound differential.
const MINIMUM_SUPPORTED_BUBBLEWRAP_VERSION: (u32, u32, u32) = (0, 13, 1);

#[cfg(target_os = "linux")]
fn bubblewrap_version_meets_minimum(observed: &str) -> bool {
    let mut fields = observed.split_whitespace();
    if fields.next() != Some("bubblewrap") {
        return false;
    }
    let Some(version) = fields.next() else {
        return false;
    };
    if fields.next().is_some() {
        return false;
    }
    let mut components = version.split('.');
    let Some(major) = components.next().and_then(parse_version_component) else {
        return false;
    };
    let Some(minor) = components.next().and_then(parse_version_component) else {
        return false;
    };
    let Some(patch) = components.next().and_then(parse_version_component) else {
        return false;
    };
    if components.next().is_some() {
        return false;
    }
    (major, minor, patch) >= MINIMUM_SUPPORTED_BUBBLEWRAP_VERSION
}

#[cfg(target_os = "linux")]
fn parse_version_component(component: &str) -> Option<u32> {
    if component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    component.parse().ok()
}

#[cfg(target_os = "linux")]
fn probe_version(
    bash: &PinnedSource,
    launcher: &PinnedSource,
    deadline: Instant,
) -> Result<String, SandboxFailureReason> {
    #[cfg(test)]
    if let Some(version) = take_bwrap_version_test_override() {
        return Ok(version);
    }
    let child = spawn_bash_trampoline(bash, launcher, &[], &["--version".into()], &[])
        .map_err(|_| SandboxFailureReason::DescriptorTransferFailed)?;
    let output = supervise(
        child,
        deadline,
        VERSION_OUTPUT_LIMIT,
        VERSION_OUTPUT_LIMIT,
        None,
    )
    .map_err(|_| SandboxFailureReason::LauncherProbeFailed)?;
    if output.timed_out {
        return Err(SandboxFailureReason::LauncherTimedOut);
    }
    if !output.status.success() {
        return Err(SandboxFailureReason::LauncherProbeFailed);
    }
    let version = String::from_utf8_lossy(&output.stdout.bytes)
        .trim()
        .to_string();
    if version.is_empty() || version.chars().any(char::is_control) {
        return Err(SandboxFailureReason::LauncherProbeFailed);
    }
    Ok(version)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct SeccompPolicy {
    file: File,
    digest: String,
    denied_syscalls: Vec<String>,
}

#[cfg(target_os = "linux")]
fn build_network_seccomp() -> Result<SeccompPolicy, SandboxError> {
    use libseccomp::{ScmpAction, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall};

    let mut filter = ScmpFilterContext::new(ScmpAction::Allow)
        .map_err(|error| SandboxError::Io(format!("seccomp context: {error}")))?;
    let mut denied_syscalls = Vec::new();
    for name in NETWORK_SYSCALLS {
        if let Ok(syscall) = ScmpSyscall::from_name(name) {
            let action = ScmpAction::Errno(nix::libc::EPERM);
            let exception = NARROW_NETWORK_EXCEPTIONS
                .iter()
                .find(|(exception, _, _)| exception == name);
            let added = match exception {
                Some((_, index, value)) => filter.add_rule_conditional(
                    action,
                    syscall,
                    &[ScmpArgCompare::new(*index, ScmpCompareOp::NotEqual, *value)],
                ),
                None => filter.add_rule(action, syscall),
            };
            added.map_err(|error| SandboxError::Io(format!("seccomp rule: {error}")))?;
            // Evidence lists only unconditional denials. The two conditional
            // rules are described by NETWORK_MECHANISM and the BPF digest.
            if exception.is_none() {
                denied_syscalls.push((*name).to_string());
            }
        }
    }
    for required in NETWORK_SYSCALLS {
        let conditional = NARROW_NETWORK_EXCEPTIONS
            .iter()
            .any(|(exception, _, _)| exception == required);
        if ScmpSyscall::from_name(required).is_ok()
            && !conditional
            && !denied_syscalls.iter().any(|name| name == required)
        {
            return Err(SandboxError::Io(format!(
                "required native network syscall missing from filter: {required}"
            )));
        }
    }
    let mut file = tempfile::tempfile().map_err(|error| SandboxError::Io(error.to_string()))?;
    filter
        .export_bpf(&file)
        .map_err(|error| SandboxError::Io(format!("seccomp export: {error}")))?;
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    let digest = recursive_agent_contracts::ContentDigest::compute(&bytes).to_string();
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    Ok(SeccompPolicy {
        file,
        digest,
        denied_syscalls,
    })
}

#[cfg(target_os = "linux")]
fn pin_trusted_executable(path: &Path, role: &str) -> Result<PinnedSource, SandboxError> {
    pin_source(path, Some(role))
}

fn executable_authority(source: &PinnedSource) -> Result<&ExecutableAuthorityV1, SandboxError> {
    source.executable_authority.as_ref().ok_or_else(|| {
        SandboxError::AuthorizationDenied("executable byte authority is unavailable".into())
    })
}

#[cfg(target_os = "linux")]
fn validate_source_still_named(source: &PinnedSource) -> Result<(), SandboxError> {
    let role = source
        .executable_authority
        .as_ref()
        .map(|authority| authority.role.as_str());
    let reopened = pin_source(&source.destination, role)?;
    if reopened.identity != source.identity
        || reopened.executable_authority != source.executable_authority
    {
        return Err(SandboxError::InvalidPath(
            source.destination.display().to_string(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn spawn_bash_trampoline(
    bash: &PinnedSource,
    launcher: &PinnedSource,
    preserved: &[&File],
    argv: &[String],
    extra_env: &[String],
) -> Result<ChildGuard, SandboxError> {
    use nix::fcntl::OFlag;
    use nix::spawn::{self, PosixSpawnAttr, PosixSpawnFileActions};

    let (stdout_read, stdout_write) = nix::unistd::pipe2(OFlag::O_CLOEXEC)
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    let (stderr_read, stderr_write) = nix::unistd::pipe2(OFlag::O_CLOEXEC)
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    let null = rustix::fs::open(
        "/dev/null",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| SandboxError::Io(error.to_string()))?;
    let mut actions =
        PosixSpawnFileActions::init().map_err(|error| SandboxError::Io(error.to_string()))?;
    actions
        .add_dup2(null.as_raw_fd(), 0)
        .and_then(|()| actions.add_dup2(stdout_write.as_raw_fd(), 1))
        .and_then(|()| actions.add_dup2(stderr_write.as_raw_fd(), 2))
        .map_err(|error| SandboxError::Io(error.to_string()))?;

    let mut transferred = preserved
        .iter()
        .map(|file| file.as_raw_fd())
        .chain([bash.file.as_raw_fd(), launcher.file.as_raw_fd()])
        .collect::<Vec<_>>();
    transferred.sort_unstable();
    transferred.dedup();
    if transferred.iter().any(|fd| *fd <= 2) {
        return Err(SandboxError::Io(
            "authority descriptor collides with standard streams".into(),
        ));
    }
    for fd in &transferred {
        actions
            .add_dup2(*fd, *fd)
            .map_err(|error| SandboxError::Io(error.to_string()))?;
    }

    let mut keep = preserved
        .iter()
        .map(|file| file.as_raw_fd())
        .chain(std::iter::once(launcher.file.as_raw_fd()))
        .collect::<Vec<_>>();
    keep.sort_unstable();
    keep.dedup();
    let preserved_literal = keep
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut raw_args = vec![
        "recursive-agent-trampoline".to_owned(),
        "--noprofile".to_owned(),
        "--norc".to_owned(),
        "-c".to_owned(),
        FD_HYGIENE_SCRIPT.to_owned(),
        "--".to_owned(),
        preserved_literal,
        launcher.file.as_raw_fd().to_string(),
    ];
    raw_args.extend(argv.iter().cloned());
    let args = raw_args
        .iter()
        .map(|value| CString::new(value.as_str()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| SandboxError::Io("launcher argument contains NUL".into()))?;
    let env = ["PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"]
        .into_iter()
        .map(str::to_owned)
        .chain(extra_env.iter().cloned())
        .map(CString::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| SandboxError::Io("fixed launcher environment contains NUL".into()))?;
    let path = CString::new(format!("/proc/self/fd/{}", bash.file.as_raw_fd()))
        .map_err(|_| SandboxError::Io("launcher path contains NUL".into()))?;
    let mut attributes =
        PosixSpawnAttr::init().map_err(|error| SandboxError::Io(error.to_string()))?;
    // Make the child a process-group leader so cancellation can reach the
    // whole launcher tree (bubblewrap + bash trampoline + command) with a
    // single killpg, rather than only the direct child PID.
    attributes
        .set_pgroup(nix::unistd::Pid::from_raw(0))
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    let pid = spawn::posix_spawn(path.as_c_str(), &actions, &attributes, &args, &env)
        .map_err(|error| SandboxError::Io(error.to_string()))?;
    drop(stdout_write);
    drop(stderr_write);
    Ok(ChildGuard::new(SpawnedChild::from_posix(
        pid,
        File::from(stdout_read),
        File::from(stderr_read),
    )))
}

fn setup_nonce() -> Result<String, SandboxError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| SandboxError::Io(error.to_string()))?;
    Ok(format!("recursive-agent-setup-v2:{}", hex::encode(bytes)))
}

fn consume_setup_proof(bytes: &mut Vec<u8>, nonce: &str) -> bool {
    let proof = format!("{nonce}\n");
    if !bytes.starts_with(proof.as_bytes()) {
        return false;
    }
    bytes.drain(..proof.len());
    true
}

/// Refuse any argv whose namespace and procfs shape disagrees with the
/// authority-derived layout. Only the option list before the first `--` is
/// considered, and it is parsed as (flag, operands) so an operand that happens
/// to spell a flag cannot satisfy or defeat the check.
fn require_pid_namespace_for_procfs(
    argv: &[String],
    procfs: ProcfsLayout,
) -> Result<(), SandboxError> {
    let refuse = |why: &str| Err(SandboxError::Io(format!("sandbox layout refused: {why}")));
    // Operand counts for every flag `build_argv` can emit before `--`.
    fn operands(flag: &str) -> Option<usize> {
        Some(match flag {
            "--unshare-all" | "--share-net" | "--die-with-parent" | "--new-session"
            | "--clearenv" => 0,
            "--tmpfs" | "--dir" | "--dev" | "--proc" | "--seccomp" | "--size" => 1,
            "--setenv" | "--symlink" | "--ro-bind-fd" | "--bind-fd" => 2,
            _ => return None,
        })
    }
    let mut index = 0;
    let mut first = None;
    let (mut unshare_all, mut share_net) = (false, false);
    let mut proc_mounts = Vec::new();
    let mut proc_dirs = 0;
    while index < argv.len() && argv[index] != "--" {
        let flag = argv[index].as_str();
        let Some(count) = operands(flag) else {
            return refuse(&format!("unknown launcher option {flag}"));
        };
        let args = argv
            .get(index + 1..index + 1 + count)
            .ok_or_else(|| SandboxError::Io("sandbox layout refused: truncated option".into()))?;
        first.get_or_insert(flag);
        match flag {
            "--unshare-all" => unshare_all = true,
            "--share-net" => share_net = true,
            "--proc" => proc_mounts.push(args[0].as_str()),
            "--dir" if args[0] == "/proc" => proc_dirs += 1,
            _ => {}
        }
        // No other option may mount onto /proc or beneath it.
        let target = match count {
            1 if !matches!(flag, "--seccomp" | "--size") => Some(args[0].as_str()),
            2 if flag != "--setenv" => Some(args[1].as_str()),
            _ => None,
        };
        if let Some(target) = target {
            let under_proc = target == "/proc" || target.starts_with("/proc/");
            if under_proc && !matches!(flag, "--proc" | "--dir") {
                return refuse(&format!("{flag} targets {target}"));
            }
        }
        index += 1 + count;
    }
    if index == argv.len() {
        return refuse("missing payload separator");
    }
    if first != Some("--unshare-all") || !unshare_all {
        return refuse("namespaces must start with --unshare-all");
    }
    match procfs {
        ProcfsLayout::EmptyDirV1 => {
            if !proc_mounts.is_empty() || proc_dirs != 1 || !share_net {
                return refuse("empty-dir layout requires exactly --dir /proc and --share-net");
            }
        }
        ProcfsLayout::PrivatePidNetNamespaceV2 => {
            if proc_mounts != ["/proc"] || proc_dirs != 0 {
                return refuse("Forge layout requires exactly --proc /proc");
            }
            if share_net {
                return refuse("private procfs requires a private network namespace");
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_argv(
    spec: &SandboxSpec,
    prepared: &PreparedSpec,
    init: &PinnedSource,
    seccomp: Option<&SeccompPolicy>,
    nonce: &str,
    procfs: ProcfsLayout,
    // Launcher descriptors that are open in the payload's init (bwrap does
    // not close inherited fds) and must be closed before the command execs.
    close_fds: &[i32],
) -> Result<Vec<String>, SandboxError> {
    let proc_flag = match procfs {
        ProcfsLayout::EmptyDirV1 => "--dir",
        ProcfsLayout::PrivatePidNetNamespaceV2 => "--proc",
    };
    let mut argv: Vec<String> = vec!["--unshare-all".into()];
    if procfs == ProcfsLayout::EmptyDirV1 {
        argv.push("--share-net".into());
    }
    argv.extend([
        "--die-with-parent".into(),
        "--new-session".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/bin".into(),
        "--tmpfs".into(),
        "/".into(),
        proc_flag.into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
    ]);
    if procfs.resource_scoped() {
        argv.extend(["--size".into(), FORGE_TMP_BYTES.to_string()]);
    }
    argv.extend([
        "--tmpfs".into(),
        "/tmp".into(),
        "--symlink".into(),
        "usr/bin".into(),
        "/bin".into(),
        "--symlink".into(),
        "usr/lib".into(),
        "/lib".into(),
        "--symlink".into(),
        "usr/lib64".into(),
        "/lib64".into(),
    ]);
    let mut parents = BTreeSet::new();
    for source in prepared
        .read_roots
        .iter()
        .chain(prepared.write_roots.iter())
        .chain(prepared.runtime_roots.iter())
        .chain(std::iter::once(&prepared.command))
        .chain(std::iter::once(init))
    {
        collect_mount_parents(&source.destination, &mut parents);
    }
    for parent in parents {
        if !matches!(
            parent.as_str(),
            "/" | "/usr" | "/bin" | "/lib" | "/lib64" | "/tmp" | "/proc" | "/dev" | "/etc"
        ) {
            argv.extend(["--dir".into(), parent]);
        }
    }
    for source in &prepared.runtime_roots {
        argv.extend([
            "--ro-bind-fd".into(),
            source.file.as_raw_fd().to_string(),
            path_to_string(&source.destination)?,
        ]);
    }
    for source in &prepared.read_roots {
        argv.extend([
            "--ro-bind-fd".into(),
            source.file.as_raw_fd().to_string(),
            path_to_string(&source.destination)?,
        ]);
    }
    for source in &prepared.write_roots {
        argv.extend([
            "--bind-fd".into(),
            source.file.as_raw_fd().to_string(),
            path_to_string(&source.destination)?,
        ]);
    }
    for source in [&prepared.command, init] {
        argv.extend([
            "--ro-bind-fd".into(),
            source.file.as_raw_fd().to_string(),
            path_to_string(&source.destination)?,
        ]);
    }
    if let Some(policy) = seccomp {
        argv.extend(["--seccomp".into(), policy.file.as_raw_fd().to_string()]);
    }
    argv.push("--".into());
    argv.push(path_to_string(&init.destination)?);
    argv.push("-c".into());
    argv.push(sandbox_init_script(close_fds)?);
    argv.push("recursive-agent-sandbox-init".into());
    argv.push(nonce.into());
    argv.push(path_to_string(&prepared.command.destination)?);
    argv.extend(spec.args.clone());
    // Checked on the complete argv: a procfs instance outside private PID and
    // network namespaces exposes host processes or host sockets and routes.
    require_pid_namespace_for_procfs(&argv, procfs)?;
    Ok(argv)
}

/// Fixed resource policy of the Forge layout, bound into the effective policy
/// digest. Never derived from the request, the enrollment or the environment.
#[derive(Debug, Clone, Copy, Serialize)]
struct ForgeResourcePolicy {
    mechanism: &'static str,
    memory_max_bytes: u64,
    memory_swap_max_bytes: u64,
    pids_max: u64,
    cpu_quota_percent: u64,
    scratch_tmpfs_bytes: u64,
}

impl ForgeResourcePolicy {
    const FIXED: Self = Self {
        mechanism: RESOURCE_MECHANISM,
        memory_max_bytes: FORGE_MEMORY_MAX_BYTES,
        memory_swap_max_bytes: 0,
        pids_max: FORGE_PIDS_MAX,
        cpu_quota_percent: FORGE_CPU_QUOTA_PERCENT,
        scratch_tmpfs_bytes: FORGE_TMP_BYTES,
    };

    fn cpu_max(self) -> String {
        format!("{} 100000", self.cpu_quota_percent * 1000)
    }
}

#[cfg(test)]
thread_local! {
    static FORGE_RUNTIME_DIR_OVERRIDE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static FORGE_EXPECTED_PIDS_OVERRIDE: std::cell::RefCell<Option<u64>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only: make the runner expect a pids.max the scope will not carry, so
/// the in-scope reporter must refuse before bwrap is executed.
#[cfg(test)]
pub(crate) fn override_forge_expected_pids_for_test(pids: Option<u64>) {
    FORGE_EXPECTED_PIDS_OVERRIDE.with(|slot| {
        slot.replace(pids);
    });
}

#[cfg(test)]
pub(crate) fn override_forge_runtime_dir_for_test(dir: Option<String>) {
    FORGE_RUNTIME_DIR_OVERRIDE.with(|slot| {
        slot.replace(dir);
    });
}

/// Translate `uid` through a `/proc/<pid>/uid_map` table into the parent
/// namespace. The table is kernel-authored; an unmapped uid yields `None`.
fn map_to_parent_uid(uid_map: &str, uid: u32) -> Option<u32> {
    uid_map.lines().find_map(|line| {
        let mut fields = line.split_whitespace().map(str::parse::<u32>);
        let (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(count)), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        let offset = uid.checked_sub(inside)?;
        (offset < count)
            .then(|| outside.checked_add(offset))
            .flatten()
    })
}

/// The uid that owns the user manager. Inside a user namespace the runner's
/// own uid is translated through the kernel's uid map; the environment is
/// never consulted. Unmapped or unreadable fails closed.
fn user_manager_uid() -> Result<u32, SandboxError> {
    let uid = rustix::process::getuid().as_raw();
    let table = std::fs::read_to_string("/proc/self/uid_map")
        .map_err(|_| SandboxError::ResourceScopeUnavailable("uid map unreadable".into()))?;
    map_to_parent_uid(&table, uid)
        .ok_or_else(|| SandboxError::ResourceScopeUnavailable("runner uid is unmapped".into()))
}

/// The user manager's runtime directory, derived from the kernel uid map only
/// (never from the inherited environment).
fn forge_runtime_dir() -> Result<String, SandboxError> {
    #[cfg(test)]
    if let Some(dir) = FORGE_RUNTIME_DIR_OVERRIDE.with(|slot| slot.borrow().clone()) {
        return Ok(dir);
    }
    Ok(format!("/run/user/{}", user_manager_uid()?))
}

/// Fail closed unless a private user manager is reachable for this uid.
/// The path is named by the parent-namespace uid, but ownership is compared in
/// this namespace's view: `stat` reports owners translated through the same
/// uid map, so the raw `getuid()` is the matching value here.
fn check_user_manager(runtime_dir: &str) -> Result<(), SandboxError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let uid = rustix::process::getuid().as_raw();
    let unavailable = |why: &str| SandboxError::ResourceScopeUnavailable(why.into());
    let dir = std::fs::symlink_metadata(runtime_dir)
        .map_err(|_| unavailable("user runtime directory is missing"))?;
    if !dir.is_dir() || dir.uid() != uid || dir.permissions().mode() & 0o077 != 0 {
        return Err(unavailable(
            "user runtime directory is not private to this uid",
        ));
    }
    let socket = std::fs::symlink_metadata(Path::new(runtime_dir).join("systemd/private"))
        .map_err(|_| unavailable("user manager socket is missing"))?;
    if !socket.file_type().is_socket() || socket.uid() != uid {
        return Err(unavailable("user manager socket is not owned by this uid"));
    }
    Ok(())
}

/// One runner-owned transient scope: unit name, its cgroup, and the private
/// report pipe the in-scope reporter writes to.
#[derive(Debug)]
struct ForgeScope {
    unit: String,
    cgroup_rel: String,
    cgroup_dir: PathBuf,
    runtime_dir: String,
    report_read: File,
    report_write: Option<File>,
}

impl ForgeScope {
    fn prepare(nonce: &str) -> Result<Self, SandboxError> {
        use nix::fcntl::OFlag;
        let runtime_dir = forge_runtime_dir()?;
        check_user_manager(&runtime_dir)?;
        let uid = user_manager_uid()?;
        let token = nonce.rsplit(':').next().unwrap_or_default();
        if token.len() < 24 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SandboxError::Io("setup nonce is not a hex token".into()));
        }
        let unit = format!("ra-forge-{}", &token[..24]);
        let cgroup_rel =
            format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}.scope");
        let cgroup_dir = PathBuf::from(format!("/sys/fs/cgroup{cgroup_rel}"));
        if cgroup_dir.exists() {
            return Err(SandboxError::ResourceScopeUnavailable(
                "scope unit name is already in use".into(),
            ));
        }
        let (read, write) = nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)
            .map_err(|error| SandboxError::Io(error.to_string()))?;
        Ok(Self {
            unit,
            cgroup_rel,
            cgroup_dir,
            runtime_dir,
            report_read: File::from(read),
            report_write: Some(File::from(write)),
        })
    }

    fn argv(
        &self,
        init: &PinnedSource,
        bwrap: &PinnedSource,
        scope_launcher: &PinnedSource,
        report_write: &File,
        nonce: &str,
        bwrap_argv: &[String],
    ) -> Vec<String> {
        let policy = ForgeResourcePolicy::FIXED;
        let mut argv: Vec<String> = vec![
            "--user".into(),
            "--scope".into(),
            "--quiet".into(),
            "--collect".into(),
            format!("--unit={}", self.unit),
            "--slice=app.slice".into(),
            "-p".into(),
            format!("MemoryMax={}", policy.memory_max_bytes),
            "-p".into(),
            "MemorySwapMax=0".into(),
            "-p".into(),
            format!("TasksMax={}", policy.pids_max),
            "-p".into(),
            format!("CPUQuota={}%", policy.cpu_quota_percent),
            "-p".into(),
            "OOMPolicy=continue".into(),
            "--".into(),
            format!("/proc/self/fd/{}", init.file.as_raw_fd()),
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            SCOPE_INIT_SCRIPT.into(),
            "recursive-agent-scope-init".into(),
            nonce.into(),
            report_write.as_raw_fd().to_string(),
            bwrap.file.as_raw_fd().to_string(),
            scope_launcher.file.as_raw_fd().to_string(),
        ];
        argv.extend(self.expected_report());
        argv.extend(bwrap_argv.iter().cloned());
        argv
    }

    /// The exact readback the scope must report before bwrap may run: its own
    /// cgroup path, then memory.max, memory.swap.max, pids.max and cpu.max.
    /// One source for both the in-scope refusal and the parent's verification.
    fn expected_report(&self) -> [String; 5] {
        let policy = ForgeResourcePolicy::FIXED;
        #[cfg(test)]
        let pids_max = FORGE_EXPECTED_PIDS_OVERRIDE
            .with(|slot| *slot.borrow())
            .unwrap_or(policy.pids_max);
        #[cfg(not(test))]
        let pids_max = policy.pids_max;
        [
            self.cgroup_rel.clone(),
            policy.memory_max_bytes.to_string(),
            policy.memory_swap_max_bytes.to_string(),
            pids_max.to_string(),
            policy.cpu_max(),
        ]
    }

    /// Read the report, verify the limits the scope actually carries, and prove
    /// the scope empty (killing it through `cgroup.kill` if anything remains).
    fn finalize(&self, nonce: &str) -> ResourceScopeEvidenceV1 {
        let policy = ForgeResourcePolicy::FIXED;
        let report = read_scope_report(&self.report_read);
        let field = |kind: &str| -> Option<Vec<String>> {
            let prefix = format!("{nonce} {kind}|");
            report
                .lines()
                .find_map(|line| line.strip_prefix(prefix.as_str()))
                .map(|rest| rest.split('|').map(str::to_owned).collect())
        };
        let expected = self.expected_report();
        let limits_verified =
            field("pre").is_some_and(|pre| pre.len() == 5 && pre[..] == expected[..]);
        let post = field("post").filter(|post| post.len() == 4);
        let number = |index: usize| {
            post.as_ref()
                .and_then(|values| values[index].trim().parse::<u64>().ok())
        };
        ResourceScopeEvidenceV1 {
            mechanism: RESOURCE_MECHANISM.into(),
            unit: self.unit.clone(),
            cgroup_path: self.cgroup_rel.clone(),
            memory_max_bytes: policy.memory_max_bytes,
            memory_swap_max_bytes: policy.memory_swap_max_bytes,
            pids_max: policy.pids_max,
            cpu_max: policy.cpu_max(),
            scratch_tmpfs_bytes: policy.scratch_tmpfs_bytes,
            limits_verified,
            oom_kills: number(1),
            memory_peak_bytes: number(2),
            pids_peak: number(3),
            emptiness_proven: prove_scope_empty(&self.cgroup_dir),
        }
    }
}

fn read_scope_report(file: &File) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    let mut reader = file;
    while bytes.len() < 4096 {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// True once the scope's cgroup holds no process or is gone. Anything still
/// inside is killed through the user-writable `cgroup.kill`.
fn prove_scope_empty(cgroup_dir: &Path) -> bool {
    let deadline = Instant::now() + SCOPE_EMPTY_DEADLINE;
    let mut killed = false;
    loop {
        match std::fs::read_to_string(cgroup_dir.join("cgroup.procs")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
            Ok(procs) if procs.trim().is_empty() => return true,
            Ok(_) if !killed => {
                killed = std::fs::write(cgroup_dir.join("cgroup.kill"), b"1").is_ok();
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// In-sandbox init: print the setup nonce, then exec the command with every
/// named launcher descriptor closed. Descriptor numbers are integers rendered
/// by the runner, so nothing caller-supplied reaches the script text.
fn sandbox_init_script(close_fds: &[i32]) -> Result<String, SandboxError> {
    let mut closes = String::new();
    for fd in close_fds {
        if *fd <= 2 {
            return Err(SandboxError::Io(
                "launcher descriptor collides with standard streams".into(),
            ));
        }
        closes.push_str(&format!(" {fd}<&-"));
    }
    Ok(format!(
        "printf '%s\\n' \"$1\" >&2; shift; exec \"$@\"{closes}"
    ))
}

#[cfg(target_os = "linux")]
fn collect_mount_parents(path: &Path, output: &mut BTreeSet<String>) {
    let mut current = path.parent();
    while let Some(parent) = current {
        output.insert(parent.display().to_string());
        current = parent.parent();
    }
}

fn path_to_string(path: &Path) -> Result<String, SandboxError> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| SandboxError::InvalidPath("non-utf8 path".into()))
}

fn failed_record(
    prepared: &PreparedSpec,
    launcher: &Path,
    version: Option<String>,
    argv: Vec<String>,
    reason: SandboxFailureReason,
    outcome: EnforcementOutcome,
) -> EnforcementRecord {
    EnforcementRecord {
        mechanism: SandboxMechanism::Bubblewrap,
        outcome,
        policy_digest: prepared.policy_digest.clone(),
        launcher_path: launcher.display().to_string(),
        launcher_version: version,
        bash_trampoline_path: None,
        launcher_argv: argv,
        private_pid_namespace: false,
        parent_death_control: false,
        network_isolated: false,
        network_mechanism: prepared
            .procfs_layout
            .map(|layout| layout.network_mechanism().to_owned()),
        seccomp_policy_digest: None,
        denied_network_syscalls: Vec::new(),
        effective_operation_roots: prepared
            .read_roots
            .iter()
            .map(|root| OperationRootEvidence {
                path: root.destination.display().to_string(),
                descriptor_identity: root.identity.clone(),
                access_mode: "read".into(),
            })
            .chain(
                prepared
                    .write_roots
                    .iter()
                    .map(|root| OperationRootEvidence {
                        path: root.destination.display().to_string(),
                        descriptor_identity: root.identity.clone(),
                        access_mode: "write".into(),
                    }),
            )
            .collect(),
        effective_runtime_read_roots: prepared
            .runtime_roots
            .iter()
            .map(|root| root.destination.display().to_string())
            .collect(),
        trusted_executables: Vec::new(),
        authorization: None,
        setup_proof_digest: None,
        setup_proof_verified: false,
        resource_scope: None,
        reason_code: Some(reason),
    }
}

fn supervise(
    mut child: ChildGuard,
    deadline: Instant,
    stdout_limit: usize,
    stderr_limit: usize,
    context: Option<&DispatchToken>,
) -> Result<ChildOutput, SandboxError> {
    let stdout = child
        .child_mut()?
        .stdout
        .take()
        .ok_or_else(|| SandboxError::Io("stdout pipe unavailable".into()))?;
    let stderr = child
        .child_mut()?
        .stderr
        .take()
        .ok_or_else(|| SandboxError::Io("stderr pipe unavailable".into()))?;
    let (stdout_sender, stdout_receiver) = mpsc::sync_channel(1);
    let (stderr_sender, stderr_receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = stdout_sender.send(read_bounded(stdout, stdout_limit));
    });
    std::thread::spawn(move || {
        let _ = stderr_sender.send(read_bounded(stderr, stderr_limit));
    });
    let mut timed_out = false;
    let mut authority_terminated = false;
    let status = loop {
        if context.is_some_and(|token| token.validate_parent().is_err()) {
            authority_terminated = true;
            match child.child_mut()?.kill() {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
                Err(error) => return Err(SandboxError::Wait(error.to_string())),
            }
            break child
                .child_mut()?
                .wait()
                .map_err(|error| SandboxError::Wait(error.to_string()))?;
        }
        match child
            .child_mut()?
            .try_wait()
            .map_err(|error| SandboxError::Wait(error.to_string()))?
        {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                timed_out = true;
                match child.child_mut()?.kill() {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
                    Err(error) => return Err(SandboxError::Wait(error.to_string())),
                }
                break child
                    .child_mut()?
                    .wait()
                    .map_err(|error| SandboxError::Wait(error.to_string()))?;
            }
            None => std::thread::sleep(Duration::from_millis(2)),
        }
    };
    child.disarm();
    let reader_grace = Duration::from_millis(100);
    let stdout = receive_output(stdout_receiver, reader_grace, "stdout")?;
    let stderr = receive_output(stderr_receiver, reader_grace, "stderr")?;
    Ok(ChildOutput {
        status,
        stdout,
        stderr,
        timed_out,
        authority_terminated,
    })
}

fn enforce_retained_limit(output: &mut BoundedOutput, limit: usize) {
    if output.bytes.len() > limit {
        let excess = output.bytes.len() - limit;
        output.bytes.truncate(limit);
        output.dropped = output.dropped.saturating_add(excess as u64);
    }
}

fn receive_output(
    receiver: mpsc::Receiver<std::io::Result<BoundedOutput>>,
    timeout: Duration,
    stream: &str,
) -> Result<BoundedOutput, SandboxError> {
    match receiver.recv_timeout(timeout) {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(error)) => Err(SandboxError::Io(error.to_string())),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(SandboxError::Io(format!(
            "{stream} reader did not close after launcher teardown"
        ))),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(SandboxError::Io(format!("{stream} reader disconnected")))
        }
    }
}

fn read_bounded(mut reader: impl Read, limit: usize) -> std::io::Result<BoundedOutput> {
    let mut retained = Vec::with_capacity(limit);
    let mut dropped = 0_u64;
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let available = limit.saturating_sub(retained.len());
        let keep = available.min(read);
        retained.extend_from_slice(&buffer[..keep]);
        dropped = dropped.saturating_add((read - keep) as u64);
    }
    Ok(BoundedOutput {
        bytes: retained,
        dropped,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use ed25519_dalek::Signer;
    use recursive_agent_contracts::ContentDigest;
    use recursive_agent_policy::{
        ForgeApprovalMethodV1, ForgeApprovalRequestV1, ForgeApprovalVerifierV1,
        ForgeApprovalWitnessV1, PermitBudgetV1, FORGE_APPROVAL_REQUEST_SCHEMA_V1,
    };
    use std::os::unix::fs::PermissionsExt;

    type ForgeDispatchFixture = (DispatchToken, ToolCallSpecV1, Vec<String>, Vec<String>);

    fn forge_dispatch_fixture(
        root: &Path,
    ) -> Result<ForgeDispatchFixture, Box<dyn std::error::Error>> {
        use recursive_agent_policy::DurablePermitStore;

        for name in ["toolchain", "stage", "scratch", "permits"] {
            std::fs::create_dir(root.join(name))?;
        }
        let enrollment = recursive_agent_policy::ForgeEnrollmentEffectV1 {
            toolchain_root: root.join("toolchain").display().to_string(),
            staged_input_root: root.join("stage").display().to_string(),
            scratch_root: root.join("scratch").display().to_string(),
        };
        let now = Utc::now();
        let digest = |value: &str| ContentDigest::compute(value.as_bytes());
        let request = ForgeApprovalRequestV1 {
            schema: FORGE_APPROVAL_REQUEST_SCHEMA_V1.into(),
            request_id: "dispatch-test-request".into(),
            mission_id: "dispatch-test-mission".into(),
            task_id: "dispatch-test-task".into(),
            source_snapshot_digest: digest("source"),
            policy_version: "policy-test".into(),
            policy_digest: digest("policy"),
            case_id: "case-test".into(),
            plan_id: "plan-test".into(),
            target_id: "target-test".into(),
            scope: "unit".into(),
            method: ForgeApprovalMethodV1::PairedPatch,
            promotion_class: "development".into(),
            candidate_digest: digest("candidate"),
            input_digest: digest("inputs"),
            artifact_digests: vec![digest("candidate")],
            intent_digest: digest("intent"),
            budget: PermitBudgetV1 {
                max_wall_time_ms: 30_000,
                max_output_bytes: 4096,
                max_artifact_bytes: 4096,
            },
            issued_at: now,
            not_before: now,
            expires_at: now + ChronoDuration::minutes(2),
        };
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        let key_id = "dispatch-test-key";
        let verifier = ForgeApprovalVerifierV1::from_public_key_bytes(
            key_id.into(),
            signing_key.verifying_key().to_bytes(),
        )?;
        let signature = signing_key.sign(&recursive_agent_policy::forge_approval_signing_bytes(
            &request, key_id,
        )?);
        let witness = ForgeApprovalWitnessV1 {
            request: request.clone(),
            key_id: key_id.into(),
            signature: signature.to_bytes().to_vec(),
        };
        let verified = verifier.verify_and_build_binding(&witness, now)?;
        let enrolled = verifier.bind_enrolled_effect(&verified, &enrollment)?;
        let permit_root = std::fs::File::open(root.join("permits"))?;
        let store = DurablePermitStore::from_dir_fd(&permit_root)?;
        let executor = pin_trusted_executable(Path::new("/usr/bin/bash"), "test-bash")?;
        let executable_authority = executor
            .executable_authority
            .clone()
            .ok_or("pinned bash omitted executable authority")?;
        let permit = store.issue_forge(&enrolled, vec![executable_authority], now)?;
        let preflight =
            store.consume_with_preflight(&permit.permit_id, &permit.binding, Utc::now)?;
        let claim =
            store.claim_forge_launch(&permit.permit_id, &preflight.receipt_digest, Utc::now)?;
        let dispatch_store =
            DurablePermitStore::from_dir_fd(&std::fs::File::open(root.join("permits"))?)?;
        let token = DispatchToken::from_forge_claim(preflight.evidence, dispatch_store, claim)?;
        let call = request.execute_call()?;
        let mut read_roots = vec![
            enrollment.toolchain_root.clone(),
            enrollment.staged_input_root.clone(),
        ];
        read_roots.sort();
        let write_roots = vec![enrollment.scratch_root];
        Ok((token, call, read_roots, write_roots))
    }

    #[test]
    fn forge_root_dispatch_requires_exact_forge_authority_and_is_not_parent_authority(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (mut token, call, read_roots, write_roots) = forge_dispatch_fixture(root.path())?;
        token.validate_forge_dispatch(&call, &read_roots, &write_roots, false, 1000, 1024)?;
        token.validate_parent()?;

        let ordinary_store = recursive_agent_policy::DurablePermitStore::from_dir_fd(
            &std::fs::File::open(root.path().join("permits"))?,
        )?;
        let forged_parent_token = DispatchToken::from_consumed(
            token.evidence.clone(),
            ordinary_store,
            Instant::now() + Duration::from_secs(60),
        )?;
        assert!(forged_parent_token
            .validate_forge_dispatch(&call, &read_roots, &write_roots, false, 1000, 1024)
            .is_err());
        assert!(forged_parent_token.validate_parent().is_err());

        let mut changed_tool = call.clone();
        changed_tool.tool = "shell".into();
        assert!(token
            .validate_forge_dispatch(&changed_tool, &read_roots, &write_roots, false, 1000, 1024)
            .is_err());
        let mut changed_args = call.clone();
        changed_args.args = serde_json::json!({"forged": true});
        assert!(token
            .validate_forge_dispatch(&changed_args, &read_roots, &write_roots, false, 1000, 1024)
            .is_err());
        assert!(token
            .validate_forge_dispatch(&call, &read_roots, &write_roots, true, 1000, 1024)
            .is_err());
        assert!(token
            .validate_forge_dispatch(&call, &read_roots, &write_roots, false, 30_001, 1024)
            .is_err());
        assert!(token
            .validate_forge_dispatch(&call, &read_roots, &write_roots, false, 1000, 4097)
            .is_err());
        let mut extra_read_root = read_roots.clone();
        extra_read_root.push("/tmp/unapproved".into());
        assert!(token
            .validate_forge_dispatch(&call, &extra_read_root, &write_roots, false, 1000, 1024)
            .is_err());
        assert!(token
            .validate_forge_dispatch(
                &call,
                &read_roots,
                &["/tmp/unapproved".into()],
                false,
                1000,
                1024
            )
            .is_err());
        token.evidence.binding.effect.scope_name = "shell".into();
        assert!(token
            .validate_forge_dispatch(&call, &read_roots, &write_roots, false, 1000, 1024)
            .is_err());
        Ok(())
    }

    #[test]
    fn procfs_layout_is_derived_only_from_dispatch_authority(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (token, _, _, _) = forge_dispatch_fixture(root.path())?;
        assert_eq!(
            token.procfs_layout(),
            ProcfsLayout::PrivatePidNetNamespaceV2
        );
        let parent = DispatchToken::from_consumed(
            token.evidence.clone(),
            token.parent_store.clone(),
            Instant::now() + Duration::from_secs(5),
        )?;
        assert_eq!(parent.procfs_layout(), ProcfsLayout::EmptyDirV1);
        Ok(())
    }

    #[test]
    fn prelaunch_digest_differs_by_layout() -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Serialize)]
        struct PreLaunchPolicy<'a> {
            declared_digest: &'a str,
            procfs_layout: ProcfsLayout,
            network_mechanism: &'a str,
        }
        let digest = |layout: ProcfsLayout| {
            recursive_agent_contracts::content_digest(&PreLaunchPolicy {
                declared_digest: "same-spec",
                procfs_layout: layout,
                network_mechanism: layout.network_mechanism(),
            })
        };
        assert_ne!(
            digest(ProcfsLayout::EmptyDirV1)?,
            digest(ProcfsLayout::PrivatePidNetNamespaceV2)?
        );
        Ok(())
    }

    /// Kill-domain witness on a real transient scope that still holds a
    /// process the bwrap PID namespace does not cover: `prove_scope_empty`
    /// must kill it through `cgroup.kill` and observe the scope empty.
    #[test]
    fn prove_scope_empty_kills_a_lingering_scope_member() -> Result<(), Box<dyn std::error::Error>>
    {
        let uid = rustix::process::getuid().as_raw();
        let unit = format!("ra-p3-killtest-{}", std::process::id());
        let status = Command::new("/usr/bin/systemd-run")
            .args([
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--slice=app.slice",
            ])
            .arg(format!("--unit={unit}"))
            .args(["--", "/usr/bin/bash", "-c"])
            .arg("/usr/bin/setsid /usr/bin/sleep 60 </dev/null >/dev/null 2>&1 & exit 0")
            .status()?;
        assert!(status.success());
        let dir = PathBuf::from(format!(
            "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}.scope"
        ));
        let procs = std::fs::read_to_string(dir.join("cgroup.procs"))?;
        assert!(
            !procs.trim().is_empty(),
            "fixture scope must still hold its member"
        );
        assert!(prove_scope_empty(&dir), "lingering member was not killed");
        let gone = std::fs::read_to_string(dir.join("cgroup.procs"))
            .map_or(true, |procs| procs.trim().is_empty());
        assert!(gone);
        Ok(())
    }

    /// Negative control: a scope whose member cannot be killed is never
    /// reported empty (emptiness is observed, not assumed).
    #[test]
    fn prove_scope_empty_reports_false_when_member_survives(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("cgroup.procs"), "4242\n")?;
        std::fs::create_dir(dir.path().join("cgroup.kill"))?; // unwritable as a file
        assert!(!prove_scope_empty(dir.path()));
        Ok(())
    }

    #[test]
    fn uid_map_translation_is_exact_and_fails_closed() {
        assert_eq!(
            map_to_parent_uid("         0          0 4294967295\n", 1000),
            Some(1000)
        );
        assert_eq!(
            map_to_parent_uid("         0       1000          1\n", 0),
            Some(1000)
        );
        assert_eq!(
            map_to_parent_uid("         0       1000          1\n", 1),
            None
        );
        assert_eq!(
            map_to_parent_uid("100 200000 10\n0 1000 1\n", 105),
            Some(200005)
        );
        assert_eq!(map_to_parent_uid("0 4294967295 2\n", 1), None); // overflow
        assert_eq!(map_to_parent_uid("0 1000\n", 0), None); // malformed
        assert_eq!(map_to_parent_uid("0 1000 1 9\n", 0), None); // extra field
        assert_eq!(map_to_parent_uid("", 0), None);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn sandbox_init_closes_only_numeric_launcher_fds() {
        let script = sandbox_init_script(&[13, 21]).unwrap();
        assert!(script.ends_with("exec \"$@\" 13<&- 21<&-"), "{script}");
        assert!(sandbox_init_script(&[2]).is_err());
        assert!(sandbox_init_script(&[]).unwrap().ends_with("exec \"$@\""));
    }

    #[test]
    fn procfs_guard_refuses_mismatch_and_missing_namespaces() {
        let argv = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let forge = ProcfsLayout::PrivatePidNetNamespaceV2;
        let plain = ProcfsLayout::EmptyDirV1;
        let ok_forge = argv(&["--unshare-all", "--proc", "/proc", "--", "cmd"]);
        let ok_plain = argv(&[
            "--unshare-all",
            "--share-net",
            "--dir",
            "/proc",
            "--",
            "cmd",
        ]);
        assert!(require_pid_namespace_for_procfs(&ok_forge, forge).is_ok());
        assert!(require_pid_namespace_for_procfs(&ok_plain, plain).is_ok());
        // Layout mismatch in either direction.
        assert!(require_pid_namespace_for_procfs(&ok_plain, forge).is_err());
        assert!(require_pid_namespace_for_procfs(&ok_forge, plain).is_err());
        // Forge layout with a shared network namespace (re-review E2-1).
        let shared = argv(&[
            "--unshare-all",
            "--share-net",
            "--proc",
            "/proc",
            "--",
            "cmd",
        ]);
        assert!(require_pid_namespace_for_procfs(&shared, forge).is_err());
        // procfs without --unshare-all, or --unshare-all only as an operand (G-1).
        let host = argv(&["--proc", "/proc", "--", "cmd"]);
        assert!(require_pid_namespace_for_procfs(&host, forge).is_err());
        let operand = argv(&[
            "--setenv",
            "X",
            "--unshare-all",
            "--proc",
            "/proc",
            "--",
            "cmd",
        ]);
        assert!(require_pid_namespace_for_procfs(&operand, forge).is_err());
        let smuggled = argv(&["--proc", "/proc", "--", "cmd", "--unshare-all"]);
        assert!(require_pid_namespace_for_procfs(&smuggled, forge).is_err());
        // procfs at another path, a second procfs, or a mount beneath /proc.
        let elsewhere = argv(&["--unshare-all", "--proc", "/x", "--", "cmd"]);
        assert!(require_pid_namespace_for_procfs(&elsewhere, forge).is_err());
        let twice = argv(&[
            "--unshare-all",
            "--proc",
            "/proc",
            "--proc",
            "/proc",
            "--",
            "cmd",
        ]);
        assert!(require_pid_namespace_for_procfs(&twice, forge).is_err());
        let beneath = argv(&[
            "--unshare-all",
            "--proc",
            "/proc",
            "--tmpfs",
            "/proc/sys",
            "--",
            "c",
        ]);
        assert!(require_pid_namespace_for_procfs(&beneath, forge).is_err());
        // --unshare-all present but not the first option (m8).
        let late = argv(&[
            "--die-with-parent",
            "--unshare-all",
            "--proc",
            "/proc",
            "--",
            "c",
        ]);
        assert!(require_pid_namespace_for_procfs(&late, forge).is_err());
        // Unknown option or no separator.
        let unknown = argv(&[
            "--unshare-all",
            "--bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--",
            "c",
        ]);
        assert!(require_pid_namespace_for_procfs(&unknown, forge).is_err());
        let open = argv(&["--unshare-all", "--proc", "/proc"]);
        assert!(require_pid_namespace_for_procfs(&open, forge).is_err());
    }

    #[test]
    fn forge_root_claim_cannot_be_paired_with_another_permits_evidence(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let left_root = tempfile::tempdir()?;
        let right_root = tempfile::tempdir()?;
        let (left, _, _, _) = forge_dispatch_fixture(left_root.path())?;
        let (right, _, _, _) = forge_dispatch_fixture(right_root.path())?;
        let DispatchToken {
            evidence: left_evidence,
            parent_store: left_store,
            authority: left_authority,
            ..
        } = left;
        let DispatchAuthority::ForgeRoot {
            claim: left_claim, ..
        } = left_authority
        else {
            return Err("fixture did not produce Forge-root authority".into());
        };
        assert!(
            DispatchToken::from_forge_claim(right.evidence, left_store, left_claim).is_err(),
            "a launch claim for one permit must not authorize another permit's evidence"
        );
        assert!(matches!(
            left_evidence.state,
            PermitEvidenceStateV1::Consumed { .. }
        ));
        Ok(())
    }

    #[test]
    fn payload_marker_suffix_cannot_satisfy_setup_proof() {
        let nonce = "recursive-agent-setup-v2:nonce";
        let mut forged = format!("payload-first\n{nonce}\n").into_bytes();
        assert!(!consume_setup_proof(&mut forged, nonce));
    }

    #[test]
    fn bubblewrap_version_gate_rejects_legacy_and_malformed_versions() {
        for unsupported in [
            "bubblewrap 0.9.0",
            "bubblewrap 0.11.1",
            "bubblewrap 0.12.0",
            "bubblewrap 0.13.0",
            "bubblewrap 0.13.1-ubuntu1",
            "not-bubblewrap 0.13.1",
            "bubblewrap unknown",
        ] {
            assert!(
                !bubblewrap_version_meets_minimum(unsupported),
                "unexpectedly admitted {unsupported:?}"
            );
        }
        assert!(bubblewrap_version_meets_minimum("bubblewrap 0.13.1"));
        assert!(bubblewrap_version_meets_minimum("bubblewrap 0.13.2"));
        assert!(bubblewrap_version_meets_minimum("bubblewrap 1.0.0"));
    }

    #[test]
    fn unsupported_bubblewrap_version_fails_before_payload_effect(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let output = tempfile::tempdir()?;
        let writable = tempfile::tempdir()?;
        let marker = writable.path().join("unsupported-launcher-payload-ran");
        install_bwrap_version_test_override("bubblewrap 0.9.0");
        let run = recursive_agent_contracts::RunSpecV1 {
            name: "unsupported-bubblewrap-version".into(),
            steps: vec![recursive_agent_contracts::StepSpecV1 {
                name: "must-not-run".into(),
                call: recursive_agent_contracts::ToolCallSpecV1 {
                    tool: "shell".into(),
                    args: serde_json::json!({
                        "command": "/usr/bin/bash",
                        "args": ["-c", format!("printf ran > {}", marker.display())],
                        "allowed_read_paths": [],
                        "allowed_write_paths": [writable.path()],
                        "allow_network": false,
                        "timeout_ms": 2_000,
                        "max_output_bytes": 1_024
                    }),
                    frozen_clock: None,
                },
            }],
            frozen_clock: None,
            policy_version: "m0-2".into(),
        };
        let summary = crate::run_spec_internal(
            &run,
            output.path(),
            &crate::SystemClock,
            &crate::NoopRunnerHook,
        )?;
        assert_ne!(
            summary.terminal_state,
            recursive_agent_contracts::RunTerminalStateV1::Succeeded
        );
        assert!(
            !marker.exists(),
            "payload ran despite unsupported Bubblewrap version"
        );
        Ok(())
    }

    #[test]
    fn fake_launcher_is_rejected_before_payload_dispatch() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let fake = root.path().join("fake-bwrap");
        std::fs::write(
            &fake,
            b"#!/usr/bin/bash\nprintf forged >&2\ntouch payload-ran\n",
        )?;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700))?;
        assert!(pin_trusted_executable(&fake, "test").is_err());
        assert!(!root.path().join("payload-ran").exists());
        Ok(())
    }

    #[test]
    fn post_spawn_parent_revocation_kills_and_reaps_before_effect(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let output = tempfile::tempdir()?;
        let writable = tempfile::tempdir()?;
        let marker = writable.path().join("revoked-parent-effect");
        let ready = writable.path().join("revoked-parent-ready");
        let release = writable.path().join("revoked-parent-release");
        let revoked = Arc::new(AtomicBool::new(false));
        let ready_seen = Arc::new(AtomicBool::new(false));
        let hook_revoked = Arc::clone(&revoked);
        let hook_ready_seen = Arc::clone(&ready_seen);
        let hook_ready = ready.clone();
        install_post_spawn_test_hook(move |context| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !hook_ready.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            hook_ready_seen.store(hook_ready.exists(), Ordering::SeqCst);
            let parent = context.binding().parent_permit_id.as_ref();
            let did_revoke = parent.is_some_and(|permit_id| {
                context
                    .parent_store
                    .revoke(
                        permit_id,
                        recursive_agent_policy::PermitRevocationReasonV1::Operator,
                        chrono::Utc::now(),
                    )
                    .is_ok()
            });
            hook_revoked.store(did_revoke, Ordering::SeqCst);
        });
        let run = recursive_agent_contracts::RunSpecV1 {
            name: "post-spawn-parent-revocation".into(),
            steps: vec![recursive_agent_contracts::StepSpecV1 {
                name: "delayed-effect".into(),
                call: recursive_agent_contracts::ToolCallSpecV1 {
                    tool: "shell".into(),
                    args: serde_json::json!({
                        "command": "/usr/bin/bash",
                        "args": ["-c", format!(
                            "printf started > {}; while [ ! -e {} ]; do sleep 0.01; done; printf escaped > {}",
                            ready.display(),
                            release.display(),
                            marker.display(),
                        )],
                        "allowed_read_paths": [],
                        "allowed_write_paths": [writable.path()],
                        "allow_network": false,
                        "timeout_ms": 2_000,
                        "max_output_bytes": 1_024
                    }),
                    frozen_clock: None,
                },
            }],
            frozen_clock: None,
            policy_version: "m0-2".into(),
        };

        let result = crate::run_spec_internal(
            &run,
            output.path(),
            &crate::SystemClock,
            &crate::NoopRunnerHook,
        );
        std::fs::write(&release, b"release")?;
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            ready_seen.load(Ordering::SeqCst),
            "post-spawn child never reached the revocation barrier"
        );
        assert!(
            revoked.load(Ordering::SeqCst),
            "post-spawn hook did not revoke parent"
        );
        assert!(result.is_err(), "revoked run returned a successful summary");
        assert!(
            !marker.exists(),
            "revoked post-spawn child completed its effect"
        );
        Ok(())
    }

    #[test]
    fn authority_descriptors_remain_cloexec_and_do_not_leak_to_siblings(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let bash = pin_trusted_executable(Path::new(BASH_TRAMPOLINE), "bash_trampoline")?;
        let launcher = pin_trusted_executable(Path::new(DEFAULT_LAUNCHER), "bubblewrap")?;
        let bash_fd = bash.file.as_raw_fd();
        let launcher_fd = launcher.file.as_raw_fd();
        let child = spawn_bash_trampoline(&bash, &launcher, &[], &["--version".into()], &[])?;

        for source in [&bash, &launcher] {
            let flags = rustix::io::fcntl_getfd(source.file.as_fd())?;
            assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        }
        for _ in 0..32 {
            let probe = Command::new("/usr/bin/bash")
                .args([
                    "--noprofile",
                    "--norc",
                    "-c",
                    &format!(
                        "readlink /proc/self/fd/{bash_fd} 2>/dev/null; readlink /proc/self/fd/{launcher_fd} 2>/dev/null"
                    ),
                ])
                .env_clear()
                .output()?;
            let observed = String::from_utf8_lossy(&probe.stdout);
            assert!(!observed.contains(BASH_TRAMPOLINE));
            assert!(!observed.contains(DEFAULT_LAUNCHER));
        }
        let output = supervise(
            child,
            Instant::now() + Duration::from_secs(2),
            VERSION_OUTPUT_LIMIT,
            VERSION_OUTPUT_LIMIT,
            None,
        )?;
        assert!(output.status.success());
        Ok(())
    }

    #[test]
    fn child_guard_kills_and_reaps_on_early_return() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let marker = root.path().join("orphan-effect");
        let child = Command::new("/usr/bin/bash")
            .args([
                "--noprofile",
                "--norc",
                "-c",
                &format!("sleep 0.2; printf orphan > {}", marker.display()),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        drop(ChildGuard::new(SpawnedChild::from_std(child)));
        std::thread::sleep(Duration::from_millis(300));

        assert!(!marker.exists(), "dropped child survived an early return");
        assert!(matches!(
            nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        ));
        Ok(())
    }
}
