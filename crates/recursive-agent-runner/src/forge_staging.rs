//! Closed, fail-closed validation of the staged input tree for native Forge.
//!
//! This validates bytes before permit consumption. The enrolled roots are
//! canonical filesystem paths, and the staged tree is represented by a sorted
//! JCS manifest whose per-file hashes are also bound by the signed request.

use recursive_agent_contracts::{content_digest, ContentDigest};
use recursive_agent_policy::{ForgeApprovalRequestV1, ForgeEnrollmentEffectV1};
use serde::Serialize;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ForgeStagingError {
    #[error("Forge enrollment root is not a canonical existing directory: {0}")]
    NonCanonicalRoot(String),
    #[error("Forge enrollment roots overlap")]
    OverlappingRoots,
    #[error("Forge staged tree contains a symlink or non-regular entry: {0}")]
    UnsupportedEntry(String),
    #[error("Forge staged file changed while it was being read: {0}")]
    ChangedDuringRead(String),
    #[error("Forge staged path is not canonical UTF-8: {0}")]
    InvalidRelativePath(String),
    #[error("Forge scratch root is not empty")]
    ScratchNotEmpty,
    #[error("Forge staged-input manifest digest mismatch")]
    InputDigestMismatch,
    #[error("Forge artifact digest list mismatch")]
    ArtifactDigestMismatch,
    #[error("Forge candidate digest is absent from staged artifacts")]
    CandidateDigestMissing,
    #[error("Forge manifest canonicalization failed: {0}")]
    Canonicalization(String),
    #[error("Forge staged input I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct StagedFileV1 {
    relative_path: String,
    byte_length: u64,
    content_digest: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct StagedManifestV1 {
    schema: &'static str,
    files: Vec<StagedFileV1>,
}

const STAGED_MANIFEST_SCHEMA_V1: &str = "recursive-agent.forge-staged-input-manifest/v1";
const MAX_STAGED_FILES: usize = 4096;
const MAX_STAGED_ENTRIES: usize = 8192;
const MAX_STAGED_DEPTH: usize = 64;
const MAX_STAGED_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STAGED_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Verify enrollment roots are canonical on disk and pairwise disjoint.
/// Rejecting aliases here prevents mount/effect identity from depending on a
/// symlink or path spelling chosen by the caller.
pub(crate) fn validate_enrollment_roots(
    enrollment: &ForgeEnrollmentEffectV1,
) -> Result<(), ForgeStagingError> {
    enrollment
        .validate()
        .map_err(|_| ForgeStagingError::NonCanonicalRoot("policy path validation".into()))?;
    let roots = [
        &enrollment.toolchain_root,
        &enrollment.staged_input_root,
        &enrollment.scratch_root,
    ];
    let mut canonical = Vec::with_capacity(roots.len());
    for raw in roots {
        let path = Path::new(raw);
        let resolved = fs::canonicalize(path)?;
        if !resolved.is_dir() || resolved.to_str() != Some(raw.as_str()) {
            return Err(ForgeStagingError::NonCanonicalRoot(raw.clone()));
        }
        canonical.push(resolved);
    }
    for (index, left) in canonical.iter().enumerate() {
        for right in &canonical[index + 1..] {
            if left.starts_with(right) || right.starts_with(left) {
                return Err(ForgeStagingError::OverlappingRoots);
            }
        }
    }
    Ok(())
}

/// Verify the entire staged tree against the signed request and require a
/// pristine scratch root. No permit state is read or changed by this function.
pub(crate) fn validate_staged_inputs(
    enrollment: &ForgeEnrollmentEffectV1,
    request: &ForgeApprovalRequestV1,
) -> Result<(), ForgeStagingError> {
    let manifest = staged_manifest(enrollment)?;
    let manifest_digest = content_digest(&manifest)
        .map_err(|error| ForgeStagingError::Canonicalization(error.to_string()))?;
    if manifest_digest != request.input_digest {
        return Err(ForgeStagingError::InputDigestMismatch);
    }
    let file_digests = manifest
        .files
        .iter()
        .map(|file| file.content_digest.clone())
        .collect::<Vec<_>>();
    if file_digests != request.artifact_digests {
        return Err(ForgeStagingError::ArtifactDigestMismatch);
    }
    if !file_digests.contains(&request.candidate_digest) {
        return Err(ForgeStagingError::CandidateDigestMissing);
    }
    Ok(())
}

/// Canonical staged-input digests `(input_digest, artifact_digests)` computed
/// by the exact traversal the runtime enforces. Read-only; grants nothing. A
/// signer must use this owner rather than re-implementing the manifest.
pub fn forge_staged_input_digests(
    enrollment: &ForgeEnrollmentEffectV1,
) -> Result<(ContentDigest, Vec<ContentDigest>), ForgeStagingError> {
    let manifest = staged_manifest(enrollment)?;
    let digest = content_digest(&manifest)
        .map_err(|error| ForgeStagingError::Canonicalization(error.to_string()))?;
    Ok((
        digest,
        manifest
            .files
            .into_iter()
            .map(|f| f.content_digest)
            .collect(),
    ))
}

fn staged_manifest(
    enrollment: &ForgeEnrollmentEffectV1,
) -> Result<StagedManifestV1, ForgeStagingError> {
    validate_enrollment_roots(enrollment)?;
    let scratch = open_enrolled_directory(&enrollment.scratch_root)?;
    let scratch_entries =
        rustix::fs::Dir::read_from(scratch.as_fd()).map_err(std::io::Error::from)?;
    let mut scratch_has_payload = false;
    for entry in scratch_entries {
        let entry = entry.map_err(std::io::Error::from)?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            scratch_has_payload = true;
            break;
        }
    }
    if scratch_has_payload {
        return Err(ForgeStagingError::ScratchNotEmpty);
    }

    let mut files = Vec::new();
    let mut entries_seen = 0_usize;
    let mut total_bytes = 0_u64;
    let staged_root = open_enrolled_directory(&enrollment.staged_input_root)?;
    collect_files(
        &staged_root,
        String::new(),
        0,
        &mut entries_seen,
        &mut total_bytes,
        &mut files,
    )?;
    files.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    if files.is_empty() || files.len() > MAX_STAGED_FILES {
        return Err(ForgeStagingError::UnsupportedEntry(
            "staged file count outside bounds".into(),
        ));
    }

    Ok(StagedManifestV1 {
        schema: STAGED_MANIFEST_SCHEMA_V1,
        files,
    })
}

fn open_enrolled_directory(path: &str) -> Result<File, ForgeStagingError> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    Ok(File::from(fd))
}

/// Traverse only through pinned directory descriptors and one-component
/// `openat(..., NOFOLLOW)` calls. Replacing an ancestor path or inserting a
/// symlink therefore cannot redirect a later read outside the enrolled root.
fn collect_files(
    directory: &File,
    prefix: String,
    depth: usize,
    entries_seen: &mut usize,
    total_bytes: &mut u64,
    output: &mut Vec<StagedFileV1>,
) -> Result<(), ForgeStagingError> {
    if depth > MAX_STAGED_DEPTH {
        return Err(ForgeStagingError::UnsupportedEntry(
            "staged directory depth exceeds bound".into(),
        ));
    }
    let entries = rustix::fs::Dir::read_from(directory.as_fd()).map_err(std::io::Error::from)?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(std::io::Error::from)?;
        let raw_name = entry.file_name().to_bytes().to_vec();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        *entries_seen = entries_seen
            .checked_add(1)
            .ok_or_else(|| ForgeStagingError::UnsupportedEntry("entry count overflow".into()))?;
        if *entries_seen > MAX_STAGED_ENTRIES {
            return Err(ForgeStagingError::UnsupportedEntry(
                "staged entry count exceeds bound".into(),
            ));
        }
        names.push(raw_name);
    }
    names.sort();
    let initial_file_count = output.len();
    for raw_name in names {
        let name = std::str::from_utf8(&raw_name)
            .map_err(|_| ForgeStagingError::InvalidRelativePath(format!("{prefix}<non-utf8>")))?;
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.chars().any(char::is_control)
        {
            return Err(ForgeStagingError::InvalidRelativePath(format!(
                "{prefix}{name}"
            )));
        }
        let relative_path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let fd = rustix::fs::openat(
            directory.as_fd(),
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if metadata.is_dir() {
            collect_files(
                &file,
                relative_path,
                depth + 1,
                entries_seen,
                total_bytes,
                output,
            )?;
            continue;
        }
        if !metadata.is_file() || metadata.len() > MAX_STAGED_FILE_BYTES || metadata.nlink() != 1 {
            return Err(ForgeStagingError::UnsupportedEntry(relative_path));
        }
        *total_bytes = total_bytes
            .checked_add(metadata.len())
            .ok_or_else(|| ForgeStagingError::UnsupportedEntry("staged size overflow".into()))?;
        if *total_bytes > MAX_STAGED_TOTAL_BYTES {
            return Err(ForgeStagingError::UnsupportedEntry(
                "staged total bytes exceed bound".into(),
            ));
        }
        let digest = digest_open_regular_file(&file, &metadata, &relative_path)?;
        output.push(StagedFileV1 {
            relative_path,
            byte_length: metadata.len(),
            content_digest: digest,
        });
        if output.len() > MAX_STAGED_FILES {
            return Err(ForgeStagingError::UnsupportedEntry(
                "staged file count exceeds bound".into(),
            ));
        }
    }
    if !prefix.is_empty() && output.len() == initial_file_count {
        return Err(ForgeStagingError::UnsupportedEntry(
            "empty staged subdirectory is not represented in the manifest".into(),
        ));
    }
    Ok(())
}

fn digest_open_regular_file(
    file: &File,
    observed: &fs::Metadata,
    relative_path: &str,
) -> Result<ContentDigest, ForgeStagingError> {
    let mut file = file.try_clone()?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || opened.dev() != observed.dev()
        || opened.ino() != observed.ino()
        || opened.len() != observed.len()
    {
        return Err(ForgeStagingError::ChangedDuringRead(relative_path.into()));
    }
    let mut hasher = blake3::Hasher::new();
    let mut length = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        length = length
            .checked_add(count as u64)
            .ok_or_else(|| ForgeStagingError::ChangedDuringRead(relative_path.into()))?;
        if length > MAX_STAGED_FILE_BYTES || length > observed.len() {
            return Err(ForgeStagingError::ChangedDuringRead(relative_path.into()));
        }
        hasher.update(&buffer[..count]);
    }
    let after = file.metadata()?;
    if length != observed.len()
        || after.dev() != opened.dev()
        || after.ino() != opened.ino()
        || after.len() != opened.len()
    {
        return Err(ForgeStagingError::ChangedDuringRead(relative_path.into()));
    }
    ContentDigest::from_hex(hasher.finalize().to_hex().as_str())
        .map_err(|error| ForgeStagingError::Canonicalization(format!("digest encoding: {error:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use recursive_agent_policy::{
        ForgeApprovalMethodV1, PermitBudgetV1, FORGE_APPROVAL_REQUEST_SCHEMA_V1,
    };

    fn digest(value: &str) -> ContentDigest {
        ContentDigest::compute(value.as_bytes())
    }

    fn request(
        manifest: &StagedManifestV1,
    ) -> Result<ForgeApprovalRequestV1, Box<dyn std::error::Error>> {
        let now = Utc::now();
        Ok(ForgeApprovalRequestV1 {
            schema: FORGE_APPROVAL_REQUEST_SCHEMA_V1.into(),
            request_id: "request-1".into(),
            mission_id: "mission-1".into(),
            task_id: "task-1".into(),
            source_snapshot_digest: digest("source"),
            policy_version: "p1".into(),
            policy_digest: digest("policy"),
            case_id: "case-1".into(),
            plan_id: "plan-1".into(),
            target_id: "target-1".into(),
            scope: "unit".into(),
            method: ForgeApprovalMethodV1::PairedPatch,
            promotion_class: "development".into(),
            candidate_digest: manifest.files[0].content_digest.clone(),
            input_digest: content_digest(manifest)?,
            artifact_digests: manifest
                .files
                .iter()
                .map(|f| f.content_digest.clone())
                .collect(),
            intent_digest: digest("intent"),
            budget: PermitBudgetV1 {
                max_wall_time_ms: 30_000,
                max_output_bytes: 1024,
                max_artifact_bytes: 4096,
            },
            issued_at: now,
            not_before: now,
            expires_at: now + Duration::minutes(1),
        })
    }

    fn enrollment(root: &Path) -> ForgeEnrollmentEffectV1 {
        ForgeEnrollmentEffectV1 {
            toolchain_root: root.join("toolchain").display().to_string(),
            staged_input_root: root.join("stage").display().to_string(),
            scratch_root: root.join("scratch").display().to_string(),
        }
    }

    fn prepare(
        root: &Path,
    ) -> Result<(ForgeEnrollmentEffectV1, StagedManifestV1), Box<dyn std::error::Error>> {
        for name in ["toolchain", "stage", "scratch"] {
            fs::create_dir(root.join(name))?;
        }
        fs::write(root.join("stage/candidate.patch"), b"candidate")?;
        let digest = ContentDigest::compute(b"candidate");
        let manifest = StagedManifestV1 {
            schema: STAGED_MANIFEST_SCHEMA_V1,
            files: vec![StagedFileV1 {
                relative_path: "candidate.patch".into(),
                byte_length: 9,
                content_digest: digest,
            }],
        };
        Ok((enrollment(root), manifest))
    }

    #[test]
    fn staged_manifest_and_empty_scratch_are_required() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (enrollment, manifest) = prepare(root.path())?;
        validate_staged_inputs(&enrollment, &request(&manifest)?)?;
        fs::write(Path::new(&enrollment.scratch_root).join("leftover"), b"x")?;
        assert!(matches!(
            validate_staged_inputs(&enrollment, &request(&manifest)?),
            Err(ForgeStagingError::ScratchNotEmpty)
        ));
        Ok(())
    }

    #[test]
    fn extra_missing_changed_and_symlinked_staged_files_refuse(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (enrollment, manifest) = prepare(root.path())?;
        fs::write(Path::new(&enrollment.staged_input_root).join("extra"), b"x")?;
        assert!(matches!(
            validate_staged_inputs(&enrollment, &request(&manifest)?),
            Err(ForgeStagingError::InputDigestMismatch | ForgeStagingError::ArtifactDigestMismatch)
        ));
        fs::remove_file(Path::new(&enrollment.staged_input_root).join("extra"))?;
        fs::remove_file(Path::new(&enrollment.staged_input_root).join("candidate.patch"))?;
        assert!(validate_staged_inputs(&enrollment, &request(&manifest)?).is_err());
        fs::write(
            Path::new(&enrollment.staged_input_root).join("candidate.patch"),
            b"candidate",
        )?;
        let mut wrong_candidate = request(&manifest)?;
        wrong_candidate.candidate_digest = digest("not-staged");
        assert!(matches!(
            validate_staged_inputs(&enrollment, &wrong_candidate),
            Err(ForgeStagingError::CandidateDigestMissing)
        ));
        fs::write(
            Path::new(&enrollment.staged_input_root).join("candidate.patch"),
            b"tampered",
        )?;
        assert!(matches!(
            validate_staged_inputs(&enrollment, &request(&manifest)?),
            Err(ForgeStagingError::InputDigestMismatch | ForgeStagingError::ArtifactDigestMismatch)
        ));
        fs::remove_file(Path::new(&enrollment.staged_input_root).join("candidate.patch"))?;
        std::os::unix::fs::symlink(
            "/etc/passwd",
            Path::new(&enrollment.staged_input_root).join("candidate.patch"),
        )?;
        assert!(validate_staged_inputs(&enrollment, &request(&manifest)?).is_err());
        Ok(())
    }

    #[test]
    fn manifest_digest_and_exact_artifact_list_are_required(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (enrollment, manifest) = prepare(root.path())?;

        let mut wrong_manifest = request(&manifest)?;
        wrong_manifest.input_digest = digest("different canonical manifest");
        assert!(matches!(
            validate_staged_inputs(&enrollment, &wrong_manifest),
            Err(ForgeStagingError::InputDigestMismatch)
        ));

        let mut wrong_artifacts = request(&manifest)?;
        wrong_artifacts.artifact_digests = vec![digest("not the staged artifact")];
        assert!(matches!(
            validate_staged_inputs(&enrollment, &wrong_artifacts),
            Err(ForgeStagingError::ArtifactDigestMismatch)
        ));
        Ok(())
    }

    #[test]
    fn staged_paths_reject_control_and_non_utf8_names() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::ffi::OsStringExt;

        let root = tempfile::tempdir()?;
        let (enrollment, manifest) = prepare(root.path())?;
        let stage = Path::new(&enrollment.staged_input_root);
        let control_name = stage.join("bad\nname");
        fs::write(&control_name, b"x")?;
        assert!(matches!(
            validate_staged_inputs(&enrollment, &request(&manifest)?),
            Err(ForgeStagingError::InvalidRelativePath(_))
        ));
        fs::remove_file(control_name)?;

        let non_utf8_name = stage.join(std::ffi::OsString::from_vec(b"bad-\xff".to_vec()));
        fs::write(&non_utf8_name, b"x")?;
        assert!(matches!(
            validate_staged_inputs(&enrollment, &request(&manifest)?),
            Err(ForgeStagingError::InvalidRelativePath(_))
        ));
        Ok(())
    }

    #[test]
    fn hard_links_and_unrepresented_empty_directories_refuse(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (enrollment, manifest) = prepare(root.path())?;
        let external = root.path().join("outside-root");
        fs::write(&external, b"candidate")?;
        fs::remove_file(Path::new(&enrollment.staged_input_root).join("candidate.patch"))?;
        fs::hard_link(
            &external,
            Path::new(&enrollment.staged_input_root).join("candidate.patch"),
        )?;
        assert!(validate_staged_inputs(&enrollment, &request(&manifest)?).is_err());

        fs::remove_file(Path::new(&enrollment.staged_input_root).join("candidate.patch"))?;
        fs::remove_file(&external)?;
        fs::write(
            Path::new(&enrollment.staged_input_root).join("candidate.patch"),
            b"candidate",
        )?;
        fs::create_dir(Path::new(&enrollment.staged_input_root).join("empty"))?;
        assert!(validate_staged_inputs(&enrollment, &request(&manifest)?).is_err());
        Ok(())
    }

    #[test]
    fn staged_directory_depth_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (enrollment, _) = prepare(root.path())?;
        fs::remove_file(Path::new(&enrollment.staged_input_root).join("candidate.patch"))?;
        let mut nested = Path::new(&enrollment.staged_input_root).to_path_buf();
        for _ in 0..=MAX_STAGED_DEPTH {
            nested.push("d");
            fs::create_dir(&nested)?;
        }
        assert!(validate_enrollment_roots(&enrollment).is_ok());
        assert!(validate_staged_inputs(
            &enrollment,
            &request(&StagedManifestV1 {
                schema: STAGED_MANIFEST_SCHEMA_V1,
                files: vec![StagedFileV1 {
                    relative_path: "placeholder".into(),
                    byte_length: 1,
                    content_digest: digest("placeholder"),
                }],
            })?
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn roots_must_exist_as_canonical_non_overlapping_directories(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let (enrollment, _) = prepare(root.path())?;
        validate_enrollment_roots(&enrollment)?;

        let lexical_aliases = [
            format!("{}/../toolchain", root.path().display()),
            format!("{}/./toolchain", root.path().display()),
            format!("{}/toolchain/", root.path().display()),
            format!("{}/toolchain//subdir", root.path().display()),
            "/".to_owned(),
        ];
        for invalid_root in lexical_aliases {
            let mut invalid = enrollment.clone();
            invalid.toolchain_root = invalid_root;
            assert!(
                validate_enrollment_roots(&invalid).is_err(),
                "accepted lexical alias: {}",
                invalid.toolchain_root
            );
        }

        let symlink = root.path().join("toolchain-alias");
        std::os::unix::fs::symlink(&enrollment.toolchain_root, &symlink)?;
        let mut symlink_alias = enrollment.clone();
        symlink_alias.toolchain_root = symlink.display().to_string();
        assert!(validate_enrollment_roots(&symlink_alias).is_err());

        let mut nonexistent = enrollment.clone();
        nonexistent.toolchain_root = root.path().join("missing").display().to_string();
        assert!(validate_enrollment_roots(&nonexistent).is_err());

        let file_path = root.path().join("not-a-directory");
        fs::write(&file_path, b"not a directory")?;
        let mut not_directory = enrollment.clone();
        not_directory.toolchain_root = file_path.display().to_string();
        assert!(validate_enrollment_roots(&not_directory).is_err());

        let mut overlap = enrollment.clone();
        overlap.scratch_root = root.path().display().to_string();
        assert!(validate_enrollment_roots(&overlap).is_err());
        Ok(())
    }
}
