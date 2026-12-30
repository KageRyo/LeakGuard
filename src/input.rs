use crate::{
    detect::{detect, is_artifact, is_generated},
    model::{Finding, Report, Skipped, SuppressedFinding, Suppression, SuppressionKind},
    suppress::{Config, inline_marker},
};
use std::{
    borrow::Cow,
    collections::BTreeSet,
    fs,
    io::Read,
    ops::RangeInclusive,
    path::{Component, Path, PathBuf},
};

#[derive(Debug)]
pub struct ScanOptions {
    pub paths: Vec<PathBuf>,
    pub staged: bool,
    pub history: bool,
    pub diff: Option<String>,
    pub max_file_bytes: usize,
    pub config: Option<PathBuf>,
}
pub fn skip(report: &mut Report, path: &str, reason: &str) {
    report.skipped.push(Skipped {
        path: path.into(),
        reason: reason.into(),
    });
}
type Utf16Unit = fn([u8; 2]) -> u16;
fn utf16_unit(bytes: &[u8]) -> Option<Utf16Unit> {
    match bytes {
        [0xFF, 0xFE, ..] => Some(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => Some(u16::from_be_bytes),
        _ => None,
    }
}
/// Reads UTF-8, or UTF-16 with a byte order mark (what `>` writes in Windows PowerShell 5).
fn decode(bytes: &[u8]) -> Result<Cow<'_, str>, &'static str> {
    let Some(unit) = utf16_unit(bytes) else {
        if bytes.contains(&0) {
            return Err("binary");
        }
        return std::str::from_utf8(bytes)
            .map(Cow::Borrowed)
            .map_err(|_| "invalid UTF-8");
    };
    let pairs = bytes[2..].chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err("invalid UTF-16");
    }
    let units: Vec<u16> = pairs.map(|p| unit([p[0], p[1]])).collect();
    let text = String::from_utf16(&units).map_err(|_| "invalid UTF-16")?;
    if text.contains('\0') {
        return Err("binary");
    }
    Ok(Cow::Owned(text))
}
/// Git splits UTF-16 at every 0x0A byte, which also occurs inside characters such as U+4E0A.
/// Returns the Git line numbers that each text line covers.
fn utf16_git_lines(bytes: &[u8], unit: Utf16Unit) -> Vec<RangeInclusive<usize>> {
    let mut spans = Vec::new();
    let (mut start, mut current) = (1, 1);
    for pair in bytes[2..].chunks_exact(2) {
        let newline = unit([pair[0], pair[1]]) == u16::from(b'\n');
        if newline {
            spans.push(start..=current);
        }
        current += pair.iter().filter(|&&b| b == b'\n').count();
        if newline {
            start = current;
        }
    }
    spans.push(start..=current);
    spans
}
pub fn add_bytes(
    report: &mut Report,
    path: &str,
    bytes: &[u8],
    limit: usize,
    commit: Option<&str>,
    lines: Option<&BTreeSet<usize>>,
) {
    if bytes.len() > limit {
        skip(report, path, "oversized");
        return;
    }
    let text = match decode(bytes) {
        Ok(text) => text,
        Err(reason) => {
            skip(report, path, reason);
            return;
        }
    };
    let text = text.as_ref();
    report.scanned_files += 1;
    report.scanned_artifacts += usize::from(is_artifact(path));
    let found = detect(path, text);
    if found.is_empty() {
        return;
    }
    // detect() numbers lines with str::lines, so the same split finds each marker.
    // Generated output can echo untrusted text, so only the config can suppress it.
    let physical: Vec<&str> = if is_generated(path) {
        Vec::new()
    } else {
        text.lines().collect()
    };
    let git_lines = utf16_unit(bytes).map(|unit| utf16_git_lines(bytes, unit));
    for mut f in found {
        let added = |set: &BTreeSet<usize>| match &git_lines {
            Some(spans) => set.range(spans[f.line - 1].clone()).next().is_some(),
            None => set.contains(&f.line),
        };
        if lines.is_some_and(|set| !added(set)) {
            continue;
        }
        f.commit = commit.map(str::to_owned);
        if physical.get(f.line - 1).is_some_and(|l| inline_marker(l)) {
            report.suppressed.push(SuppressedFinding {
                finding: f,
                suppression: Suppression {
                    kind: SuppressionKind::Inline,
                    reason: None,
                },
            });
        } else {
            report.findings.push(f);
        }
    }
}
pub fn path_string(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(|s| {
            if cfg!(windows) {
                s.replace('\\', "/")
            } else {
                s.to_owned()
            }
        })
        .ok_or_else(|| "input path is not valid UTF-8".into())
}
fn git_internal(path: &Path) -> bool {
    path.components()
        .any(|c| c == Component::Normal(".git".as_ref()))
}
fn symlink_ancestor(path: &Path) -> bool {
    path.ancestors()
        .any(|a| fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink()))
}
fn walk(
    path: &Path,
    seen: &mut BTreeSet<PathBuf>,
    report: &mut Report,
    limit: usize,
    tracked: bool,
) -> Result<(), String> {
    if git_internal(path) {
        return Ok(());
    }
    let label = path_string(path)?;
    // Reject linked ancestors as well as the final component.
    if symlink_ancestor(path) {
        if seen.insert(path.to_path_buf()) {
            skip(report, &label, "symlink");
        }
        return Ok(());
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if tracked && e.kind() == std::io::ErrorKind::NotFound => {
            skip(report, &label, "deleted working-tree file");
            return Ok(());
        }
        Err(_) => return Err("cannot inspect input path".into()),
    };
    if metadata.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|_| "cannot list input directory")?
            .map(|e| {
                e.map(|v| v.path())
                    .map_err(|_| "cannot read directory entry")
            })
            .collect::<Result<_, _>>()?;
        entries.sort();
        for entry in entries {
            walk(&entry, seen, report, limit, tracked)?;
        }
    } else if metadata.is_file() {
        let canonical = fs::canonicalize(path).map_err(|_| "cannot resolve input file")?;
        if !seen.insert(canonical) {
            return Ok(());
        }
        if metadata.len() > limit as u64 {
            skip(report, &label, "oversized");
            return Ok(());
        }
        let file = fs::File::open(path).map_err(|_| "cannot open input file")?;
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read input file")?;
        add_bytes(report, &label, &bytes, limit, None, None);
    } else {
        skip(report, &label, "non-regular file");
    }
    Ok(())
}
pub fn scan_tracked_paths(
    report: &mut Report,
    root: &Path,
    paths: Vec<PathBuf>,
    limit: usize,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for path in paths {
        // Keep report paths repository-relative, regardless of invocation directory.
        let old_findings = report.findings.len();
        let old_skips = report.skipped.len();
        walk(&root.join(&path), &mut seen, report, limit, true)?;
        let label = path_string(&path)?;
        for f in &mut report.findings[old_findings..] {
            f.path = label.clone();
        }
        for s in &mut report.skipped[old_skips..] {
            s.path = label.clone();
        }
    }
    Ok(())
}
fn order(f: &Finding) -> (&str, usize, usize, Option<&str>, &str) {
    (
        f.path.as_str(),
        f.line,
        f.column,
        f.commit.as_deref(),
        f.rule_id.as_str(),
    )
}
pub fn scan(options: &ScanOptions) -> Result<Report, String> {
    if options.max_file_bytes == 0 || options.max_file_bytes == usize::MAX {
        return Err("invalid file size limit".into());
    }
    let current = std::env::current_dir().map_err(|_| "cannot determine current directory")?;
    let git_mode = options.paths.is_empty();
    // Explicit paths work without Git, so their config falls back to the current directory.
    let root = if git_mode {
        crate::git::toplevel(&current)?
    } else {
        crate::git::toplevel(&current).unwrap_or_else(|_| current.clone())
    };
    let config = Config::load(&root, options.config.as_deref())?;
    let mut report = if git_mode {
        let watched = config.as_ref().and_then(|c| c.repo_path(&root));
        crate::git::scan_git(options, &root, watched.as_deref())?
    } else {
        let mut r = Report {
            mode: "paths".into(),
            ..Report::default()
        };
        let mut seen = BTreeSet::new();
        let mut paths = options.paths.clone();
        paths.sort();
        for path in paths {
            walk(&path, &mut seen, &mut r, options.max_file_bytes, false)?;
        }
        r
    };
    if let Some(config) = &config {
        config.apply(&mut report, if git_mode { &root } else { &current });
    }
    report.findings.sort_by(|a, b| order(a).cmp(&order(b)));
    report
        .suppressed
        .sort_by(|a, b| order(&a.finding).cmp(&order(&b.finding)));
    report
        .skipped
        .sort_by(|a, b| (&a.path, &a.reason).cmp(&(&b.path, &b.reason)));
    Ok(report)
}
