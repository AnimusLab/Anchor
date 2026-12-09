use memmap2::MmapOptions;
use rayon::prelude::*;
use regex::RegexSet;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const SUPPORTED_EXTENSIONS: &[&str] = &[
    "py", "ts", "tsx", "js", "jsx", "go", "rs", "c", "cpp", "cc", "cxx", "h", "hpp", "cs", "rb",
    "php", "swift", "kt", "kts", "scala", "sh", "bash", "zsh", "anchor", "yaml", "yml", "json",
];

pub struct FileInventory {
    pub discovered_files: usize,
    pub candidates: Vec<PathBuf>,
    pub excluded_files: usize,
    pub unsupported_by_extension: BTreeMap<String, usize>,
    pub walk_errors: usize,
}

pub struct ScannedFileResult {
    pub file_path: String,
    pub line_count: usize,
    pub matches: Vec<LineViolationMatch>,
}

pub struct LineViolationMatch {
    pub line_number: usize,
    pub line_content: String,
    pub matched_rule_indices: Vec<usize>,
}

pub struct DirectoryScanner;

impl DirectoryScanner {
    /// Inventory files and select the source/config formats supported by the native rules.
    pub fn inventory(root: &Path) -> FileInventory {
        let mut inventory = FileInventory {
            discovered_files: 0,
            candidates: Vec::new(),
            excluded_files: 0,
            unsupported_by_extension: BTreeMap::new(),
            walk_errors: 0,
        };

        for entry in WalkDir::new(root) {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    inventory.walk_errors += 1;
                    continue;
                }
            };
            let path = entry.path();
            let is_file =
                entry.file_type().is_file() || (entry.file_type().is_symlink() && path.is_file());
            if !is_file {
                continue;
            }
            inventory.discovered_files += 1;

            let is_excluded = path.components().any(|component| {
                let part = component.as_os_str().to_string_lossy();
                matches!(
                    part.as_ref(),
                    ".git"
                        | ".anchor"
                        | "node_modules"
                        | "__pycache__"
                        | "target"
                        | ".venv"
                        | ".next"
                        | "dist"
                        | "build"
                )
            });
            if is_excluded || entry.file_type().is_symlink() {
                inventory.excluded_files += 1;
                continue;
            }

            let extension = path
                .extension()
                .map(|value| value.to_string_lossy().to_lowercase());
            match extension {
                Some(extension) if SUPPORTED_EXTENSIONS.contains(&extension.as_str()) => {
                    inventory.candidates.push(path.to_path_buf());
                }
                Some(extension) => {
                    *inventory
                        .unsupported_by_extension
                        .entry(format!(".{extension}"))
                        .or_insert(0) += 1;
                }
                None => {
                    *inventory
                        .unsupported_by_extension
                        .entry("(no extension)".to_string())
                        .or_insert(0) += 1;
                }
            }
        }
        inventory
    }

    /// Recursively collect native scanner candidate files.
    pub fn collect_files(root: &Path) -> Vec<PathBuf> {
        Self::inventory(root).candidates
    }

    /// Parallel scan across files using rayon and memmap2 line-by-line matching
    pub fn scan_parallel_with_regex(
        files: &[PathBuf],
        regex_set: &RegexSet,
    ) -> Vec<ScannedFileResult> {
        files
            .par_iter()
            .filter_map(|path| {
                let file = File::open(path).ok()?;
                let metadata = file.metadata().ok()?;

                // Safe 0-byte check to prevent memmap2 panics
                if metadata.len() == 0 {
                    return Some(ScannedFileResult {
                        file_path: path.to_string_lossy().to_string(),
                        line_count: 0,
                        matches: Vec::new(),
                    });
                }

                let mmap = unsafe { MmapOptions::new().map(&file).ok()? };
                let content_str = std::str::from_utf8(&mmap).ok()?;

                let mut line_matches = Vec::new();
                let mut line_count = 0;
                let mut suppress_next = false;

                for (idx, line) in content_str.lines().enumerate() {
                    line_count += 1;
                    let trimmed = line.trim();

                    // If this line carries an anchor:ignore directive, suppress the next code line
                    if line.contains("anchor: ignore") || line.contains("anchor:ignore") {
                        suppress_next = true;
                        continue;
                    }

                    // Skip pure comment lines (they can't be violations themselves)
                    if trimmed.starts_with('#')
                        || trimmed.starts_with("//")
                        || trimmed.starts_with("/*")
                        || trimmed.starts_with('*')
                        || trimmed.starts_with("{/*")
                    {
                        continue;
                    }

                    // Consume a pending suppression for the current code line
                    if suppress_next {
                        suppress_next = false;
                        continue;
                    }

                    let matches = regex_set.matches(line);
                    if matches.matched_any() {
                        let matched_indices: Vec<usize> = matches.into_iter().collect();
                        line_matches.push(LineViolationMatch {
                            line_number: idx + 1,
                            line_content: trimmed.to_string(),
                            matched_rule_indices: matched_indices,
                        });
                    }
                }

                Some(ScannedFileResult {
                    file_path: path.to_string_lossy().to_string(),
                    line_count,
                    matches: line_matches,
                })
            })
            .collect()
    }

    /// Backwards compatible simple scan
    pub fn scan_parallel(files: &[PathBuf]) -> Vec<ScannedFileResult> {
        files
            .par_iter()
            .filter_map(|path| {
                let file = File::open(path).ok()?;
                let metadata = file.metadata().ok()?;
                if metadata.len() == 0 {
                    return Some(ScannedFileResult {
                        file_path: path.to_string_lossy().to_string(),
                        line_count: 0,
                        matches: Vec::new(),
                    });
                }
                let mmap = unsafe { MmapOptions::new().map(&file).ok()? };
                let content_str = std::str::from_utf8(&mmap).ok()?;
                let line_count = content_str.lines().count();
                Some(ScannedFileResult {
                    file_path: path.to_string_lossy().to_string(),
                    line_count,
                    matches: Vec::new(),
                })
            })
            .collect()
    }
}
