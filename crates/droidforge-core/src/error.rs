use thiserror::Error;

#[derive(Debug, Error)]
pub enum DroidForgeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("target path is not a regular file: {0}")]
    NotAFile(String),

    #[error("refusing to follow symlink for untrusted identification: {0}")]
    SymlinkRejected(String),

    #[error("target path does not exist: {0}")]
    NotFound(String),

    #[error("security violation: {0}")]
    SecurityViolation(String),

    #[error("unsupported archive format for extraction: {0}")]
    UnsupportedArchiveFormat(String),

    #[error("archive error: {0}")]
    Archive(String),

    #[error("YARA-X rule compilation error: {0}")]
    RuleCompile(String),
}

pub type Result<T> = std::result::Result<T, DroidForgeError>;
