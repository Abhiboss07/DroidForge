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
}

pub type Result<T> = std::result::Result<T, DroidForgeError>;
