//! Error types returned by all fallible operations in this crate.

use std::fmt;

/// All errors that [`compile`][crate::compile] and [`parse`][crate::parse] can return.
///
/// Each variant corresponds to a stage in the compilation pipeline:
/// lexing, parsing, or code generation. All of them are about the filter, so
/// compiling it again gives the same error. The [`Display`](fmt::Display) text
/// is meant to be shown to whoever wrote the filter.
///
/// # Example
///
/// ```
/// use pktbaffle::{compile, Error, LinkType, Target};
///
/// let error = |filter| compile(filter, LinkType::RawIp, Target::Classic).unwrap_err();
///
/// // Not a character of the filter language.
/// assert_eq!(error("port ?"), Error::LexError { offset: 5, ch: '?' });
/// // Not a valid filter.
/// assert!(matches!(error("port"), Error::ParseError { .. }));
/// // Valid, but raw IP packets have no MAC addresses.
/// let e = error("ether host aa:bb:cc:dd:ee:ff");
/// assert!(matches!(e, Error::CodegenError { .. }));
///
/// assert_eq!(
///     error("tcp foo").to_string(),
///     "parse error: expected 'and' or 'or', got 'foo' at offset 4"
/// );
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// The input string contained a character the tokeniser does not recognise.
    LexError {
        /// Where the character is, as a byte offset into the filter string.
        offset: usize,
        /// The character.
        ch: char,
    },
    /// The token stream did not conform to the filter grammar, or a number in
    /// it was malformed (`08`, `0x`, over 32 bits, `10.0.0.256`).
    ParseError {
        /// What is wrong. Quotes the filter and gives the byte offset of the
        /// problem, or says that it is at the end of the filter.
        message: String,
    },
    /// The filter is grammatically valid but there is no program for it with
    /// this link type and target: for example `mpls` on
    /// [`LinkType::RawIp`](crate::LinkType::RawIp), or a classic program over
    /// [`BPF_MAXINSNS`](crate::bpf::BPF_MAXINSNS).
    CodegenError {
        /// What can't be compiled, and why.
        message: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::LexError { offset, ch } => {
                write!(f, "unexpected character {:?} at offset {}", ch, offset)
            }
            Error::ParseError { message } => write!(f, "parse error: {}", message),
            Error::CodegenError { message } => write!(f, "codegen error: {}", message),
        }
    }
}

impl std::error::Error for Error {}

/// Convenience `Result` alias used throughout this crate.
pub type Result<T> = std::result::Result<T, Error>;
