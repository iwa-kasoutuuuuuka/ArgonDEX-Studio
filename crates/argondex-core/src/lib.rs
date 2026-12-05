//! ArgonDEX Core — High-Performance Android APK/DEX/AXML/ARSC/ELF Decompiler & Security Engine.

pub mod advanced;
pub mod axml;
pub mod dex;
pub mod elf;
pub mod error;
pub mod parity;
pub mod session;
pub mod zip;

pub use error::{ArgonError, Result};
pub use session::ArgonSession;
