//! Sans-IO RTP header extension elements (RFC 8285).
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

mod extension_element;
mod extension_element_sequence;
mod header_form;

pub use extension_element::{
    ExtensionElement, ExtensionElementData, ExtensionElementDataLengthOutOfRange, LocalIdentifier,
    LocalIdentifierZero,
};
#[cfg(feature = "alloc")]
pub use extension_element_sequence::{ExtensionElementDoesNotFit, ExtensionElementSequence};
pub use extension_element_sequence::{
    ExtensionElementSequenceRef, ExtensionElements, InvalidExtensionElementSequence,
    TruncatedExtensionElement,
};
pub use header_form::{Appbits, AppbitsOutOfRange, HeaderForm, UnsupportedHeaderForm};
