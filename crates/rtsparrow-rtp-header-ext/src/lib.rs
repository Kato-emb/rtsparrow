//! Sans-IO RTP header extension elements (RFC 8285).
#![no_std]

mod extension_element;
mod header_form;

pub use extension_element::{
    ExtensionElement, ExtensionElementData, ExtensionElementDataLengthOutOfRange, LocalIdentifier,
    LocalIdentifierZero,
};
pub use header_form::{Appbits, AppbitsOutOfRange, HeaderForm};
