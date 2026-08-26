//! Bounded values used at provider trust boundaries.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Maximum size of an opaque identity assertion in bytes.
pub const MAX_ASSERTION_BYTES: usize = 8 * 1024;

/// Validation failure for a bounded provider value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BoundedValueError {
    /// A required string was empty.
    #[error("value must not be empty")]
    Empty,
    /// A value exceeded its byte budget.
    #[error("value is {actual} bytes; maximum is {max}")]
    TooLong {
        /// Configured maximum byte length.
        max: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// A vector exceeded its element budget.
    #[error("collection has {actual} elements; maximum is {max}")]
    TooManyItems {
        /// Configured maximum element count.
        max: usize,
        /// Observed element count.
        actual: usize,
    },
}

/// A non-empty UTF-8 string whose serialized representation is byte-bounded.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedString<const MAX_BYTES: usize>(String);

impl<const MAX_BYTES: usize> BoundedString<MAX_BYTES> {
    /// Validates and constructs a bounded string without trimming or rewriting it.
    pub fn new(value: impl Into<String>) -> Result<Self, BoundedValueError> {
        let value = value.into();
        if value.is_empty() {
            return Err(BoundedValueError::Empty);
        }
        if value.len() > MAX_BYTES {
            return Err(BoundedValueError::TooLong {
                max: MAX_BYTES,
                actual: value.len(),
            });
        }
        Ok(Self(value))
    }

    /// Returns the validated string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the validated string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<const MAX_BYTES: usize> fmt::Debug for BoundedString<MAX_BYTES> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("BoundedString")
            .field(&self.0)
            .finish()
    }
}

impl<const MAX_BYTES: usize> fmt::Display for BoundedString<MAX_BYTES> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<const MAX_BYTES: usize> AsRef<str> for BoundedString<MAX_BYTES> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const MAX_BYTES: usize> TryFrom<String> for BoundedString<MAX_BYTES> {
    type Error = BoundedValueError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<const MAX_BYTES: usize> Serialize for BoundedString<MAX_BYTES> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de, const MAX_BYTES: usize> Deserialize<'de> for BoundedString<MAX_BYTES> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// A vector whose serialized representation has a fixed element-count budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedVec<T, const MAX_ITEMS: usize>(Vec<T>);

impl<T, const MAX_ITEMS: usize> BoundedVec<T, MAX_ITEMS> {
    /// Validates and constructs a bounded vector.
    pub fn new(values: Vec<T>) -> Result<Self, BoundedValueError> {
        if values.len() > MAX_ITEMS {
            return Err(BoundedValueError::TooManyItems {
                max: MAX_ITEMS,
                actual: values.len(),
            });
        }
        Ok(Self(values))
    }

    /// Returns the validated values as a slice.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// Consumes the wrapper and returns the validated vector.
    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX_ITEMS: usize> Default for BoundedVec<T, MAX_ITEMS> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX_ITEMS: usize> Deref for BoundedVec<T, MAX_ITEMS> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<T, const MAX_ITEMS: usize> TryFrom<Vec<T>> for BoundedVec<T, MAX_ITEMS> {
    type Error = BoundedValueError;

    fn try_from(values: Vec<T>) -> Result<Self, Self::Error> {
        Self::new(values)
    }
}

impl<T: Serialize, const MAX_ITEMS: usize> Serialize for BoundedVec<T, MAX_ITEMS> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, const MAX_ITEMS: usize> Deserialize<'de>
    for BoundedVec<T, MAX_ITEMS>
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let values = Vec::<T>::deserialize(deserializer)?;
        Self::new(values).map_err(serde::de::Error::custom)
    }
}

/// A bounded bearer-like assertion that zeroizes memory and redacts debug output.
pub struct OpaqueAssertion(Zeroizing<String>);

impl OpaqueAssertion {
    /// Validates and wraps an assertion without parsing or logging its contents.
    pub fn new(value: impl Into<String>) -> Result<Self, BoundedValueError> {
        let value = value.into();
        if value.is_empty() {
            return Err(BoundedValueError::Empty);
        }
        if value.len() > MAX_ASSERTION_BYTES {
            return Err(BoundedValueError::TooLong {
                max: MAX_ASSERTION_BYTES,
                actual: value.len(),
            });
        }
        Ok(Self(Zeroizing::new(value)))
    }

    /// Deliberately exposes the assertion to the configured principal resolver.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl Clone for OpaqueAssertion {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_string()))
    }
}

impl fmt::Debug for OpaqueAssertion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OpaqueAssertion([REDACTED])")
    }
}

impl PartialEq for OpaqueAssertion {
    fn eq(&self, other: &Self) -> bool {
        self.expose() == other.expose()
    }
}

impl Eq for OpaqueAssertion {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_string_checks_construction_and_deserialization() {
        type Tiny = BoundedString<3>;

        assert_eq!(Tiny::new(""), Err(BoundedValueError::Empty));
        assert!(Tiny::new("abc").is_ok());
        assert_eq!(
            Tiny::new("abcd"),
            Err(BoundedValueError::TooLong { max: 3, actual: 4 })
        );
        assert!(serde_json::from_str::<Tiny>("\"abcd\"").is_err());
    }

    #[test]
    fn bounded_vector_checks_construction_and_deserialization() {
        type Pair = BoundedVec<u8, 2>;

        assert!(Pair::new(vec![1, 2]).is_ok());
        assert_eq!(
            Pair::new(vec![1, 2, 3]),
            Err(BoundedValueError::TooManyItems { max: 2, actual: 3 })
        );
        assert!(serde_json::from_str::<Pair>("[1,2,3]").is_err());
    }

    #[test]
    fn opaque_assertion_is_bounded_and_debug_redacted() {
        let assertion = OpaqueAssertion::new("single-use-secret").unwrap();

        assert_eq!(assertion.expose(), "single-use-secret");
        assert_eq!(format!("{assertion:?}"), "OpaqueAssertion([REDACTED])");
        assert!(OpaqueAssertion::new("x".repeat(MAX_ASSERTION_BYTES + 1)).is_err());
    }
}
