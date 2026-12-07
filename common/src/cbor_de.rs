//! Compact, zero-copy CBOR (RFC 8949) Serde deserializer optimized for minimal
//! WebAssembly code size.
//!
//! `ciborium::de::Deserializer` routes most Serde data types through
//! `forward_to_deserialize_any!`, causing LLVM to monomorphize a ~10-15 KiB
//! generic CBOR state machine for every struct and collection `Visitor`. Across
//! Fora's contract and UI types that accounts for 25-33% of total WASM code.
//!
//! This module keeps all wire-level CBOR parsing in non-generic `#[inline(never)]`
//! methods on [`SliceCborDecoder`] and implements each concrete
//! `serde::Deserializer::deserialize_*` directly, producing wire-identical
//! decoding with a fraction of the monomorphized code size.

use serde::de::{self, DeserializeOwned, DeserializeSeed, Visitor};
use std::borrow::Cow;
use std::fmt;

/// Maximum nesting depth matching `ciborium::de`'s stack-overflow protection.
const MAX_DEPTH: u8 = 128;

/// Error returned by [`SliceCborDecoder`].
#[derive(Debug)]
pub struct CborDeError(String);

impl CborDeError {
    #[cold]
    #[inline(never)]
    fn msg(s: &'static str) -> Self {
        Self(s.to_string())
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for CborDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CborDeError {}

impl de::Error for CborDeError {
    #[cold]
    #[inline(never)]
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

/// Decode a single CBOR value from `bytes`, rejecting trailing bytes.
pub fn decode_slice_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut decoder = SliceCborDecoder::new(bytes);
    let value = T::deserialize(&mut decoder).map_err(CborDeError::into_string)?;
    if !decoder.input.is_empty() {
        return Err(format!(
            "unexpected {} trailing byte(s) after CBOR value",
            decoder.input.len()
        ));
    }
    Ok(value)
}

/// Decode a CBOR value from the prefix of `bytes` (matches `ciborium::from_reader(slice)`).
pub fn decode_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut decoder = SliceCborDecoder::new(bytes);
    T::deserialize(&mut decoder).map_err(CborDeError::into_string)
}

/// Non-generic wire-level CBOR decoder over a borrowed byte slice.
pub struct SliceCborDecoder<'de> {
    input: &'de [u8],
    depth: u8,
    pending_u8: Option<u8>,
}

enum SeqMode<'de> {
    Definite(usize),
    Indefinite,
    Bytes { bytes: Cow<'de, [u8]>, pos: usize },
}

impl<'de> SliceCborDecoder<'de> {
    pub fn new(input: &'de [u8]) -> Self {
        Self {
            input,
            depth: 0,
            pending_u8: None,
        }
    }

    #[inline(never)]
    fn peek_byte(&self) -> Result<u8, CborDeError> {
        self.input
            .first()
            .copied()
            .ok_or_else(|| CborDeError::msg("unexpected end of CBOR input"))
    }

    #[inline(never)]
    fn read_byte(&mut self) -> Result<u8, CborDeError> {
        let (&b, rest) = self
            .input
            .split_first()
            .ok_or_else(|| CborDeError::msg("unexpected end of CBOR input"))?;
        self.input = rest;
        Ok(b)
    }

    #[inline(never)]
    fn read_exact(&mut self, len: usize) -> Result<&'de [u8], CborDeError> {
        if len > self.input.len() {
            return Err(CborDeError::msg("unexpected end of CBOR input"));
        }
        let (head, tail) = self.input.split_at(len);
        self.input = tail;
        Ok(head)
    }

    /// Read a CBOR initial byte and its definite argument (ai 0..=27).
    /// Returns `(major, Some(arg))` for definite items or `(major, None)` for ai == 31.
    #[inline(never)]
    fn read_head(&mut self) -> Result<(u8, Option<u64>), CborDeError> {
        let initial = self.read_byte()?;
        let major = initial >> 5;
        let ai = initial & 0x1f;
        let arg = match ai {
            0..=23 => Some(ai as u64),
            24 => Some(self.read_byte()? as u64),
            25 => {
                let b = self.read_exact(2)?;
                Some(u16::from_be_bytes([b[0], b[1]]) as u64)
            }
            26 => {
                let b = self.read_exact(4)?;
                Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
            }
            27 => {
                let b = self.read_exact(8)?;
                Some(u64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            }
            31 => None,
            _ => return Err(CborDeError::msg("invalid CBOR additional info")),
        };
        Ok((major, arg))
    }

    #[inline(never)]
    fn enter_depth(&mut self) -> Result<(), CborDeError> {
        if self.depth >= MAX_DEPTH {
            return Err(CborDeError::msg("CBOR recursion limit exceeded"));
        }
        self.depth += 1;
        Ok(())
    }

    #[inline]
    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Skip any transparent CBOR tags (major type 6), enforcing the depth limit.
    #[inline(never)]
    fn skip_tags(&mut self) -> Result<(), CborDeError> {
        if self.pending_u8.is_some() {
            return Err(CborDeError::msg(
                "unexpected type while reading CBOR byte string element",
            ));
        }
        let mut skipped = 0u8;
        while let Ok(b) = self.peek_byte() {
            if (b >> 5) != 6 {
                break;
            }
            if self.depth.saturating_add(skipped) >= MAX_DEPTH {
                return Err(CborDeError::msg("CBOR tag recursion limit exceeded"));
            }
            let (_, arg) = self.read_head()?;
            if arg.is_none() {
                return Err(CborDeError::msg("indefinite-length CBOR tag is invalid"));
            }
            skipped += 1;
        }
        Ok(())
    }

    #[inline(never)]
    fn peek_major_after_tags(&mut self) -> Result<u8, CborDeError> {
        self.skip_tags()?;
        Ok(self.peek_byte()? >> 5)
    }

    #[inline(never)]
    fn read_u64(&mut self) -> Result<u64, CborDeError> {
        if let Some(b) = self.pending_u8.take() {
            return Ok(b as u64);
        }
        self.skip_tags()?;
        let (major, arg) = self.read_head()?;
        match (major, arg) {
            (0, Some(v)) => Ok(v),
            _ => Err(CborDeError::msg("expected unsigned CBOR integer")),
        }
    }

    #[inline(never)]
    fn read_i64(&mut self) -> Result<i64, CborDeError> {
        if let Some(b) = self.pending_u8.take() {
            return Ok(b as i64);
        }
        self.skip_tags()?;
        let (major, arg) = self.read_head()?;
        match (major, arg) {
            (0, Some(v)) => i64::try_from(v)
                .map_err(|_| CborDeError::msg("CBOR integer overflows i64")),
            (1, Some(v)) => {
                if v <= i64::MAX as u64 {
                    Ok(-(v as i64) - 1)
                } else {
                    Err(CborDeError::msg("CBOR negative integer underflows i64"))
                }
            }
            _ => Err(CborDeError::msg("expected signed CBOR integer")),
        }
    }

    #[inline(never)]
    fn read_bignum_u128(&mut self) -> Result<u128, CborDeError> {
        let bytes = self.read_bytes_raw()?;
        let mut acc = 0u128;
        for &b in bytes.as_ref() {
            acc = acc
                .checked_mul(256)
                .ok_or_else(|| CborDeError::msg("CBOR bignum overflows u128"))?
                | (b as u128);
        }
        Ok(acc)
    }

    #[inline(never)]
    fn read_u128(&mut self) -> Result<u128, CborDeError> {
        if let Some(b) = self.pending_u8.take() {
            return Ok(b as u128);
        }
        let mut skipped = 0u8;
        loop {
            let (major, arg) = self.read_head()?;
            match (major, arg) {
                (0, Some(v)) => return Ok(v as u128),
                (6, Some(2)) => return self.read_bignum_u128(),
                (6, Some(_)) => {
                    if self.depth.saturating_add(skipped) >= MAX_DEPTH {
                        return Err(CborDeError::msg("CBOR tag recursion limit exceeded"));
                    }
                    skipped += 1;
                }
                _ => return Err(CborDeError::msg("expected CBOR u128 integer")),
            }
        }
    }

    #[inline(never)]
    fn read_i128(&mut self) -> Result<i128, CborDeError> {
        if let Some(b) = self.pending_u8.take() {
            return Ok(b as i128);
        }
        let mut skipped = 0u8;
        loop {
            let (major, arg) = self.read_head()?;
            match (major, arg) {
                (0, Some(v)) => return Ok(v as i128),
                (1, Some(v)) => return Ok(-(v as i128) - 1),
                (6, Some(2)) => {
                    let v = self.read_bignum_u128()?;
                    return i128::try_from(v)
                        .map_err(|_| CborDeError::msg("CBOR bignum overflows i128"));
                }
                (6, Some(3)) => {
                    let v = self.read_bignum_u128()?;
                    if v <= i128::MAX as u128 {
                        return Ok(-(v as i128) - 1);
                    }
                    return Err(CborDeError::msg("CBOR negative bignum underflows i128"));
                }
                (6, Some(_)) => {
                    if self.depth.saturating_add(skipped) >= MAX_DEPTH {
                        return Err(CborDeError::msg("CBOR tag recursion limit exceeded"));
                    }
                    skipped += 1;
                }
                _ => return Err(CborDeError::msg("expected CBOR i128 integer")),
            }
        }
    }

    #[inline(never)]
    fn read_bool(&mut self) -> Result<bool, CborDeError> {
        self.skip_tags()?;
        match self.read_byte()? {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => Err(CborDeError::msg("expected CBOR boolean")),
        }
    }

    #[inline(never)]
    fn read_f64(&mut self) -> Result<f64, CborDeError> {
        self.skip_tags()?;
        let initial = self.read_byte()?;
        match initial {
            0xf9 => {
                let b = self.read_exact(2)?;
                Ok(decode_f16(u16::from_be_bytes([b[0], b[1]])))
            }
            0xfa => {
                let b = self.read_exact(4)?;
                Ok(f32::from_bits(u32::from_be_bytes([b[0], b[1], b[2], b[3]])) as f64)
            }
            0xfb => {
                let b = self.read_exact(8)?;
                Ok(f64::from_bits(u64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ])))
            }
            other => {
                // Allow integer-to-float coercion matching ciborium.
                let major = other >> 5;
                let ai = other & 0x1f;
                let arg = match ai {
                    0..=23 => ai as u64,
                    24 => self.read_byte()? as u64,
                    25 => {
                        let b = self.read_exact(2)?;
                        u16::from_be_bytes([b[0], b[1]]) as u64
                    }
                    26 => {
                        let b = self.read_exact(4)?;
                        u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64
                    }
                    27 => {
                        let b = self.read_exact(8)?;
                        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                    }
                    _ => return Err(CborDeError::msg("expected CBOR float")),
                };
                match major {
                    0 => Ok(arg as f64),
                    1 => Ok(-1.0 - (arg as f64)),
                    _ => Err(CborDeError::msg("expected CBOR float")),
                }
            }
        }
    }

    /// Read major type 2 byte string (definite zero-copy or indefinite concatenated).
    #[inline(never)]
    fn read_bytes_raw(&mut self) -> Result<Cow<'de, [u8]>, CborDeError> {
        let (major, arg) = self.read_head()?;
        if major != 2 {
            return Err(CborDeError::msg("expected CBOR byte string"));
        }
        match arg {
            Some(len) => {
                let len = usize::try_from(len)
                    .map_err(|_| CborDeError::msg("CBOR byte string length overflow"))?;
                Ok(Cow::Borrowed(self.read_exact(len)?))
            }
            None => {
                let mut out = Vec::new();
                loop {
                    if self.peek_byte()? == 0xff {
                        self.read_byte()?;
                        return Ok(Cow::Owned(out));
                    }
                    let (cmaj, carg) = self.read_head()?;
                    if cmaj != 2 {
                        return Err(CborDeError::msg(
                            "non-byte chunk inside indefinite CBOR byte string",
                        ));
                    }
                    let clen = carg
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| CborDeError::msg("nested indefinite CBOR byte string"))?;
                    out.extend_from_slice(self.read_exact(clen)?);
                }
            }
        }
    }

    /// Read bytes from either major type 2 (byte string) or major type 4 (array of u8).
    #[inline(never)]
    fn read_bytes_or_u8_array(&mut self) -> Result<Cow<'de, [u8]>, CborDeError> {
        self.skip_tags()?;
        let major = self.peek_byte()? >> 5;
        if major == 2 {
            return self.read_bytes_raw();
        }
        if major == 4 {
            let (_, arg) = self.read_head()?;
            match arg {
                Some(len) => {
                    let len = usize::try_from(len)
                        .map_err(|_| CborDeError::msg("CBOR array length overflow"))?;
                    let mut out = Vec::with_capacity(len.min(4096));
                    for _ in 0..len {
                        let v = self.read_u64()?;
                        let b = u8::try_from(v)
                            .map_err(|_| CborDeError::msg("CBOR byte array element > 255"))?;
                        out.push(b);
                    }
                    return Ok(Cow::Owned(out));
                }
                None => {
                    let mut out = Vec::new();
                    loop {
                        if self.peek_byte()? == 0xff {
                            self.read_byte()?;
                            return Ok(Cow::Owned(out));
                        }
                        let v = self.read_u64()?;
                        let b = u8::try_from(v)
                            .map_err(|_| CborDeError::msg("CBOR byte array element > 255"))?;
                        out.push(b);
                    }
                }
            }
        }
        Err(CborDeError::msg("expected CBOR byte string or byte array"))
    }

    #[inline(never)]
    fn read_str(&mut self) -> Result<Cow<'de, str>, CborDeError> {
        self.skip_tags()?;
        let (major, arg) = self.read_head()?;
        if major != 3 {
            return Err(CborDeError::msg("expected CBOR text string"));
        }
        match arg {
            Some(len) => {
                let len = usize::try_from(len)
                    .map_err(|_| CborDeError::msg("CBOR text string length overflow"))?;
                let bytes = self.read_exact(len)?;
                let s = std::str::from_utf8(bytes)
                    .map_err(|_| CborDeError::msg("invalid UTF-8 in CBOR text string"))?;
                Ok(Cow::Borrowed(s))
            }
            None => {
                let mut out = String::new();
                loop {
                    if self.peek_byte()? == 0xff {
                        self.read_byte()?;
                        return Ok(Cow::Owned(out));
                    }
                    let (cmaj, carg) = self.read_head()?;
                    if cmaj != 3 {
                        return Err(CborDeError::msg(
                            "non-text chunk inside indefinite CBOR text string",
                        ));
                    }
                    let clen = carg
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| CborDeError::msg("nested indefinite CBOR text string"))?;
                    let chunk = std::str::from_utf8(self.read_exact(clen)?)
                        .map_err(|_| CborDeError::msg("invalid UTF-8 in CBOR text chunk"))?;
                    out.push_str(chunk);
                }
            }
        }
    }

    #[inline(never)]
    fn read_char(&mut self) -> Result<char, CborDeError> {
        let s = self.read_str()?;
        let mut chars = s.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => Ok(c),
            _ => Err(CborDeError::msg("expected single-character CBOR string")),
        }
    }

    #[inline(never)]
    fn read_unit(&mut self) -> Result<(), CborDeError> {
        self.skip_tags()?;
        match self.read_byte()? {
            0xf6 | 0xf7 => Ok(()),
            0x80 => Ok(()),
            _ => Err(CborDeError::msg("expected CBOR null for unit")),
        }
    }

    #[inline(never)]
    fn try_read_null(&mut self) -> Result<bool, CborDeError> {
        self.skip_tags()?;
        let b = self.peek_byte()?;
        if b == 0xf6 || b == 0xf7 {
            self.read_byte()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[inline(never)]
    fn enter_seq(&mut self) -> Result<SeqMode<'de>, CborDeError> {
        self.skip_tags()?;
        let major = self.peek_byte()? >> 5;
        if major == 2 {
            let bytes = self.read_bytes_raw()?;
            return Ok(SeqMode::Bytes { bytes, pos: 0 });
        }
        let (major, arg) = self.read_head()?;
        if major != 4 {
            return Err(CborDeError::msg("expected CBOR array"));
        }
        self.enter_depth()?;
        match arg {
            Some(len) => {
                let len = usize::try_from(len)
                    .map_err(|_| CborDeError::msg("CBOR array length overflow"))?;
                Ok(SeqMode::Definite(len))
            }
            None => Ok(SeqMode::Indefinite),
        }
    }

    #[inline(never)]
    fn enter_map(&mut self) -> Result<Option<usize>, CborDeError> {
        self.skip_tags()?;
        let (major, arg) = self.read_head()?;
        if major != 5 {
            return Err(CborDeError::msg("expected CBOR map"));
        }
        self.enter_depth()?;
        match arg {
            Some(len) => {
                let len = usize::try_from(len)
                    .map_err(|_| CborDeError::msg("CBOR map length overflow"))?;
                Ok(Some(len))
            }
            None => Ok(None),
        }
    }

    #[inline(never)]
    fn check_indefinite_break(&mut self) -> Result<bool, CborDeError> {
        if self.peek_byte()? == 0xff {
            self.read_byte()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Skip one complete CBOR item without allocating, enforcing `MAX_DEPTH`.
    #[inline(never)]
    fn skip_value(&mut self) -> Result<(), CborDeError> {
        if self.pending_u8.take().is_some() {
            return Ok(());
        }
        self.enter_depth()?;
        let res = self.skip_value_inner();
        self.leave_depth();
        res
    }

    /// Verify a CBOR sequence finished cleanly (no unconsumed elements/bytes and
    /// trailing `0xff` break consumed for fixed-length tuples/arrays).
    #[inline(never)]
    fn finish_seq(&mut self, mode: SeqMode<'de>) -> Result<(), CborDeError> {
        match mode {
            SeqMode::Definite(0) => Ok(()),
            SeqMode::Definite(_) => Err(CborDeError::msg("trailing elements in CBOR sequence")),
            SeqMode::Bytes { bytes, pos } => {
                if pos == bytes.len() {
                    Ok(())
                } else {
                    Err(CborDeError::msg("trailing bytes in CBOR byte string"))
                }
            }
            SeqMode::Indefinite => {
                if self.check_indefinite_break()? {
                    Ok(())
                } else {
                    Err(CborDeError::msg(
                        "trailing elements in indefinite CBOR sequence",
                    ))
                }
            }
        }
    }

    fn skip_value_inner(&mut self) -> Result<(), CborDeError> {
        let (major, arg) = self.read_head()?;
        match major {
            0 | 1 => {
                if arg.is_none() {
                    return Err(CborDeError::msg("indefinite CBOR integer is invalid"));
                }
                Ok(())
            }
            2 | 3 => match arg {
                Some(len) => {
                    let len = usize::try_from(len)
                        .map_err(|_| CborDeError::msg("CBOR string length overflow"))?;
                    let slice = self.read_exact(len)?;
                    if major == 3 && std::str::from_utf8(slice).is_err() {
                        return Err(CborDeError::msg("invalid UTF-8 in skipped CBOR string"));
                    }
                    Ok(())
                }
                None => loop {
                    if self.check_indefinite_break()? {
                        return Ok(());
                    }
                    let (cmaj, carg) = self.read_head()?;
                    if cmaj != major {
                        return Err(CborDeError::msg("mismatched chunk in indefinite string"));
                    }
                    let clen = carg
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| CborDeError::msg("nested indefinite string"))?;
                    let slice = self.read_exact(clen)?;
                    if major == 3 && std::str::from_utf8(slice).is_err() {
                        return Err(CborDeError::msg("invalid UTF-8 in skipped CBOR chunk"));
                    }
                },
            },
            4 => match arg {
                Some(len) => {
                    let len = usize::try_from(len)
                        .map_err(|_| CborDeError::msg("CBOR array length overflow"))?;
                    for _ in 0..len {
                        self.skip_value()?;
                    }
                    Ok(())
                }
                None => loop {
                    if self.check_indefinite_break()? {
                        return Ok(());
                    }
                    self.skip_value()?;
                },
            },
            5 => match arg {
                Some(len) => {
                    let len = usize::try_from(len)
                        .map_err(|_| CborDeError::msg("CBOR map length overflow"))?;
                    for _ in 0..len {
                        self.skip_value()?;
                        self.skip_value()?;
                    }
                    Ok(())
                }
                None => loop {
                    if self.check_indefinite_break()? {
                        return Ok(());
                    }
                    self.skip_value()?;
                    self.skip_value()?;
                },
            },
            6 => {
                if arg.is_none() {
                    return Err(CborDeError::msg("indefinite CBOR tag is invalid"));
                }
                self.skip_value()
            }
            7 => {
                if arg.is_none() {
                    return Err(CborDeError::msg("unexpected CBOR break byte"));
                }
                Ok(())
            }
            _ => unreachable!(),
        }
    }
}

/// IEEE 754 binary16 (half-precision float) to f64.
#[inline(never)]
fn decode_f16(bits: u16) -> f64 {
    let sign = ((bits >> 15) & 1) as u64;
    let exp = ((bits >> 10) & 0x1f) as i32;
    let mant = (bits & 0x03ff) as u64;
    let f64_bits = if exp == 0 {
        if mant == 0 {
            sign << 63
        } else {
            let mut m = mant;
            let mut e = -14i32;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03ff;
            (sign << 63) | (((e + 1023) as u64) << 52) | (m << 42)
        }
    } else if exp == 31 {
        (sign << 63) | (0x7ffu64 << 52) | (mant << 42)
    } else {
        (sign << 63) | (((exp - 15 + 1023) as u64) << 52) | (mant << 42)
    };
    f64::from_bits(f64_bits)
}

struct CborSeqAccess<'a, 'b, 'de> {
    de: &'a mut SliceCborDecoder<'de>,
    mode: &'b mut SeqMode<'de>,
}

impl<'de, 'a, 'b> de::SeqAccess<'de> for CborSeqAccess<'a, 'b, 'de> {
    type Error = CborDeError;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        match &mut *self.mode {
            SeqMode::Definite(rem) => {
                if *rem == 0 {
                    return Ok(None);
                }
                *rem -= 1;
                seed.deserialize(&mut *self.de).map(Some)
            }
            SeqMode::Indefinite => {
                if self.de.check_indefinite_break()? {
                    *self.mode = SeqMode::Definite(0);
                    return Ok(None);
                }
                seed.deserialize(&mut *self.de).map(Some)
            }
            SeqMode::Bytes { bytes, pos } => {
                let slice = bytes.as_ref();
                if *pos >= slice.len() {
                    return Ok(None);
                }
                let b = slice[*pos];
                *pos += 1;
                self.de.pending_u8 = Some(b);
                let res = seed.deserialize(&mut *self.de);
                self.de.pending_u8 = None;
                res.map(Some)
            }
        }
    }

    fn size_hint(&self) -> Option<usize> {
        match &*self.mode {
            SeqMode::Definite(n) => Some((*n).min(self.de.input.len()).min(4096)),
            SeqMode::Indefinite => None,
            SeqMode::Bytes { bytes, pos } => {
                Some(bytes.len().saturating_sub(*pos).min(4096))
            }
        }
    }
}

struct CborMapAccess<'a, 'de> {
    de: &'a mut SliceCborDecoder<'de>,
    remaining: Option<usize>,
}

impl<'de, 'a> de::MapAccess<'de> for CborMapAccess<'a, 'de> {
    type Error = CborDeError;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        match &mut self.remaining {
            Some(rem) => {
                if *rem == 0 {
                    return Ok(None);
                }
                *rem -= 1;
                seed.deserialize(&mut *self.de).map(Some)
            }
            None => {
                if self.de.check_indefinite_break()? {
                    self.remaining = Some(0);
                    return Ok(None);
                }
                seed.deserialize(&mut *self.de).map(Some)
            }
        }
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        seed.deserialize(&mut *self.de)
    }

    fn size_hint(&self) -> Option<usize> {
        self.remaining
            .map(|n| n.min(self.de.input.len() / 2).min(4096))
    }
}

enum EnumMode {
    Unit,
    DefiniteMap,
    IndefiniteMap,
}

struct CborEnumAccess<'a, 'de> {
    de: &'a mut SliceCborDecoder<'de>,
    mode: EnumMode,
}

impl<'de, 'a> de::EnumAccess<'de> for CborEnumAccess<'a, 'de> {
    type Error = CborDeError;
    type Variant = Self;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let val = seed.deserialize(&mut *self.de)?;
        Ok((val, self))
    }
}

impl<'de, 'a> de::VariantAccess<'de> for CborEnumAccess<'a, 'de> {
    type Error = CborDeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        match self.mode {
            EnumMode::Unit => Ok(()),
            EnumMode::DefiniteMap => self.de.read_unit(),
            EnumMode::IndefiniteMap => {
                self.de.read_unit()?;
                if !self.de.check_indefinite_break()? {
                    return Err(CborDeError::msg("trailing entry in CBOR enum map"));
                }
                Ok(())
            }
        }
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        if matches!(self.mode, EnumMode::Unit) {
            return Err(CborDeError::msg("expected map for newtype CBOR enum variant"));
        }
        let val = seed.deserialize(&mut *self.de)?;
        if matches!(self.mode, EnumMode::IndefiniteMap) && !self.de.check_indefinite_break()? {
            return Err(CborDeError::msg("trailing entry in CBOR enum map"));
        }
        Ok(val)
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if matches!(self.mode, EnumMode::Unit) {
            return Err(CborDeError::msg("expected map for tuple CBOR enum variant"));
        }
        let val = de::Deserializer::deserialize_tuple(&mut *self.de, len, visitor)?;
        if matches!(self.mode, EnumMode::IndefiniteMap) && !self.de.check_indefinite_break()? {
            return Err(CborDeError::msg("trailing entry in CBOR enum map"));
        }
        Ok(val)
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if matches!(self.mode, EnumMode::Unit) {
            return Err(CborDeError::msg("expected map for struct CBOR enum variant"));
        }
        let val = de::Deserializer::deserialize_struct(&mut *self.de, "", fields, visitor)?;
        if matches!(self.mode, EnumMode::IndefiniteMap) && !self.de.check_indefinite_break()? {
            return Err(CborDeError::msg("trailing entry in CBOR enum map"));
        }
        Ok(val)
    }
}

impl<'de> de::Deserializer<'de> for &mut SliceCborDecoder<'de> {
    type Error = CborDeError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if let Some(b) = self.pending_u8.take() {
            return visitor.visit_u8(b);
        }
        // Preserve CBOR bignum tags (2 = positive, 3 = negative) before skipping other tags.
        let mut skipped = 0u8;
        while let Ok(b) = self.peek_byte() {
            if (b >> 5) != 6 {
                break;
            }
            if b == 0xc2 {
                return self.deserialize_u128(visitor);
            }
            if b == 0xc3 {
                return self.deserialize_i128(visitor);
            }
            if self.depth.saturating_add(skipped) >= MAX_DEPTH {
                return Err(CborDeError::msg("CBOR tag recursion limit exceeded"));
            }
            let (_, arg) = self.read_head()?;
            if arg.is_none() {
                return Err(CborDeError::msg("indefinite-length CBOR tag is invalid"));
            }
            skipped += 1;
        }
        let b = self.peek_byte()?;
        match b >> 5 {
            0 => self.deserialize_u64(visitor),
            1 => {
                let v = self.read_i128()?;
                if let Ok(v64) = i64::try_from(v) {
                    visitor.visit_i64(v64)
                } else {
                    visitor.visit_i128(v)
                }
            }
            2 => self.deserialize_bytes(visitor),
            3 => self.deserialize_str(visitor),
            4 => self.deserialize_seq(visitor),
            5 => self.deserialize_map(visitor),
            7 => match b {
                0xf4 | 0xf5 => self.deserialize_bool(visitor),
                0xf6 | 0xf7 => self.deserialize_unit(visitor),
                0xf9..=0xfb => self.deserialize_f64(visitor),
                _ => Err(CborDeError::msg("unsupported CBOR simple value")),
            },
            _ => Err(CborDeError::msg("unexpected CBOR major type")),
        }
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_bool(self.read_bool()?)
    }

    fn deserialize_i8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let v = i8::try_from(self.read_i64()?)
            .map_err(|_| CborDeError::msg("CBOR integer overflows i8"))?;
        visitor.visit_i8(v)
    }

    fn deserialize_i16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let v = i16::try_from(self.read_i64()?)
            .map_err(|_| CborDeError::msg("CBOR integer overflows i16"))?;
        visitor.visit_i16(v)
    }

    fn deserialize_i32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let v = i32::try_from(self.read_i64()?)
            .map_err(|_| CborDeError::msg("CBOR integer overflows i32"))?;
        visitor.visit_i32(v)
    }

    fn deserialize_i64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_i64(self.read_i64()?)
    }

    fn deserialize_i128<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_i128(self.read_i128()?)
    }

    fn deserialize_u8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let v = u8::try_from(self.read_u64()?)
            .map_err(|_| CborDeError::msg("CBOR integer overflows u8"))?;
        visitor.visit_u8(v)
    }

    fn deserialize_u16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let v = u16::try_from(self.read_u64()?)
            .map_err(|_| CborDeError::msg("CBOR integer overflows u16"))?;
        visitor.visit_u16(v)
    }

    fn deserialize_u32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let v = u32::try_from(self.read_u64()?)
            .map_err(|_| CborDeError::msg("CBOR integer overflows u32"))?;
        visitor.visit_u32(v)
    }

    fn deserialize_u64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_u64(self.read_u64()?)
    }

    fn deserialize_u128<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_u128(self.read_u128()?)
    }

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_f32(self.read_f64()? as f32)
    }

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_f64(self.read_f64()?)
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_char(self.read_char()?)
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self.read_str()? {
            Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self.read_bytes_or_u8_array()? {
            Cow::Borrowed(b) => visitor.visit_borrowed_bytes(b),
            Cow::Owned(b) => visitor.visit_byte_buf(b),
        }
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if self.try_read_null()? {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.read_unit()?;
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let mut mode = self.enter_seq()?;
        let track_depth = !matches!(mode, SeqMode::Bytes { .. });
        let res = visitor.visit_seq(CborSeqAccess {
            de: self,
            mode: &mut mode,
        });
        let finish = if res.is_ok() {
            self.finish_seq(mode)
        } else {
            Ok(())
        };
        if track_depth {
            self.leave_depth();
        }
        finish?;
        res
    }

    fn deserialize_tuple<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let remaining = self.enter_map()?;
        let res = visitor.visit_map(CborMapAccess {
            de: self,
            remaining,
        });
        self.leave_depth();
        res
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let (mode, track_depth) = match self.peek_major_after_tags()? {
            3 => (EnumMode::Unit, false),
            5 => match self.enter_map()? {
                Some(1) => (EnumMode::DefiniteMap, true),
                None => (EnumMode::IndefiniteMap, true),
                Some(_) => {
                    self.leave_depth();
                    return Err(CborDeError::msg("expected 1-entry CBOR map for enum"));
                }
            },
            _ => return Err(CborDeError::msg("expected CBOR string or map for enum")),
        };
        let res = visitor.visit_enum(CborEnumAccess { de: self, mode });
        if track_depth {
            self.leave_depth();
        }
        res
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self.peek_major_after_tags()? {
            3 => self.deserialize_str(visitor),
            0 => self.deserialize_u64(visitor),
            2 => self.deserialize_bytes(visitor),
            _ => self.deserialize_str(visitor),
        }
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_value()?;
        visitor.visit_unit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    enum SampleEnum {
        Unit,
        Newtype(u64),
        Tuple(i64, String),
        Struct { flag: bool, bytes: serde_bytes::ByteBuf },
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct SamplePayload {
        b: bool,
        u: u128,
        i: i128,
        f: f64,
        c: char,
        s: String,
        opt_some: Option<u32>,
        opt_none: Option<u32>,
        arr: [u8; 4],
        map: BTreeMap<String, SampleEnum>,
    }

    #[test]
    fn roundtrips_complex_payload_matching_ciborium() {
        let mut map = BTreeMap::new();
        map.insert("a".into(), SampleEnum::Unit);
        map.insert("b".into(), SampleEnum::Newtype(u64::MAX));
        map.insert("c".into(), SampleEnum::Tuple(i64::MIN, "hello 🌐".into()));
        map.insert(
            "d".into(),
            SampleEnum::Struct {
                flag: true,
                bytes: serde_bytes::ByteBuf::from(vec![0, 1, 255]),
            },
        );
        let original = SamplePayload {
            b: true,
            u: (u64::MAX as u128) + 42,
            i: -(u64::MAX as i128) - 99,
            f: 2.75,
            c: '🦀',
            s: "Fora CBOR test".into(),
            opt_some: Some(123456),
            opt_none: None,
            arr: [10, 20, 30, 40],
            map,
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&original, &mut bytes).unwrap();
        let via_ciborium: SamplePayload = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        let via_slice: SamplePayload = decode_slice_exact(&bytes).unwrap();
        assert_eq!(via_slice, original);
        assert_eq!(via_slice, via_ciborium);
    }

    #[test]
    fn rejects_trailing_bytes_depth_bombs_and_forged_lengths() {
        // Trailing bytes rejected by decode_slice_exact
        assert!(decode_slice_exact::<u64>(&[0x01, 0x02]).is_err());
        // Deeply nested array bomb (> MAX_DEPTH) rejected cleanly
        let mut bomb = vec![0x81u8; 200];
        bomb.push(0x00);
        assert!(decode_slice_exact::<serde::de::IgnoredAny>(&bomb).is_err());
        // Forged 4 GiB array length in 5-byte payload fails immediately without OOM
        assert!(decode_slice_exact::<Vec<u8>>(&[0x9a, 0xff, 0xff, 0xff, 0xff]).is_err());
        // Huge tag prefix bomb on u128 rejected cleanly
        let mut tag_bomb = vec![0xc0u8; 200];
        tag_bomb.push(0x01);
        assert!(decode_slice_exact::<u128>(&tag_bomb).is_err());
        // Invalid UTF-8 in text string rejected
        assert!(decode_slice_exact::<String>(&[0x62, 0xff, 0xfe]).is_err());

        // Bignum > u128::MAX (2^128 = 0xc2, 0x51, 0x01, 0x00*16) must error, not wrap to 0.
        let mut big = vec![0xc2u8, 0x51, 0x01];
        big.extend_from_slice(&[0u8; 16]);
        assert!(decode_slice_exact::<u128>(&big).is_err());
        let mut neg_big = vec![0xc3u8, 0x51, 0x01];
        neg_big.extend_from_slice(&[0u8; 16]);
        assert!(decode_slice_exact::<i128>(&neg_big).is_err());

        // Over-long byte string or array into [u8; 4] must be rejected (never silently truncated).
        assert!(decode_slice_exact::<[u8; 4]>(&[0x46, 1, 2, 3, 4, 5, 6]).is_err());
        assert!(decode_slice::<[u8; 4]>(&[0x85, 1, 2, 3, 4, 5]).is_err());

        // Indefinite-length array into fixed tuple consumes trailing 0xff cleanly.
        assert_eq!(
            decode_slice_exact::<(u32, u32)>(&[0x9f, 0x01, 0x02, 0xff]).unwrap(),
            (1, 2)
        );
        // Indefinite-length array with extra element into fixed tuple is rejected.
        assert!(decode_slice_exact::<(u32, u32)>(&[0x9f, 0x01, 0x02, 0x03, 0xff]).is_err());

        // Byte string fed into Vec<String> must fail instead of desynchronizing stream.
        #[derive(Deserialize, Debug)]
        struct Mismatch {
            #[allow(dead_code)]
            a: Vec<String>,
            #[allow(dead_code)]
            b: String,
        }
        // { "a": h'01', "b": "hello" }
        let mismatch_cbor = [
            0xa2, 0x61, b'a', 0x41, 0x01, 0x61, b'b', 0x65, b'h', b'e', b'l', b'l', b'o',
        ];
        assert!(decode_slice_exact::<Mismatch>(&mismatch_cbor).is_err());
    }
}
