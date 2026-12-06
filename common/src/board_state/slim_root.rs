//! Wire-compatible empty stubs for the 11 sharded subsystems forbidden on a
//! slim-root `fora-contract` state.
//!
//! A root `fora-contract` state enforces that `members`, `member_info`,
//! `category_secrets`, `secrets`, `pq_secrets`, `warnings`, `suspensions`,
//! `image_retirements`, `mail_addresses`, `topics`, and `topic_pages` are all
//! empty (their live data lives in dedicated sharded contracts).
//!
//! When compiled with the `slim-root` feature (enabled only by `fora-contract`),
//! [`crate::board_state::ChatBoardStateV1`] uses these zero-bloat types so LLVM
//! never links or monomorphizes the 11 sharded subsystems' Serde/CRDT code into
//! `fora_contract.wasm`, while preserving 100% byte-for-byte identical CBOR wire
//! format for `State`, `Delta`, and `Summary` and rejecting any non-empty inline
//! sharded payload fail-closed at deserialization time.

use crate::board_state::member::{AuthorizedMember, MemberId};
use crate::board_state::member_info::AuthorizedMemberInfo;
use crate::board_state::member_moderation::AuthorizedSuspension;
use crate::board_state::ChatBoardParametersV1;
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;

/// Serializes as an empty CBOR array `[]` and rejects any non-empty array on decode.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct MustBeEmptySeq;

impl Serialize for MustBeEmptySeq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_seq(Some(0))?.end()
    }
}

impl<'de> Deserialize<'de> for MustBeEmptySeq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EmptySeqVisitor;
        impl<'de> Visitor<'de> for EmptySeqVisitor {
            type Value = MustBeEmptySeq;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an empty array for a sharded board field")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(
                        "root board state must not store inline sharded records",
                    ));
                }
                Ok(MustBeEmptySeq)
            }
        }
        deserializer.deserialize_seq(EmptySeqVisitor)
    }
}

/// Serializes as `0u32` and rejects any non-zero value on decode.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct MustBeZeroU32;

impl Serialize for MustBeZeroU32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(0)
    }
}

impl<'de> Deserialize<'de> for MustBeZeroU32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = u32::deserialize(deserializer)?;
        if v != 0 {
            return Err(de::Error::custom(
                "root board state must not store inline board secret version (use secret-contract)",
            ));
        }
        Ok(MustBeZeroU32)
    }
}

/// Serializes as `Option::<u32>::None` and accepts only `None` or `Some(0)` on decode.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct MustBeNoneOrZeroU32;

impl Serialize for MustBeNoneOrZeroU32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_none()
    }
}

impl<'de> Deserialize<'de> for MustBeNoneOrZeroU32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Option::<u32>::deserialize(deserializer)? {
            None | Some(0) => Ok(MustBeNoneOrZeroU32),
            Some(_) => Err(de::Error::custom(
                "root board delta must not update inline board secret version",
            )),
        }
    }
}

/// Serializes as `[]` and accepts/ignores any peer summary value on decode.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct EmptySummarySeq;

impl Serialize for EmptySummarySeq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_seq(Some(0))?.end()
    }
}

impl<'de> Deserialize<'de> for EmptySummarySeq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(deserializer)?;
        Ok(EmptySummarySeq)
    }
}

/// Serializes as `{}` and accepts/ignores any peer summary value on decode.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct EmptySummaryMap;

impl Serialize for EmptySummaryMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_map(Some(0))?.end()
    }
}

impl<'de> Deserialize<'de> for EmptySummaryMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(deserializer)?;
        Ok(EmptySummaryMap)
    }
}

/// Serializes as `null` and accepts/ignores any peer summary value on decode.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct EmptySummaryNull;

impl Serialize for EmptySummaryNull {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_none()
    }
}

impl<'de> Deserialize<'de> for EmptySummaryNull {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(deserializer)?;
        Ok(EmptySummaryNull)
    }
}

/// Helper: deserialize any CBOR map whose field values must satisfy `MustBeEmptySeq`
/// (rejecting any non-empty sequence in any expected field, ignoring unknown keys).
fn deserialize_empty_seq_struct<'de, D: Deserializer<'de>, T: Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct EmptyStructVisitor<T>(std::marker::PhantomData<T>);
    impl<'de, T: Default> Visitor<'de> for EmptyStructVisitor<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a map of empty sharded arrays")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while let Some(_key) = map.next_key::<IgnoredAny>()? {
                let _ = map.next_value::<MustBeEmptySeq>()?;
            }
            Ok(T::default())
        }
    }
    deserializer.deserialize_map(EmptyStructVisitor(std::marker::PhantomData))
}

fn serialize_empty_seq_fields<S: Serializer>(
    serializer: S,
    fields: &[&'static str],
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(fields.len()))?;
    for &field in fields {
        map.serialize_entry(field, &MustBeEmptySeq)?;
    }
    map.end()
}

macro_rules! impl_empty_composable {
    ($ty:ty, $summary:ty, $delta:ty) => {
        impl ComposableState for $ty {
            type ParentState = ChatBoardStateV1;
            type Summary = $summary;
            type Delta = $delta;
            type Parameters = ChatBoardParametersV1;

            fn verify(
                &self,
                _parent_state: &Self::ParentState,
                _parameters: &Self::Parameters,
            ) -> Result<(), String> {
                Ok(())
            }

            fn summarize(
                &self,
                _parent_state: &Self::ParentState,
                _parameters: &Self::Parameters,
            ) -> Self::Summary {
                Default::default()
            }

            fn delta(
                &self,
                _parent_state: &Self::ParentState,
                _parameters: &Self::Parameters,
                _old_state_summary: &Self::Summary,
            ) -> Option<Self::Delta> {
                None
            }

            fn apply_delta(
                &mut self,
                _parent_state: &Self::ParentState,
                _parameters: &Self::Parameters,
                _delta: &Option<Self::Delta>,
            ) -> Result<(), String> {
                Ok(())
            }
        }
    };
}

// 1. SlimMembersV1 (wire-identical to empty MembersV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimMembersV1 {
    pub members: [AuthorizedMember; 0],
}

impl SlimMembersV1 {
    pub fn members_by_member_id(&self) -> HashMap<MemberId, &AuthorizedMember> {
        HashMap::new()
    }
}

impl Serialize for SlimMembersV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["members"])
    }
}
impl<'de> Deserialize<'de> for SlimMembersV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimMembersDelta;
impl Serialize for SlimMembersDelta {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["added"])
    }
}
impl<'de> Deserialize<'de> for SlimMembersDelta {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
impl_empty_composable!(SlimMembersV1, EmptySummarySeq, SlimMembersDelta);

// 2. SlimMemberInfoV1 (wire-identical to empty MemberInfoV1)
#[derive(Clone, Default, PartialEq, Debug)]
pub struct SlimMemberInfoV1 {
    pub member_info: [AuthorizedMemberInfo; 0],
}
impl Serialize for SlimMemberInfoV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["member_info"])
    }
}
impl<'de> Deserialize<'de> for SlimMemberInfoV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
impl_empty_composable!(SlimMemberInfoV1, EmptySummaryMap, MustBeEmptySeq);

// 3. SlimCategorySecretsV1 (wire-identical to empty CategorySecretsV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimCategorySecretsV1;
impl Serialize for SlimCategorySecretsV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["categories"])
    }
}
impl<'de> Deserialize<'de> for SlimCategorySecretsV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimCategorySecretsSummary;
impl Serialize for SlimCategorySecretsSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(2))?;
        m.serialize_entry("versions", &EmptySummarySeq)?;
        m.serialize_entry("member_secrets", &EmptySummaryMap)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimCategorySecretsSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimCategorySecretsDelta;
impl Serialize for SlimCategorySecretsDelta {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["sets"])
    }
}
impl<'de> Deserialize<'de> for SlimCategorySecretsDelta {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
impl_empty_composable!(
    SlimCategorySecretsV1,
    SlimCategorySecretsSummary,
    SlimCategorySecretsDelta
);

// 4. SlimBoardSecretsV1 (wire-identical to empty BoardSecretsV1)
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SlimBoardSecretsV1 {
    #[serde(default)]
    pub current_version: MustBeZeroU32,
    #[serde(default)]
    pub versions: MustBeEmptySeq,
    #[serde(default)]
    pub encrypted_secrets: MustBeEmptySeq,
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimSecretsSummary;
impl Serialize for SlimSecretsSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(3))?;
        m.serialize_entry("current_version", &0u32)?;
        m.serialize_entry("version_ids", &EmptySummarySeq)?;
        m.serialize_entry("member_secrets", &EmptySummarySeq)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimSecretsSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SlimSecretsDelta {
    #[serde(default)]
    pub current_version: MustBeNoneOrZeroU32,
    #[serde(default)]
    pub new_versions: MustBeEmptySeq,
    #[serde(default)]
    pub new_encrypted_secrets: MustBeEmptySeq,
}
impl_empty_composable!(SlimBoardSecretsV1, SlimSecretsSummary, SlimSecretsDelta);

// 5. SlimPqSecretsV1 (wire-identical to empty PqSecretsV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimPqSecretsV1;
impl Serialize for SlimPqSecretsV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["keys", "sets"])
    }
}
impl<'de> Deserialize<'de> for SlimPqSecretsV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimPqSecretsSummary;
impl Serialize for SlimPqSecretsSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(2))?;
        m.serialize_entry("keys", &EmptySummaryMap)?;
        m.serialize_entry("sets", &EmptySummaryMap)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimPqSecretsSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
impl_empty_composable!(SlimPqSecretsV1, SlimPqSecretsSummary, SlimPqSecretsV1);

// 6. SlimWarningsV1 (wire-identical to empty WarningsV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimWarningsV1;
impl Serialize for SlimWarningsV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["warnings"])
    }
}
impl<'de> Deserialize<'de> for SlimWarningsV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimWarningsSummary;
impl Serialize for SlimWarningsSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(1))?;
        m.serialize_entry("warnings", &EmptySummaryMap)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimWarningsSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
impl_empty_composable!(SlimWarningsV1, SlimWarningsSummary, SlimWarningsV1);

// 7. SlimSuspensionsV1 (wire-identical to empty SuspensionsV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimSuspensionsV1 {
    pub suspensions: [AuthorizedSuspension; 0],
}
impl Serialize for SlimSuspensionsV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["suspensions"])
    }
}
impl<'de> Deserialize<'de> for SlimSuspensionsV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimSuspensionsSummary;
impl Serialize for SlimSuspensionsSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(1))?;
        m.serialize_entry("suspensions", &EmptySummaryMap)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimSuspensionsSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
impl_empty_composable!(SlimSuspensionsV1, SlimSuspensionsSummary, SlimSuspensionsV1);

// 8. SlimImageRetirementsV1 (wire-identical to empty ImageRetirementsV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimImageRetirementsV1;
impl Serialize for SlimImageRetirementsV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["retirements"])
    }
}
impl<'de> Deserialize<'de> for SlimImageRetirementsV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimImageRetirementsSummary;
impl Serialize for SlimImageRetirementsSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(1))?;
        m.serialize_entry("entries", &EmptySummarySeq)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimImageRetirementsSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
impl_empty_composable!(
    SlimImageRetirementsV1,
    SlimImageRetirementsSummary,
    SlimImageRetirementsV1
);

// 9. SlimMailAddressesV1 (wire-identical to empty MailAddressesV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimMailAddressesV1;
impl Serialize for SlimMailAddressesV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(s, &["records"])
    }
}
impl<'de> Deserialize<'de> for SlimMailAddressesV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
impl_empty_composable!(SlimMailAddressesV1, EmptySummaryMap, MustBeEmptySeq);

// 10. SlimTopicIndexV1 (wire-identical to empty TopicIndexV1)
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimTopicIndexV1;
impl Serialize for SlimTopicIndexV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_empty_seq_fields(
            s,
            &["entries", "activity", "flags", "reports", "report_resolutions"],
        )
    }
}
impl<'de> Deserialize<'de> for SlimTopicIndexV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_empty_seq_struct(d)
    }
}
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimTopicIndexSummary;
impl Serialize for SlimTopicIndexSummary {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(5))?;
        m.serialize_entry("entries", &EmptySummaryMap)?;
        m.serialize_entry("activity", &EmptySummaryMap)?;
        m.serialize_entry("flags", &EmptySummaryMap)?;
        m.serialize_entry("reports", &EmptySummaryMap)?;
        m.serialize_entry("report_resolutions", &EmptySummaryMap)?;
        m.end()
    }
}
impl<'de> Deserialize<'de> for SlimTopicIndexSummary {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = IgnoredAny::deserialize(d)?;
        Ok(Self)
    }
}
impl_empty_composable!(SlimTopicIndexV1, SlimTopicIndexSummary, SlimTopicIndexV1);

// 11. SlimTopicPageListV1 (wire-identical to empty TopicPageListV1(None))
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct SlimTopicPageListV1;
impl Serialize for SlimTopicPageListV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_none()
    }
}
impl<'de> Deserialize<'de> for SlimTopicPageListV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if Option::<IgnoredAny>::deserialize(d)?.is_some() {
            return Err(de::Error::custom(
                "root board state must not store inline topic_pages (use section-contract)",
            ));
        }
        Ok(Self)
    }
}
impl_empty_composable!(SlimTopicPageListV1, EmptySummaryNull, SlimTopicPageListV1);

#[cfg(all(test, not(feature = "slim-root")))]
mod wire_compat_tests {
    use super::*;
    use crate::board_state::category_secrets::CategorySecretsV1;
    use crate::board_state::image_retirements::ImageRetirementsV1;
    use crate::board_state::mail_addresses::MailAddressesV1;
    use crate::board_state::member::MembersV1;
    use crate::board_state::member_info::MemberInfoV1;
    use crate::board_state::member_moderation::{SuspensionsV1, WarningsV1};
    use crate::board_state::pages::TopicPageListV1;
    use crate::board_state::pq_secrets::PqSecretsV1;
    use crate::board_state::secret::BoardSecretsV1;
    use crate::board_state::topics::TopicIndexV1;
    use crate::util::{decode_cbor_exact, encode_cbor};

    fn assert_same_cbor<A: Serialize, B: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug>(
        full: &A,
        slim: &B,
        label: &str,
    ) {
        let full_bytes = encode_cbor(full).expect("encode full");
        let slim_bytes = encode_cbor(slim).expect("encode slim");
        assert_eq!(full_bytes, slim_bytes, "CBOR mismatch for {label}");
        let decoded: B = decode_cbor_exact(&full_bytes).expect("slim decodes full");
        assert_eq!(&decoded, slim, "roundtrip mismatch for {label}");
    }

    #[test]
    fn all_eleven_slim_root_fields_match_full_cbor_byte_for_byte() {
        let state = ChatBoardStateV1::default();
        let params = ChatBoardParametersV1::default();

        assert_same_cbor(&MembersV1::default(), &SlimMembersV1::default(), "members");
        assert_same_cbor(
            &state.members.summarize(&state, &params),
            &EmptySummarySeq,
            "members summary",
        );

        assert_same_cbor(&MemberInfoV1::default(), &SlimMemberInfoV1::default(), "member_info");
        assert_same_cbor(
            &state.member_info.summarize(&state, &params),
            &EmptySummaryMap,
            "member_info summary",
        );

        assert_same_cbor(
            &CategorySecretsV1::default(),
            &SlimCategorySecretsV1,
            "category_secrets",
        );
        assert_same_cbor(
            &state.category_secrets.summarize(&state, &params),
            &SlimCategorySecretsSummary,
            "category_secrets summary",
        );

        assert_same_cbor(&BoardSecretsV1::default(), &SlimBoardSecretsV1::default(), "secrets");
        assert_same_cbor(
            &state.secrets.summarize(&state, &params),
            &SlimSecretsSummary,
            "secrets summary",
        );

        assert_same_cbor(&PqSecretsV1::default(), &SlimPqSecretsV1, "pq_secrets");
        assert_same_cbor(
            &state.pq_secrets.summarize(&state, &params),
            &SlimPqSecretsSummary,
            "pq_secrets summary",
        );

        assert_same_cbor(&WarningsV1::default(), &SlimWarningsV1, "warnings");
        assert_same_cbor(
            &state.warnings.summarize(&state, &params),
            &SlimWarningsSummary,
            "warnings summary",
        );

        assert_same_cbor(
            &SuspensionsV1::default(),
            &SlimSuspensionsV1::default(),
            "suspensions",
        );
        assert_same_cbor(
            &state.suspensions.summarize(&state, &params),
            &SlimSuspensionsSummary,
            "suspensions summary",
        );

        assert_same_cbor(
            &ImageRetirementsV1::default(),
            &SlimImageRetirementsV1,
            "image_retirements",
        );
        assert_same_cbor(
            &state.image_retirements.summarize(&state, &params),
            &SlimImageRetirementsSummary,
            "image_retirements summary",
        );

        assert_same_cbor(&MailAddressesV1::default(), &SlimMailAddressesV1, "mail_addresses");
        assert_same_cbor(
            &state.mail_addresses.summarize(&state, &params),
            &EmptySummaryMap,
            "mail_addresses summary",
        );

        assert_same_cbor(&TopicIndexV1::default(), &SlimTopicIndexV1, "topics");
        assert_same_cbor(
            &state.topics.summarize(&state, &params),
            &SlimTopicIndexSummary,
            "topics summary",
        );

        assert_same_cbor(&TopicPageListV1::default(), &SlimTopicPageListV1, "topic_pages");
        assert_same_cbor(
            &state.topic_pages.summarize(&state, &params),
            &EmptySummaryNull,
            "topic_pages summary",
        );
    }

    #[test]
    fn slim_root_rejects_non_empty_inline_sharded_payloads() {
        let mut non_empty = Vec::new();
        ciborium::ser::into_writer(&vec![1u32], &mut non_empty).unwrap();
        assert!(decode_cbor_exact::<MustBeEmptySeq>(&non_empty).is_err());

        let mut non_zero = Vec::new();
        ciborium::ser::into_writer(&1u32, &mut non_zero).unwrap();
        assert!(decode_cbor_exact::<MustBeZeroU32>(&non_zero).is_err());
        assert!(decode_cbor_exact::<SlimTopicPageListV1>(&non_zero).is_err());
    }
}
