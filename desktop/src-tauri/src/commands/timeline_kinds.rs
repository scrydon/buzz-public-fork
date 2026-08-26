use std::collections::HashSet;

pub(crate) const DEFAULT_TIMELINE_KINDS: &[u32] = &[
    9,
    40002,
    40008,
    40099,
    43001,
    43002,
    43003,
    43004,
    43005,
    43006,
    buzz_core_pkg::kind::KIND_HUDDLE_STARTED,
];

const MAX_TIMELINE_KINDS: usize = 128;

pub(crate) fn resolve_timeline_kinds(kinds: Option<Vec<u32>>) -> Result<Vec<u32>, String> {
    let mut kinds = kinds.unwrap_or_else(|| DEFAULT_TIMELINE_KINDS.to_vec());
    if kinds.is_empty() {
        return Err("timeline kinds must not be empty".to_string());
    }
    if kinds.len() > MAX_TIMELINE_KINDS {
        return Err(format!(
            "timeline kinds exceed maximum of {MAX_TIMELINE_KINDS}"
        ));
    }
    if let Some(kind) = kinds.iter().find(|kind| **kind > u16::MAX as u32) {
        return Err(format!("timeline kind is outside Nostr range: {kind}"));
    }
    if let Some(kind) = kinds
        .iter()
        .find(|kind| buzz_core_pkg::kind::P_GATED_KINDS.contains(kind))
    {
        return Err(format!(
            "recipient-gated kind cannot be requested as channel timeline content: {kind}"
        ));
    }
    let mut seen = HashSet::with_capacity(kinds.len());
    kinds.retain(|kind| seen.insert(*kind));
    Ok(kinds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_deduplicates_bounded_nostr_kinds() {
        assert_eq!(
            resolve_timeline_kinds(None).expect("defaults"),
            DEFAULT_TIMELINE_KINDS
        );
        assert_eq!(
            resolve_timeline_kinds(Some(vec![9, 50001, 9])).expect("custom kinds"),
            vec![9, 50001]
        );
    }

    #[test]
    fn rejects_empty_oversized_and_out_of_range_lists() {
        assert!(resolve_timeline_kinds(Some(vec![])).is_err());
        assert!(resolve_timeline_kinds(Some(vec![9; MAX_TIMELINE_KINDS + 1])).is_err());
        assert!(resolve_timeline_kinds(Some(vec![u16::MAX as u32 + 1])).is_err());
        assert!(resolve_timeline_kinds(Some(
            vec![buzz_core_pkg::kind::KIND_AGENT_OBSERVER_FRAME,]
        ))
        .is_err());
    }
}
