use std::collections::{HashMap, HashSet};

const RESERVED_AB_NAMES: &[&str] = &["my address book", "legacy address book"];

fn is_reserved_name(name: &str) -> bool {
    let norm = name.trim().to_ascii_lowercase();
    RESERVED_AB_NAMES.contains(&norm.as_str())
}

/// Deterministic, collision-free display name disambiguation for RustDesk shared address books (P2-4).
///
/// Given a slice of `(guid, raw_name)` representing the requester's **entire visible set**
/// (pre-pagination), assigns a unique display name to every entry in deterministic `(name ASC, guid ASC)`
/// order:
/// 1. Avoids reserved RustDesk client labels (`"My address book"`, `"Legacy address book"`).
/// 2. Any entry whose normalized base name is reserved OR occurs more than once in the visible set
///    is disambiguated via the progressive suffix ladder:
///    `"{base} ({compact_6})"` -> `"{base} ({compact_8})"` -> `"{base} ({compact_12})"`
///    -> `"{base} ({full_guid})"` -> `"{base} ({full_guid}-2)"`, `"-3"`, ... unbounded.
/// 3. Guarantees zero collisions even if another book's raw name manually mimics a suffixed label.
///
/// Returns `(guid, display_name)` sorted in the canonical `(raw_name ASC, guid ASC)` order.
#[must_use]
pub fn disambiguate_shared_ab_names(items: &[(String, String)]) -> Vec<(String, String)> {
    // P1-04: Normalize empty names to "Shared" BEFORE sorting and counting so `("", "")` and
    // `("g2", "Shared")` properly collide and get distinct suffixes.
    let mut ordered: Vec<(&str, &str)> = items
        .iter()
        .map(|(guid, name)| {
            let trimmed = name.trim();
            let base = if trimmed.is_empty() {
                "Shared"
            } else {
                trimmed
            };
            (guid.as_str(), base)
        })
        .collect();
    ordered.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));

    let mut base_counts: HashMap<String, usize> = HashMap::with_capacity(ordered.len());
    for &(_, base) in &ordered {
        let key = base.to_ascii_lowercase();
        *base_counts.entry(key).or_insert(0) += 1;
    }

    let mut claimed: HashSet<String> = HashSet::with_capacity(ordered.len() * 2);
    // Reserve un-colliding, non-reserved base names first so a suffixed collision candidate
    // can never steal another book's clean unique base name!
    for &(_, base) in &ordered {
        let key = base.to_ascii_lowercase();
        if !is_reserved_name(base) && base_counts.get(&key).copied().unwrap_or(0) == 1 {
            claimed.insert(key);
        }
    }

    let mut out = Vec::with_capacity(ordered.len());
    for (guid, base) in ordered {
        let base_key = base.to_ascii_lowercase();
        let needs_suffix =
            is_reserved_name(base) || base_counts.get(&base_key).copied().unwrap_or(0) > 1;

        if !needs_suffix {
            out.push((guid.to_owned(), base.to_owned()));
            continue;
        }

        let compact: String = guid
            .chars()
            .filter(|c| *c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let compact_chars = compact.chars().count();
        let mut chosen: Option<String> = None;

        // P1-04: Slice strictly by UTF-8 char boundaries (`chars().take`) so multi-byte GUIDs
        // can never panic under `panic = "abort"`.
        for prefix_len in [6usize, 8, 12] {
            if compact_chars >= prefix_len {
                let prefix: String = compact.chars().take(prefix_len).collect();
                let candidate = format!("{base} ({prefix})");
                let cand_key = candidate.to_ascii_lowercase();
                if !is_reserved_name(&candidate) && claimed.insert(cand_key) {
                    chosen = Some(candidate);
                    break;
                }
            }
        }

        if chosen.is_none() {
            let full_candidate = format!("{base} ({guid})");
            let full_key = full_candidate.to_ascii_lowercase();
            if !is_reserved_name(&full_candidate) && claimed.insert(full_key) {
                chosen = Some(full_candidate);
            }
        }

        if chosen.is_none() {
            let mut n: u64 = 2;
            loop {
                let candidate = format!("{base} ({guid}-{n})");
                let cand_key = candidate.to_ascii_lowercase();
                if claimed.insert(cand_key) {
                    chosen = Some(candidate);
                    break;
                }
                n = n.saturating_add(1);
            }
        }

        out.push((
            guid.to_owned(),
            chosen.unwrap_or_else(|| format!("{base} ({guid})")),
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn disambiguates_all_four_collision_tiers_and_reserved_names() {
        let items = vec![
            // Reserved names must always be suffixed even when unique
            (
                "01930001-0000-7000-8000-000000000001".to_owned(),
                "My address book".to_owned(),
            ),
            (
                "01930001-0000-7000-8000-000000000002".to_owned(),
                "Legacy address book".to_owned(),
            ),
            // Two books sharing exact 12-char compact prefix -> escalate 6 -> 8 -> 12 -> full UUID
            (
                "abcdef12-3456-7000-8000-000000000001".to_owned(),
                "Ops".to_owned(),
            ),
            (
                "abcdef12-3456-7000-8000-000000000002".to_owned(),
                "Ops".to_owned(),
            ),
            // Crafted manual book pre-claiming Ops (abcdef) and Ops (abcdef12) and Ops (abcdef123456)
            (
                "11111111-1111-7000-8000-000000000001".to_owned(),
                "Ops (abcdef)".to_owned(),
            ),
            (
                "11111111-1111-7000-8000-000000000002".to_owned(),
                "Ops (abcdef12)".to_owned(),
            ),
            (
                "11111111-1111-7000-8000-000000000003".to_owned(),
                "Ops (abcdef123456)".to_owned(),
            ),
            // Crafted manual book pre-claiming exact full UUID label -> forces `-2` fallback!
            (
                "11111111-1111-7000-8000-000000000004".to_owned(),
                "Ops (abcdef12-3456-7000-8000-000000000001)".to_owned(),
            ),
            // Clean unique book stays untouched
            (
                "99999999-9999-7000-8000-000000000001".to_owned(),
                "Finance".to_owned(),
            ),
        ];

        let out = disambiguate_shared_ab_names(&items);
        assert_eq!(out.len(), items.len());

        // Zero duplicates (case-insensitive) and zero reserved labels
        let mut seen = HashSet::new();
        for (_, display) in &out {
            assert!(
                !is_reserved_name(display),
                "reserved label leaked: {display}"
            );
            assert!(
                seen.insert(display.to_ascii_lowercase()),
                "duplicate display name produced: {display}"
            );
        }

        let by_guid: HashMap<&str, &str> =
            out.iter().map(|(g, n)| (g.as_str(), n.as_str())).collect();
        assert_eq!(by_guid["99999999-9999-7000-8000-000000000001"], "Finance");
        assert_eq!(
            by_guid["01930001-0000-7000-8000-000000000001"],
            "My address book (019300)"
        );
        assert_eq!(
            by_guid["abcdef12-3456-7000-8000-000000000001"],
            "Ops (abcdef12-3456-7000-8000-000000000001-2)"
        );
        assert_eq!(
            by_guid["abcdef12-3456-7000-8000-000000000002"],
            "Ops (abcdef12-3456-7000-8000-000000000002)"
        );
    }

    #[test]
    fn disambiguates_1000_shared_books_deterministically_and_fast() {
        let items: Vec<(String, String)> = (0..1000)
            .map(|i| {
                (
                    format!("01930000-0000-7000-8000-{i:012x}"),
                    format!("Team-{}", i % 10),
                )
            })
            .collect();
        let t0 = Instant::now();
        let out = disambiguate_shared_ab_names(&items);
        let elapsed = t0.elapsed();
        assert_eq!(out.len(), 1000);
        let unique: HashSet<String> = out.iter().map(|(_, n)| n.to_ascii_lowercase()).collect();
        assert_eq!(unique.len(), 1000);
        assert!(
            elapsed.as_millis() < 200,
            "1,000-book disambiguation must be sub-200ms, took {elapsed:?}"
        );
    }

    #[test]
    fn wave4_p1_04_handles_multibyte_utf8_guids_and_empty_name_collision() {
        let items = vec![
            ("测试汉字guid-123456".to_owned(), "Ops".to_owned()),
            ("测试汉字guid-abcdef".to_owned(), "Ops".to_owned()),
            ("".to_owned(), "   ".to_owned()),
            ("g2".to_owned(), "Shared".to_owned()),
        ];
        let out = disambiguate_shared_ab_names(&items);
        assert_eq!(out.len(), 4);
        let unique: HashSet<String> = out.iter().map(|(_, n)| n.to_ascii_lowercase()).collect();
        assert_eq!(
            unique.len(),
            4,
            "empty name + explicit Shared and multi-byte UTF-8 GUIDs must produce 4 unique names: {out:?}"
        );
    }
}
