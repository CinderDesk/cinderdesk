/// Validated SQL `LIMIT` / `OFFSET` parameters computed safely from untrusted `u64` page inputs.
///
/// Using checked arithmetic prevents `u64 -> i64` wraparound or negative SQL `OFFSET` values when
/// a caller supplies an extremely large `current` page number (audit item D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlPagination {
    /// Normalized 1-based page number (`current.max(1)`).
    pub page: u64,
    /// Clamped page size (`page_size.clamp(1, max_page_size.max(1))`) as `i64`.
    pub limit: i64,
    /// Checked non-negative `OFFSET` as `i64`, or `None` when `(page - 1) * limit` cannot be
    /// represented as a non-negative `i64`. Callers treat `None` as "beyond the last page":
    /// keep the real `total` count and return an empty `data` vector without running the page query.
    pub offset: Option<i64>,
}

#[must_use]
pub fn resolve_pagination(current: u64, page_size: u64, max_page_size: u64) -> SqlPagination {
    let page = current.max(1);
    let clamped = page_size.clamp(1, max_page_size.max(1));
    let limit = i64::try_from(clamped).unwrap_or(i64::MAX);
    let offset = (page - 1)
        .checked_mul(clamped)
        .and_then(|v| i64::try_from(v).ok());
    SqlPagination {
        page,
        limit,
        offset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_and_clamped_pages() {
        assert_eq!(
            resolve_pagination(0, 0, 200),
            SqlPagination {
                page: 1,
                limit: 1,
                offset: Some(0),
            }
        );
        assert_eq!(
            resolve_pagination(1, 20, 200),
            SqlPagination {
                page: 1,
                limit: 20,
                offset: Some(0),
            }
        );
        assert_eq!(
            resolve_pagination(3, 500, 200),
            SqlPagination {
                page: 3,
                limit: 200,
                offset: Some(400),
            }
        );
        assert_eq!(
            resolve_pagination(2, 5000, 5000),
            SqlPagination {
                page: 2,
                limit: 5000,
                offset: Some(5000),
            }
        );
    }

    #[test]
    fn boundary_and_overflow_pages_never_wrap_negative() {
        let max_valid_page = (i64::MAX as u64) / 200 + 1;
        let at_boundary = resolve_pagination(max_valid_page, 200, 200);
        assert_eq!(at_boundary.limit, 200);
        assert!(at_boundary.offset.is_some_and(|off| off >= 0));

        let just_over = resolve_pagination(max_valid_page + 1, 200, 200);
        assert_eq!(just_over.limit, 200);
        assert_eq!(just_over.offset, None);

        let u64_max = resolve_pagination(u64::MAX, 200, 200);
        assert_eq!(u64_max.limit, 200);
        assert_eq!(u64_max.offset, None);

        let u64_max_size_one = resolve_pagination(u64::MAX, 1, 200);
        assert_eq!(u64_max_size_one.limit, 1);
        assert_eq!(u64_max_size_one.offset, None);

        let i64_max_plus_one = resolve_pagination((i64::MAX as u64) + 1, 1, 200);
        assert_eq!(i64_max_plus_one.offset, Some(i64::MAX));

        let i64_max_plus_two = resolve_pagination((i64::MAX as u64) + 2, 1, 200);
        assert_eq!(i64_max_plus_two.offset, None);
    }
}
