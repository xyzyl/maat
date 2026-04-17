#[cfg(test)]
mod scope_tests {
    use maat::scope::*;

    // ========================================
    // Ancestor/descendant relationship tests
    // ========================================

    #[test]
    fn ancestor_exact_match() {
        assert!(is_ancestor_or_equal("finance", "finance"));
    }

    #[test]
    fn ancestor_one_level_deep() {
        assert!(is_ancestor_or_equal("finance", "finance:payment"));
    }

    #[test]
    fn ancestor_two_levels_deep() {
        assert!(is_ancestor_or_equal("finance", "finance:payment:execute"));
    }

    #[test]
    fn ancestor_three_levels_deep() {
        assert!(is_ancestor_or_equal("finance", "finance:payment:execute:single"));
    }

    #[test]
    fn not_ancestor_child_to_parent() {
        assert!(!is_ancestor_or_equal("finance:payment", "finance"));
    }

    #[test]
    fn not_ancestor_string_prefix_but_not_scope_prefix() {
        // "fin" is a string prefix of "finance" but not a scope ancestor
        assert!(!is_ancestor_or_equal("fin", "finance"));
    }

    #[test]
    fn not_ancestor_similar_prefix() {
        assert!(!is_ancestor_or_equal("finance:pay", "finance:payment"));
    }

    #[test]
    fn not_ancestor_disjoint() {
        assert!(!is_ancestor_or_equal("finance", "travel:booking"));
    }

    #[test]
    fn ancestor_with_dots_in_namespace() {
        assert!(is_ancestor_or_equal("com.acme.erp", "com.acme.erp:invoice"));
    }

    #[test]
    fn ancestor_with_hyphens() {
        assert!(is_ancestor_or_equal("my-app", "my-app:feature:sub"));
    }

    #[test]
    fn not_ancestor_partial_segment_match() {
        // "travel:book" is NOT an ancestor of "travel:booking"
        assert!(!is_ancestor_or_equal("travel:book", "travel:booking"));
    }

    // ========================================
    // Atom validation tests
    // ========================================

    #[test]
    fn valid_simple_atom() {
        assert!(validate_atom("finance:payment:execute"));
    }

    #[test]
    fn valid_single_segment() {
        assert!(validate_atom("finance"));
    }

    #[test]
    fn valid_dotted_namespace() {
        assert!(validate_atom("com.acme.erp:invoice:approve"));
    }

    #[test]
    fn valid_with_hyphens_and_underscores() {
        assert!(validate_atom("my-app:some_feature:do-thing"));
    }

    #[test]
    fn valid_with_numbers() {
        assert!(validate_atom("api2:v3:read"));
    }

    #[test]
    fn valid_max_depth_8_segments() {
        assert!(validate_atom("a:b:c:d:e:f:g:h"));
    }

    #[test]
    fn invalid_empty_string() {
        assert!(!validate_atom(""));
    }

    #[test]
    fn invalid_uppercase() {
        assert!(!validate_atom("Finance:Payment"));
    }

    #[test]
    fn invalid_9_segments() {
        assert!(!validate_atom("a:b:c:d:e:f:g:h:i"));
    }

    #[test]
    fn invalid_empty_segment() {
        assert!(!validate_atom("finance::payment"));
    }

    #[test]
    fn invalid_trailing_colon() {
        assert!(!validate_atom("finance:payment:"));
    }

    #[test]
    fn invalid_leading_colon() {
        assert!(!validate_atom(":finance:payment"));
    }

    #[test]
    fn invalid_spaces() {
        assert!(!validate_atom("finance:payment execute"));
    }

    #[test]
    fn invalid_special_chars() {
        assert!(!validate_atom("finance:payment@execute"));
    }

    #[test]
    fn invalid_too_long() {
        let long_atom = (0..9).map(|_| "a".repeat(30)).collect::<Vec<_>>().join(":");
        // 9 segments of 30 chars each = way over limits
        assert!(!validate_atom(&long_atom));
    }

    // ========================================
    // Scope containment: basic grant tests
    // ========================================

    #[test]
    fn containment_identical_scopes() {
        let a = ScopeExpr::new(vec!["finance:payment".into()]);
        let b = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(scope_contained(&b, &a));
    }

    #[test]
    fn containment_child_is_subset() {
        let parent = ScopeExpr::new(vec!["finance".into()]);
        let child = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_child_deeper_subset() {
        let parent = ScopeExpr::new(vec!["finance".into()]);
        let child = ScopeExpr::new(vec!["finance:payment:execute:single".into()]);
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_fails_child_wider_than_parent() {
        let parent = ScopeExpr::new(vec!["finance:payment".into()]);
        let child = ScopeExpr::new(vec!["finance".into()]);
        assert!(!scope_contained(&child, &parent));
    }

    #[test]
    fn containment_fails_disjoint_scopes() {
        let parent = ScopeExpr::new(vec!["finance".into()]);
        let child = ScopeExpr::new(vec!["travel".into()]);
        assert!(!scope_contained(&child, &parent));
    }

    #[test]
    fn containment_multiple_grants_all_covered() {
        let parent = ScopeExpr::new(vec!["finance".into(), "travel".into()]);
        let child = ScopeExpr::new(vec!["finance:payment".into(), "travel:booking".into()]);
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_fails_one_grant_not_covered() {
        let parent = ScopeExpr::new(vec!["finance".into()]);
        let child = ScopeExpr::new(vec!["finance:payment".into(), "travel:booking".into()]);
        assert!(!scope_contained(&child, &parent));
    }

    #[test]
    fn containment_child_fewer_grants_than_parent() {
        let parent = ScopeExpr::new(vec!["finance".into(), "travel".into(), "hr".into()]);
        let child = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_empty_child_always_contained() {
        let parent = ScopeExpr::new(vec!["finance".into()]);
        let child = ScopeExpr::new(vec![]);
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_fails_empty_parent_nonempty_child() {
        let parent = ScopeExpr::new(vec![]);
        let child = ScopeExpr::new(vec!["finance".into()]);
        assert!(!scope_contained(&child, &parent));
    }

    // ========================================
    // Scope containment: deny list tests
    // ========================================

    #[test]
    fn containment_parent_deny_must_be_inherited() {
        let parent = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        // Child grants finance:payment without denying execute — fails
        let child = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(!scope_contained(&child, &parent));
    }

    #[test]
    fn containment_parent_deny_inherited_correctly() {
        let parent = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        let child = ScopeExpr::with_deny(
            vec!["finance:payment".into()],
            vec!["finance:payment:execute".into()],
        );
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_child_can_deny_more_than_parent() {
        let parent = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        let child = ScopeExpr::with_deny(
            vec!["finance:payment".into()],
            vec!["finance:payment:execute".into(), "finance:payment:refund".into()],
        );
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn containment_child_avoids_denied_subtree_entirely() {
        let parent = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment".into()],
        );
        // Child only grants finance:reporting — doesn't touch denied subtree
        let child = ScopeExpr::new(vec!["finance:reporting".into()]);
        assert!(scope_contained(&child, &parent));
    }

    // ========================================
    // Scope permits tests
    // ========================================

    #[test]
    fn permits_exact_match() {
        let scope = ScopeExpr::new(vec!["finance:payment:execute".into()]);
        assert!(scope_permits(&scope, "finance:payment:execute"));
    }

    #[test]
    fn permits_descendant_of_grant() {
        let scope = ScopeExpr::new(vec!["finance".into()]);
        assert!(scope_permits(&scope, "finance:payment:execute"));
    }

    #[test]
    fn permits_fails_not_covered() {
        let scope = ScopeExpr::new(vec!["finance".into()]);
        assert!(!scope_permits(&scope, "travel:booking"));
    }

    #[test]
    fn permits_fails_denied() {
        let scope = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        assert!(!scope_permits(&scope, "finance:payment:execute"));
    }

    #[test]
    fn permits_allowed_sibling_of_denied() {
        let scope = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        assert!(scope_permits(&scope, "finance:payment:search"));
    }

    #[test]
    fn permits_denied_descendant() {
        let scope = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment".into()],
        );
        // finance:payment:execute is a descendant of the denied finance:payment
        assert!(!scope_permits(&scope, "finance:payment:execute"));
    }

    #[test]
    fn permits_fails_ancestor_of_grant() {
        // Grant is finance:payment, asking for finance — parent, not permitted
        let scope = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(!scope_permits(&scope, "finance"));
    }
}
