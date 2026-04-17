use serde::{Deserialize, Serialize};

/// A scope expression: a set of granted atoms with optional denials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeExpr {
    pub grant: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

impl ScopeExpr {
    pub fn new(grant: Vec<String>) -> Self {
        ScopeExpr {
            grant,
            deny: vec![],
        }
    }

    pub fn with_deny(grant: Vec<String>, deny: Vec<String>) -> Self {
        ScopeExpr { grant, deny }
    }

    /// Check if `self` is empty (grants nothing).
    pub fn is_empty(&self) -> bool {
        self.grant.is_empty()
    }
}

/// Returns true if `atom` is an ancestor-or-equal of `descendant`.
/// e.g., "finance" is ancestor of "finance:payment:execute"
///       "finance:payment" is ancestor of "finance:payment:execute"
///       "finance:payment:execute" is ancestor-or-equal of "finance:payment:execute"
pub fn is_ancestor_or_equal(ancestor: &str, descendant: &str) -> bool {
    if ancestor == descendant {
        return true;
    }
    // ancestor must be a prefix followed by ':'
    descendant.starts_with(ancestor) && descendant.as_bytes().get(ancestor.len()) == Some(&b':')
}

/// Check if a single atom is covered by a grant list (i.e., some grant is an ancestor-or-equal).
pub fn atom_covered_by_grants(atom: &str, grants: &[String]) -> bool {
    grants.iter().any(|g| is_ancestor_or_equal(g, atom))
}

/// Check if a single atom is denied (some deny entry is an ancestor-or-equal).
pub fn atom_denied(atom: &str, denials: &[String]) -> bool {
    denials.iter().any(|d| is_ancestor_or_equal(d, atom))
}

/// Check if scope `child` is contained by scope `parent` (child ⊆ parent).
///
/// Rules:
/// 1. Every atom in child.grant must be covered by parent.grant.
/// 2. No atom in child.grant may be denied by parent.deny
///    (unless child also denies it).
/// 3. All parent denials that overlap with child grants must be
///    present in child's deny list.
pub fn scope_contained(child: &ScopeExpr, parent: &ScopeExpr) -> bool {
    // Rule 1: every child grant must be covered by some parent grant
    for cg in &child.grant {
        if !atom_covered_by_grants(cg, &parent.grant) {
            return false;
        }
    }

    // Rule 2 & 3: parent denials must be respected
    for pd in &parent.deny {
        // Check if this parent denial overlaps with any child grant
        for cg in &child.grant {
            // If the parent denial is ancestor-or-equal of a child grant,
            // the child must also deny it
            if is_ancestor_or_equal(pd, cg) {
                if !child.deny.iter().any(|cd| is_ancestor_or_equal(cd, cg)) {
                    return false;
                }
            }
            // If a child grant is ancestor of a parent denial,
            // the child must also deny the parent's denied subtree
            if is_ancestor_or_equal(cg, pd) {
                if !atom_denied(pd, &child.deny) {
                    return false;
                }
            }
        }
    }

    true
}

/// Check if a specific action scope atom is permitted by a scope expression.
pub fn scope_permits(scope: &ScopeExpr, action_atom: &str) -> bool {
    // Must be covered by a grant
    if !atom_covered_by_grants(action_atom, &scope.grant) {
        return false;
    }
    // Must not be denied
    if atom_denied(action_atom, &scope.deny) {
        return false;
    }
    true
}

/// Validate a scope atom's format.
pub fn validate_atom(atom: &str) -> bool {
    if atom.is_empty() || atom.len() > 256 {
        return false;
    }
    let segments: Vec<&str> = atom.split(':').collect();
    if segments.is_empty() || segments.len() > 8 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.is_empty()
            && seg
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ancestor_or_equal() {
        assert!(is_ancestor_or_equal("finance", "finance"));
        assert!(is_ancestor_or_equal("finance", "finance:payment"));
        assert!(is_ancestor_or_equal("finance", "finance:payment:execute"));
        assert!(!is_ancestor_or_equal("finance:payment", "finance"));
        assert!(!is_ancestor_or_equal("fin", "finance"));
    }

    #[test]
    fn test_scope_containment_basic() {
        let parent = ScopeExpr::new(vec!["finance".into(), "travel".into()]);
        let child = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(scope_contained(&child, &parent));
    }

    #[test]
    fn test_scope_containment_fails_on_expansion() {
        let parent = ScopeExpr::new(vec!["finance:payment".into()]);
        let child = ScopeExpr::new(vec!["finance".into()]);
        assert!(!scope_contained(&child, &parent));
    }

    #[test]
    fn test_scope_containment_with_deny() {
        let parent = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        // Child grants finance:payment but doesn't deny execute — should fail
        let child_bad = ScopeExpr::new(vec!["finance:payment".into()]);
        assert!(!scope_contained(&child_bad, &parent));

        // Child also denies execute — should pass
        let child_good = ScopeExpr::with_deny(
            vec!["finance:payment".into()],
            vec!["finance:payment:execute".into()],
        );
        assert!(scope_contained(&child_good, &parent));
    }

    #[test]
    fn test_scope_permits() {
        let scope = ScopeExpr::with_deny(
            vec!["finance".into()],
            vec!["finance:payment:execute".into()],
        );
        assert!(scope_permits(&scope, "finance:payment:search"));
        assert!(!scope_permits(&scope, "finance:payment:execute"));
        assert!(!scope_permits(&scope, "travel:booking"));
    }

    #[test]
    fn test_validate_atom() {
        assert!(validate_atom("finance:payment:execute"));
        assert!(validate_atom("com.acme.erp:invoice:approve"));
        assert!(!validate_atom(""));
        assert!(!validate_atom("Finance:Payment")); // uppercase
        assert!(!validate_atom("a:b:c:d:e:f:g:h:i")); // 9 segments
    }
}
