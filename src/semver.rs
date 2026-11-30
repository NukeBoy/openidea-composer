use std::cmp::Ordering;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ParsedVersion([u64; 4]);

impl ParsedVersion {
    pub(super) fn parse(value: &str) -> Option<Self> {
        // shortcut: ordering an installed prerelease or patch suffix needs Composer's full parser.
        let (version, _, suffix, _) = version_parts(value)?;
        (suffix == Ordering::Equal).then_some(version)
    }

    fn increment(self, index: usize) -> Option<Self> {
        let mut parts = self.0;
        parts[index] = parts[index].checked_add(1)?;
        parts[index + 1..].fill(0);
        Some(Self(parts))
    }
}

pub(super) fn composer_constraint_allows(constraint: &str, version: ParsedVersion) -> bool {
    composer_constraint_match(constraint, version) == Some(true)
}

pub(super) fn composer_constraint_match(constraint: &str, version: ParsedVersion) -> Option<bool> {
    let mut matches = false;
    for branch in constraint.split("||").flat_map(|group| group.split('|')) {
        let mut branch_matches = true;
        for group in branch.split(',').map(str::trim) {
            branch_matches &= matches_group(group, version)?;
        }
        matches |= branch_matches;
    }
    Some(matches)
}

const COMPARISON_OPERATORS: &[&str] = &["<>", "!=", ">=", "<=", "==", ">", "<", "="];

fn matches_group(group: &str, version: ParsedVersion) -> Option<bool> {
    if group.is_empty()
        || group.chars().any(|ch| ch.is_whitespace() && ch != ' ')
        || group.match_indices(" - ").any(|(offset, _)| {
            group[..offset].ends_with(' ') || group[offset + 3..].starts_with(' ')
        })
    {
        return None;
    }

    let mut terms = group.split(' ').filter(|term| !term.is_empty()).peekable();
    let mut matches = true;
    while let Some(term) = terms.next() {
        matches &= if terms.peek() == Some(&"-") {
            terms.next();
            let (lower, _, suffix, _) = version_parts(term)?;
            let above_lower = version.cmp(&lower).then(suffix.reverse()) != Ordering::Less;
            let (upper, precision, suffix, explicit_suffix) = version_parts(terms.next()?)?;
            let below_upper = if precision >= 3 || explicit_suffix {
                version.cmp(&upper).then(suffix.reverse()) != Ordering::Greater
            } else {
                version < upper.increment(precision - 1)?
            };
            above_lower && below_upper
        } else if COMPARISON_OPERATORS.contains(&term) {
            matches_term(term, terms.next()?, false, version)?
        } else {
            let (operator, value) = COMPARISON_OPERATORS
                .iter()
                .copied()
                .chain(["^", "~"])
                .find_map(|operator| term.strip_prefix(operator).map(|value| (operator, value)))
                .unwrap_or(("", term));
            matches_term(operator, value, true, version)?
        };
    }
    Some(matches)
}

fn matches_term(
    operator: &str,
    value: &str,
    adjacent_operator: bool,
    version: ParsedVersion,
) -> Option<bool> {
    let (value, pre_stability) = if let Some((value, flag)) = value.rsplit_once('@') {
        if !["stable", "rc", "beta", "alpha", "dev"]
            .iter()
            .any(|known| flag.eq_ignore_ascii_case(known))
        {
            return None;
        }
        let value = if value.is_empty() && operator.is_empty() {
            "*"
        } else {
            value
        };
        (value, flag != "stable")
    } else {
        (value, false)
    };
    if operator.is_empty()
        && let Some(matched) = wildcard_match(value, version)
    {
        return Some(matched);
    }

    let (bound, precision, mut suffix, _) = version_parts(value)?;
    if pre_stability
        && adjacent_operator
        && suffix == Ordering::Equal
        && !matches!(operator, "" | "=" | "==" | "^" | "~")
    {
        suffix = Ordering::Less;
    }
    let order = version.cmp(&bound).then(suffix.reverse());
    Some(match operator {
        ">=" => order != Ordering::Less,
        "<=" => order != Ordering::Greater,
        ">" => order == Ordering::Greater,
        "<" => order == Ordering::Less,
        "<>" | "!=" => order != Ordering::Equal,
        "=" | "==" | "" => order == Ordering::Equal,
        "^" | "~" => {
            let upper_index = if operator == "^" {
                let precision = precision.min(3);
                (0..precision)
                    .find(|&index| bound.0[index] != 0)
                    .unwrap_or(precision - 1)
            } else {
                precision.saturating_sub(2)
            };
            order != Ordering::Less && version < bound.increment(upper_index)?
        }
        _ => return None,
    })
}

fn wildcard_match(value: &str, version: ParsedVersion) -> Option<bool> {
    let value = value.strip_prefix('v').unwrap_or(value);
    let mut prefix = 0;
    let mut matches = true;
    let mut seen_wildcard = false;
    for part in value.split('.') {
        if matches!(part, "*" | "x" | "X") {
            seen_wildcard = true;
        } else {
            if seen_wildcard || prefix >= 3 || !numeric_part(part) {
                return None;
            }
            matches &= version.0[prefix] == part.parse::<u64>().ok()?;
            prefix += 1;
        }
    }
    seen_wildcard.then_some(matches)
}

fn numeric_part(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|byte| byte.is_ascii_digit())
        && (part.len() == 1 || !part.starts_with('0'))
}

fn version_parts(value: &str) -> Option<(ParsedVersion, usize, Ordering, bool)> {
    let mut value = value.strip_prefix(['v', 'V']).unwrap_or(value);
    if let Some((release, build)) = value.split_once('+') {
        if build.is_empty() || build.chars().any(char::is_whitespace) {
            return None;
        }
        value = release;
    }
    let mut parts = [0; 4];
    for index in 0..parts.len() {
        let digits = value.bytes().take_while(u8::is_ascii_digit).count();
        let (part, rest) = value.split_at(digits);
        if !numeric_part(part) || (index == 0 && digits > 5) {
            return None;
        }
        parts[index] = part.parse().ok()?;
        if rest.starts_with('.') && rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
            value = &rest[1..];
            continue;
        }
        let suffix = rest.strip_prefix(['-', '_', '.']).unwrap_or(rest);
        return Some((
            ParsedVersion(parts),
            index + 1,
            suffix_order(suffix)?,
            !suffix.is_empty(),
        ));
    }
    None
}

fn suffix_order(suffix: &str) -> Option<Ordering> {
    if suffix.is_empty() {
        return Some(Ordering::Equal);
    }
    let normalized = suffix.to_ascii_lowercase();
    if matches!(normalized.as_str(), "dev" | ".dev" | "-dev") {
        return Some(Ordering::Less);
    }
    let (modifier, digits) = [
        "patch", "stable", "alpha", "beta", "rc", "pl", "p", "a", "b",
    ]
    .into_iter()
    .find_map(|modifier| {
        normalized
            .strip_prefix(modifier)
            .map(|digits| (modifier, digits))
    })?;
    let digits = if let Some(digits) = digits.strip_suffix("dev") {
        digits.strip_suffix(['-', '.']).unwrap_or(digits)
    } else {
        digits
    };
    if !digits.is_empty() {
        let digits = digits.strip_prefix(['-', '.']).unwrap_or(digits);
        if !digits
            .split(['-', '.'])
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return None;
        }
    }
    Some(match modifier {
        "patch" | "pl" | "p" => Ordering::Greater,
        "stable" if suffix.starts_with("stable") => Ordering::Equal,
        _ => Ordering::Less,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_reference_composer_for_stable_releases() {
        for (constraint, version, expected) in [
            ("1.0 - 2.0", "2.0.9", true),
            ("1.0 - 2.0", "2.1.0", false),
            ("1.0 - 2", "2.9.0", true),
            ("1.0 - 2.0.0", "2.0.1", false),
            ("1.0 - 2.0-stable", "2.0.1", false),
            ("1.0 - 2.0-rc2", "2.0.0", false),
            ("1.0 - 2.0, >= 1.5", "1.2.0", false),
            ("== 1.0, <> 2.0", "1.0.0", true),
            ("<=1.0@beta", "1.0.0", false),
            ("<= 1.0@beta", "1.0.0", true),
            ("!=1.0@dev", "1.0.0", true),
            ("@beta", "1.0.0", true),
            ("v1.2.x", "1.2.5", true),
            ("v1.2.x", "1.3.0", false),
            ("~1.2.3.4", "1.2.3.7", true),
            ("~1.2.3.4", "1.2.4.0", false),
            ("^0.0.0.1", "0.0.0.2", true),
            ("^0.0.0.1", "0.0.1.0", false),
            (">4.0.0-rc2", "4.0.0", true),
            ("<=4.0.0-rc2", "4.0.0", false),
            (">=4.0.0-p1", "4.0.0", false),
            ("<4.0.0-p1", "4.0.0", true),
            (">=6,<6.2.1|>=4.0.0-rc2,<4.2.4|>=5,<5.3.1", "8.5.5", false),
            (">=6,<6.2.1|>=4.0.0-rc2,<4.2.4|>=5,<5.3.1", "4.2.3", true),
        ] {
            let parsed = ParsedVersion::parse(version).unwrap();
            assert!(
                composer_constraint_match(constraint, parsed) == Some(expected),
                "{constraint} vs {version}"
            );
        }
    }

    #[test]
    fn treats_invalid_or_unsupported_syntax_as_unknown() {
        let version = ParsedVersion::parse("1.2.3").unwrap();
        for constraint in [
            "",
            ">=1 || nonsense",
            "<1, nonsense",
            "1.2.*.5",
            "1.2.3.4.*",
            "V1.x",
            "1.2.3|",
            "1.2.3|||^2",
            "<1,",
            "<1,,^2",
            "1  - 2",
            "^ 1",
            ">=1-notvalid",
            "1+",
            "dev-main as 1.2.3",
            "1.2.x-dev",
        ] {
            assert_eq!(
                composer_constraint_match(constraint, version),
                None,
                "{constraint}"
            );
        }
        assert!(ParsedVersion::parse("1.2.3-beta.2").is_none());
    }
}
