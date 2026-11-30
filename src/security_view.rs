use openidea_plugin::views::{Body, View};
use serde::Serialize;

use super::{
    CachedSecurityPackage, CachedSecurityProject, ComposerSnapshot, SecurityAdvisory,
    advisory_severity, append_security_status, dependency_constraint, encode_package_path,
    metadata::MetadataCache, one_line, safe_https_url, security::AdvisoryCache,
    security_package_detail, unaffected_candidate_version, valid_cve,
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum SeverityLevel {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityLevel {
    fn badge(self) -> &'static str {
        match self {
            Self::Critical => "C",
            Self::High => "H",
            Self::Medium => "M",
            Self::Low => "L",
            Self::Unknown => "?",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityUpdateTarget {
    package: String,
    version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityViewModel {
    project_label: String,
    initial_selected: Option<String>,
    checked_at: u64,
    total_issues: usize,
    package_count: usize,
    vulnerable_count: usize,
    unverified_count: usize,
    coverage_notes: Vec<String>,
    coverage_complete: bool,
    packagist_home_url: &'static str,
    updatable_targets: Vec<SecurityUpdateTarget>,
    packages: Vec<SecurityPackageItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityPackageItem {
    name: String,
    version: String,
    development: bool,
    verified: bool,
    known: bool,
    stale: bool,
    severity: SeverityLevel,
    severity_badge: &'static str,
    safe_version: Option<String>,
    can_update: bool,
    packagist_url: String,
    description_text: String,
    advisories: Vec<SecurityAdvisoryItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityAdvisoryItem {
    id: String,
    severity: SeverityLevel,
    severity_badge: &'static str,
    severity_display: Option<String>,
    title: String,
    details: Option<String>,
    affected_versions: String,
    reported_at: Option<String>,
    version_verified: bool,
    read_more_url: Option<String>,
    cve_url: Option<String>,
}

/// Renders the Composer Security view as an interactive themed HTML workspace.
pub(super) fn render_security_view(
    project_label: &str,
    security: &CachedSecurityProject,
    snapshot: Option<&ComposerSnapshot>,
    advisories_cache: &AdvisoryCache,
    metadata: &mut MetadataCache,
    selected_package: Option<&str>,
) -> View {
    let model = build_view_model(
        project_label,
        security,
        snapshot,
        advisories_cache,
        metadata,
        selected_package,
    );
    let status = build_status_line(security, &model);
    let data_json = encode_json_for_html(&model);
    let html = SECURITY_VIEW_TEMPLATE.replace("__SECURITY_DATA__", &data_json);

    let mut view = View::new(Body::Html(html));
    view.status = Some(status);
    view
}

fn build_view_model(
    project_label: &str,
    security: &CachedSecurityProject,
    snapshot: Option<&ComposerSnapshot>,
    advisories_cache: &AdvisoryCache,
    metadata: &mut MetadataCache,
    selected_package: Option<&str>,
) -> SecurityViewModel {
    let mut findings: Vec<_> = security
        .packages
        .iter()
        .filter(|(_, package)| !package.advisories.is_empty())
        .collect();
    findings.sort_by(|(left, _), (right, _)| left.cmp(right));

    let vulnerable_count = security
        .packages
        .values()
        .filter(|package| {
            package
                .advisories
                .iter()
                .any(|advisory| advisory.version_verified)
        })
        .count();
    let unverified_count = security
        .packages
        .values()
        .map(|package| {
            package
                .advisories
                .iter()
                .filter(|advisory| !advisory.version_verified)
                .count()
        })
        .sum::<usize>();
    let unknown_count = security
        .packages
        .values()
        .filter(|package| !package.known)
        .count();

    let mut packages = Vec::with_capacity(findings.len());
    let mut total_issues = 0usize;
    for (name, package) in findings {
        total_issues += package.advisories.len();
        packages.push(build_package_item(
            name,
            package,
            snapshot,
            advisories_cache,
            metadata,
        ));
    }

    let mut coverage_notes = Vec::new();
    if let Some(error) = &security.error {
        coverage_notes.push(format!("Check failed: {}", one_line(error)));
    }
    if unknown_count > 0 {
        coverage_notes.push(format!("{unknown_count} packages without Packagist data"));
    }
    if security.skipped > 0 {
        coverage_notes.push(format!(
            "{} packages outside the public Packagist catalog",
            security.skipped
        ));
    }
    if security.unavailable > 0 {
        coverage_notes.push(format!(
            "{} packages had failed Packagist lookups",
            security.unavailable
        ));
    }
    let coverage_complete = security.unavailable == 0
        && security.skipped == 0
        && unknown_count == 0
        && security.error.is_none();

    let mut updatable_targets = Vec::new();
    for pkg in &packages {
        if pkg.can_update
            && let Some(safe) = &pkg.safe_version
        {
            updatable_targets.push(SecurityUpdateTarget {
                package: pkg.name.clone(),
                version: safe.clone(),
            });
        }
    }
    let initial_selected = selected_package
        .filter(|target| packages.iter().any(|pkg| pkg.name == *target))
        .map(str::to_owned);

    SecurityViewModel {
        project_label: project_label.to_owned(),
        initial_selected,
        checked_at: security.checked_at_unix,
        total_issues,
        package_count: packages.len(),
        vulnerable_count,
        unverified_count,
        coverage_notes,
        coverage_complete,
        packagist_home_url: "https://packagist.org",
        updatable_targets,
        packages,
    }
}

fn build_package_item(
    name: &str,
    package: &CachedSecurityPackage,
    snapshot: Option<&ComposerSnapshot>,
    advisories_cache: &AdvisoryCache,
    metadata: &mut MetadataCache,
) -> SecurityPackageItem {
    let constraint = snapshot.and_then(|snap| dependency_constraint(&snap.root, name));
    let safe_version = advisories_cache
        .get(name)
        .filter(|entry| !entry.stale() && entry.known == Some(true))
        .and_then(|entry| {
            unaffected_candidate_version(
                metadata.get(name)?,
                package,
                constraint,
                &entry.advisories,
            )
        });
    let can_update = constraint.is_some() && safe_version.is_some();

    let mut items: Vec<_> = package
        .advisories
        .iter()
        .map(|matched| build_advisory_item(&matched.advisory, matched.version_verified))
        .collect();
    items.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| right.version_verified.cmp(&left.version_verified))
            .then_with(|| left.id.cmp(&right.id))
    });

    let highest_severity = items
        .iter()
        .map(|item| item.severity)
        .max()
        .unwrap_or(SeverityLevel::Unknown);
    let verified = package
        .advisories
        .iter()
        .any(|advisory| advisory.version_verified);

    let mut description_text = security_package_detail(name, package);
    if let Some(version) = &safe_version {
        description_text.push_str(&format!(
            "\n\nCandidate outside reported affected ranges: {version}"
        ));
    }

    SecurityPackageItem {
        name: name.to_owned(),
        version: package.version.clone(),
        development: package.development,
        verified,
        known: package.known,
        stale: package.stale,
        severity: highest_severity,
        severity_badge: highest_severity.badge(),
        safe_version,
        can_update,
        packagist_url: format!(
            "https://packagist.org/packages/{}",
            encode_package_path(name)
        ),
        description_text,
        advisories: items,
    }
}

fn build_advisory_item(
    advisory: &SecurityAdvisory,
    version_verified: bool,
) -> SecurityAdvisoryItem {
    let valid_cve_id = advisory.cve.as_deref().filter(|cve| valid_cve(cve));
    let id = valid_cve_id.unwrap_or(&advisory.advisory_id).to_owned();
    let raw_severity = advisory_severity(advisory);
    let severity = parse_severity(raw_severity.as_deref());
    let severity_display = raw_severity.map(|raw| {
        if raw.trim().parse::<f64>().is_ok() {
            format!("Score: {raw}")
        } else {
            format!("Severity: {raw}")
        }
    });
    let read_more_url = advisory
        .link
        .as_deref()
        .filter(|link| safe_https_url(link))
        .map(str::to_owned);
    let cve_url = valid_cve_id.map(|cve| format!("https://www.cve.org/CVERecord?id={cve}"));

    SecurityAdvisoryItem {
        id,
        severity,
        severity_badge: severity.badge(),
        severity_display,
        title: one_line(&advisory.title),
        details: advisory.details.clone(),
        affected_versions: advisory.affected_versions.clone(),
        reported_at: advisory.reported_at.as_deref().map(one_line),
        version_verified,
        read_more_url,
        cve_url,
    }
}

fn parse_severity(raw: Option<&str>) -> SeverityLevel {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return SeverityLevel::Unknown;
    };
    if let Ok(score) = raw.parse::<f64>() {
        if score >= 9.0 {
            return SeverityLevel::Critical;
        }
        if score >= 7.0 {
            return SeverityLevel::High;
        }
        if score >= 4.0 {
            return SeverityLevel::Medium;
        }
        if score > 0.0 {
            return SeverityLevel::Low;
        }
        return SeverityLevel::Unknown;
    }
    match raw.to_ascii_lowercase().as_str() {
        "critical" => SeverityLevel::Critical,
        "high" => SeverityLevel::High,
        "medium" | "moderate" => SeverityLevel::Medium,
        "low" => SeverityLevel::Low,
        _ => SeverityLevel::Unknown,
    }
}

fn build_status_line(security: &CachedSecurityProject, model: &SecurityViewModel) -> String {
    let unknown = security
        .packages
        .values()
        .filter(|package| !package.known)
        .count();
    let vulnerable_label = if model.vulnerable_count == 1 {
        "vulnerable package"
    } else {
        "vulnerable packages"
    };
    let unverified_label = if model.unverified_count == 1 {
        "unverified advisory"
    } else {
        "unverified advisories"
    };
    let mut status = format!("{} {vulnerable_label}", model.vulnerable_count);
    if model.unverified_count > 0 {
        status.push_str(&format!(" · {} {unverified_label}", model.unverified_count));
    }
    append_security_status(&mut status, security, unknown);
    status
}

fn encode_json_for_html(model: &SecurityViewModel) -> String {
    let raw = serde_json::to_string(model).unwrap_or_else(|_| "{}".into());
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => escaped.push_str("\\u003c"),
            '>' => escaped.push_str("\\u003e"),
            '&' => escaped.push_str("\\u0026"),
            '\u{2028}' => escaped.push_str("\\u2028"),
            '\u{2029}' => escaped.push_str("\\u2029"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

const SECURITY_VIEW_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {
  box-sizing: border-box;
}
html, body {
  margin: 0;
  padding: 0;
  height: 100%;
  width: 100%;
  overflow: hidden;
  background: var(--openidea-bg, #1e1f22);
  color: var(--openidea-fg, #bcbec4);
  font-family: var(--openidea-font-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
  font-size: var(--openidea-font-size, 13px);
  line-height: 1.45;
}
button {
  font: inherit;
  color: inherit;
  background: none;
  border: none;
  padding: 0;
  margin: 0;
  cursor: pointer;
}
code {
  font-family: var(--openidea-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 0.92em;
  background: color-mix(in srgb, var(--openidea-bg-elevated, #2b2d30) 85%, transparent);
  padding: 1px 5px;
  border-radius: 4px;
}
.layout {
  display: flex;
  height: 100%;
  width: 100%;
  min-width: 0;
}
/* Left summary column */
.summary-pane {
  width: 230px;
  min-width: 185px;
  flex-shrink: 0;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  overflow-y: auto;
  background: var(--openidea-bg, #1e1f22);
}
.summary-card {
  border-radius: 8px;
  padding: 12px 14px;
  background: linear-gradient(
    135deg,
    color-mix(in srgb, var(--openidea-accent, #3574f0) 24%, var(--openidea-bg-elevated, #2b2d30)),
    color-mix(in srgb, var(--openidea-accent, #3574f0) 10%, var(--openidea-bg, #1e1f22))
  );
  border: 1px solid color-mix(in srgb, var(--openidea-accent, #3574f0) 42%, var(--openidea-border, #393b40));
}
.summary-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--openidea-fg-strong, #dfe1e5);
  margin-bottom: 6px;
}
.summary-metric {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 13px;
  font-weight: 500;
  color: var(--openidea-fg-strong, #dfe1e5);
}
.summary-metric svg {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  color: var(--openidea-fg-muted, #9da0a8);
}
.summary-sub {
  margin-top: 4px;
  font-size: 11.5px;
  color: var(--openidea-fg-muted, #868a91);
}
.coverage-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 0 4px;
  font-size: 11.5px;
  color: var(--openidea-warning, #d99b26);
}
.coverage-item {
  line-height: 1.35;
}
/* Vertical icon toolbar rail */
.toolbar-rail {
  width: 32px;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  padding: 8px 0;
  border-left: 1px solid var(--openidea-border, #323438);
  border-right: 1px solid var(--openidea-border, #323438);
  background: var(--openidea-bg, #1e1f22);
}
.icon-btn {
  width: 24px;
  height: 24px;
  border-radius: 5px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--openidea-fg-muted, #9da0a8);
  transition: background-color 0.12s ease, color 0.12s ease;
}
.icon-btn:hover {
  background: var(--openidea-bg-hover, rgba(255, 255, 255, 0.08));
  color: var(--openidea-fg-strong, #dfe1e5);
}
.icon-btn:focus-visible {
  outline: 1.5px solid var(--openidea-focus-ring, #3574f0);
  outline-offset: -1px;
}
.icon-btn svg {
  width: 15px;
  height: 15px;
}
@keyframes spin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}
.icon-btn.is-spinning svg {
  animation: spin 0.8s linear infinite;
}
/* Middle tree column */
.tree-pane {
  width: 315px;
  min-width: 200px;
  max-width: 60%;
  flex-shrink: 0;
  overflow: auto;
  padding: 6px;
  outline: none;
  background: var(--openidea-bg, #1e1f22);
}
.tree-root {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  text-align: left;
  padding: 4px 6px;
  border-radius: 5px;
  font-size: 13px;
  font-weight: 500;
  color: var(--openidea-fg-strong, #dfe1e5);
}
.tree-root:hover {
  background: var(--openidea-bg-hover, rgba(255, 255, 255, 0.06));
}
.tree-root.is-selected {
  background: var(--openidea-bg-selected, #2e436e);
}
.chevron {
  width: 12px;
  height: 12px;
  flex-shrink: 0;
  color: var(--openidea-fg-muted, #868a91);
  transition: transform 0.12s ease;
}
.tree-root[aria-expanded="false"] .chevron {
  transform: rotate(-90deg);
}
.folder-icon {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  color: var(--openidea-fg-muted, #9da0a8);
}
.tree-children {
  display: flex;
  flex-direction: column;
  gap: 1px;
  margin-top: 2px;
}
.tree-children.is-collapsed {
  display: none;
}
.tree-item {
  display: flex;
  align-items: center;
  gap: 7px;
  width: 100%;
  text-align: left;
  padding: 4px 8px 4px 24px;
  border-radius: 5px;
  font-size: 12.5px;
  color: var(--openidea-fg, #bcbec4);
  white-space: nowrap;
}
.tree-item:hover {
  background: var(--openidea-bg-hover, rgba(255, 255, 255, 0.06));
}
.tree-item.is-selected {
  background: var(--openidea-bg-selected, #2e436e);
  color: var(--openidea-fg-strong, #ffffff);
}
.tree-item-label {
  overflow: hidden;
  text-overflow: ellipsis;
}
.pkg-icon {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
  color: var(--openidea-fg-muted, #868a91);
}
.tree-item.is-selected .pkg-icon {
  color: color-mix(in srgb, var(--openidea-fg-strong, #ffffff) 85%, transparent);
}
/* Severity badges */
.sev-badge {
  width: 16px;
  height: 16px;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  font-size: 10px;
  font-weight: 700;
  line-height: 1;
  color: #ffffff;
  letter-spacing: -0.02em;
}
.sev-critical { background: #c93b3b; }
.sev-high     { background: #d9534f; }
.sev-medium   { background: #d48817; }
.sev-low      { background: #3b82f6; }
.sev-unknown  { background: #6b7280; }
/* Resizable splitter */
.splitter {
  width: 5px;
  flex-shrink: 0;
  cursor: col-resize;
  position: relative;
  background: transparent;
}
.splitter::after {
  content: "";
  position: absolute;
  top: 0;
  bottom: 0;
  left: 2px;
  width: 1px;
  background: var(--openidea-border, #323438);
  transition: background-color 0.12s ease, width 0.12s ease;
}
.splitter:hover::after,
.splitter.is-dragging::after {
  left: 1px;
  width: 2px;
  background: var(--openidea-accent, #3574f0);
}
/* Right detail pane */
.detail-pane {
  flex: 1;
  min-width: 0;
  overflow-y: auto;
  padding: 16px 24px 28px;
  background: var(--openidea-bg, #1e1f22);
}
.detail-header {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 16px;
  flex-wrap: wrap;
}
.detail-headline {
  font-size: 13px;
  color: var(--openidea-fg, #bcbec4);
}
.detail-headline strong {
  color: var(--openidea-fg-strong, #dfe1e5);
  font-weight: 600;
}
.powered-by {
  font-size: 12px;
  color: var(--openidea-fg-muted, #868a91);
  flex-shrink: 0;
}
.action-link {
  color: var(--openidea-link, #548af7);
  font-size: 13px;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  text-align: left;
}
.action-link:hover {
  text-decoration: underline;
}
.action-link:focus-visible {
  outline: 1.5px solid var(--openidea-focus-ring, #3574f0);
  outline-offset: 2px;
  border-radius: 3px;
}
.actions-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
  margin-top: 14px;
  margin-bottom: 22px;
}
.action-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.copied-pill {
  font-size: 11px;
  color: var(--openidea-success, #57965c);
  font-weight: 500;
}
.warning-note {
  font-size: 12px;
  color: var(--openidea-warning, #e09622);
  margin-top: 4px;
}
.advisories-list {
  display: flex;
  flex-direction: column;
  gap: 22px;
}
.advisory-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.advisory-header {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.advisory-id {
  font-size: 13px;
  font-weight: 600;
  color: var(--openidea-fg-strong, #dfe1e5);
}
.pill-unverified {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 4px;
  background: color-mix(in srgb, var(--openidea-warning, #e09622) 18%, transparent);
  color: var(--openidea-warning, #e09622);
  border: 1px solid color-mix(in srgb, var(--openidea-warning, #e09622) 40%, transparent);
}
.advisory-body {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.52;
  color: var(--openidea-fg, #bcbec4);
  white-space: pre-wrap;
  word-break: break-word;
}
.advisory-body.has-details {
  color: var(--openidea-fg-strong, #dfe1e5);
  font-weight: 500;
}
.advisory-details {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.52;
  color: var(--openidea-fg, #bcbec4);
  white-space: pre-wrap;
  word-break: break-word;
}
.advisory-meta {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 11.5px;
  color: var(--openidea-fg-muted, #868a91);
}
.advisory-links {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 12.5px;
  margin-top: 2px;
}
.link-sep {
  color: var(--openidea-border, #43454a);
  user-select: none;
}
.empty-pane {
  height: 100%;
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: flex-start;
  gap: 10px;
  padding: 24px 32px;
  max-width: 560px;
}
.empty-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--openidea-fg-strong, #dfe1e5);
}
.empty-text {
  font-size: 12.5px;
  color: var(--openidea-fg-muted, #9da0a8);
}
.btn-primary {
  padding: 6px 12px;
  border-radius: 6px;
  font-size: 12.5px;
  font-weight: 500;
  background: var(--openidea-accent, #3574f0);
  color: var(--openidea-fg-on-accent, #ffffff);
}
.btn-primary:hover {
  filter: brightness(1.08);
}
.btn-update-all {
  width: 100%;
  padding: 6px 10px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 500;
  text-align: center;
  background: color-mix(in srgb, var(--openidea-accent, #3574f0) 18%, var(--openidea-bg-elevated, #2b2d30));
  color: var(--openidea-fg-strong, #dfe1e5);
  border: 1px solid color-mix(in srgb, var(--openidea-accent, #3574f0) 45%, var(--openidea-border, #393b40));
  transition: background-color 0.12s ease;
}
.btn-update-all:hover {
  background: color-mix(in srgb, var(--openidea-accent, #3574f0) 30%, var(--openidea-bg-elevated, #2b2d30));
}
.tree-controls {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-bottom: 6px;
  padding: 2px 2px 6px;
  border-bottom: 1px solid var(--openidea-border, #323438);
}
.tree-search {
  width: 100%;
  padding: 4px 8px;
  border-radius: 5px;
  font: inherit;
  font-size: 12px;
  color: var(--openidea-fg-strong, #dfe1e5);
  background: var(--openidea-bg-input, #2b2d30);
  border: 1px solid var(--openidea-border, #393b40);
  outline: none;
}
.tree-search:focus {
  border-color: var(--openidea-focus-ring, #3574f0);
}
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.filter-chip {
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 11px;
  color: var(--openidea-fg-muted, #9da0a8);
  background: var(--openidea-bg-elevated, #2b2d30);
  border: 1px solid var(--openidea-border, #393b40);
}
.filter-chip:hover {
  color: var(--openidea-fg-strong, #dfe1e5);
}
.filter-chip.is-active {
  background: var(--openidea-bg-selected, #2e436e);
  color: var(--openidea-fg-strong, #ffffff);
  border-color: color-mix(in srgb, var(--openidea-accent, #3574f0) 60%, var(--openidea-border, #393b40));
}
.tree-empty {
  padding: 12px 8px;
  font-size: 12px;
  color: var(--openidea-fg-muted, #868a91);
}
</style>
</head>
<body>
<div class="layout" id="app"></div>
<script id="security-data" type="application/json">__SECURITY_DATA__</script>
<script>
(function () {
  var dataNode = document.getElementById("security-data");
  var model = {};
  try {
    model = JSON.parse(dataNode ? dataNode.textContent : "{}");
  } catch (_) {
    model = { packages: [], coverageNotes: [] };
  }

  var packages = Array.isArray(model.packages) ? model.packages : [];
  var updatableTargets = Array.isArray(model.updatableTargets) ? model.updatableTargets : [];
  var defaultSelection = model.initialSelected && packages.some(function (p) { return p.name === model.initialSelected; })
    ? model.initialSelected
    : (packages.length > 0 ? packages[0].name : null);
  var state = {
    expanded: true,
    selectedName: defaultSelection,
    query: "",
    severityFilter: "all",
    refreshing: false
  };

  function postAction(payload) {
    if (window.openidea && typeof window.openidea.postMessage === "function") {
      window.openidea.postMessage(JSON.stringify(payload));
    }
  }

  function svgEl(paths, extraClass) {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.4");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    if (extraClass) {
      svg.setAttribute("class", extraClass);
    }
    paths.forEach(function (d) {
      var path = document.createElementNS(ns, "path");
      path.setAttribute("d", d);
      svg.appendChild(path);
    });
    return svg;
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function createSeverityBadge(severity, letter) {
    var badge = el("span", "sev-badge sev-" + (severity || "unknown"), letter || "?");
    badge.setAttribute("title", "Severity: " + (severity || "unknown"));
    return badge;
  }

  function createSummaryPane() {
    var pane = el("aside", "summary-pane");
    var card = el("div", "summary-card");
    card.appendChild(el("div", "summary-title", "Vulnerable Dependencies"));

    var issueCount = model.totalIssues || 0;
    var issueLabel = issueCount === 1 ? "issue" : "issues";
    var metricClass = "summary-metric " + (issueCount > 0 ? "is-alert" : (model.coverageComplete ? "is-clean" : "is-warn"));
    var metric = el("div", metricClass);

    var shieldIcon = issueCount === 0 && model.coverageComplete
      ? svgEl(["M8 1.8L13 3.8V7.6C13 10.9 10.9 13.4 8 14.3C5.1 13.4 3 10.9 3 7.6V3.8L8 1.8Z", "M5.8 8.1L7.3 9.6L10.4 6.5"])
      : svgEl(["M8 1.8L13 3.8V7.6C13 10.9 10.9 13.4 8 14.3C5.1 13.4 3 10.9 3 7.6V3.8L8 1.8Z", "M8 5.4V8.5", "M8 10.9H8.01"]);
    metric.appendChild(shieldIcon);
    metric.appendChild(el("span", null, issueCount + " " + issueLabel));
    card.appendChild(metric);

    var pkgCount = model.packageCount || 0;
    var subText = pkgCount > 0
      ? "in " + pkgCount + (pkgCount === 1 ? " package" : " packages")
      : (model.coverageComplete ? "in composer.lock" : "Coverage is incomplete");
    if ((model.unverifiedCount || 0) > 0) {
      subText += " \u00b7 " + model.unverifiedCount + " unverified";
    }
    if (model.checkedAt) {
      var scannedAt = new Date(model.checkedAt * 1000).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit"
      });
      subText += " \u00b7 " + scannedAt;
    }
    card.appendChild(el("div", "summary-sub", subText));
    pane.appendChild(card);

    if (updatableTargets.length > 0) {
      var updateAllBtn = el("button", "btn-update-all", "Update All Safe (" + updatableTargets.length + ")");
      updateAllBtn.type = "button";
      updateAllBtn.addEventListener("click", function () {
        postAction({ action: "updateAllSafe", targets: updatableTargets });
      });
      pane.appendChild(updateAllBtn);
    }

    if (Array.isArray(model.coverageNotes) && model.coverageNotes.length > 0) {
      var list = el("div", "coverage-list");
      model.coverageNotes.forEach(function (note) {
        list.appendChild(el("div", "coverage-item", note));
      });
      pane.appendChild(list);
    }
    return pane;
  }

  function createToolbarRail(onExpandToggle) {
    var rail = el("div", "toolbar-rail");

    var refreshBtn = el("button", "icon-btn" + (state.refreshing ? " is-spinning" : ""));
    refreshBtn.type = "button";
    refreshBtn.title = "Refresh Packagist security check";
    refreshBtn.setAttribute("aria-label", "Refresh");
    refreshBtn.appendChild(svgEl([
      "M13.2 7.5A5.2 5.2 0 1 1 11.7 4.2",
      "M13.2 2.2V5H10.4"
    ]));
    refreshBtn.addEventListener("click", function () {
      state.refreshing = true;
      refreshBtn.classList.add("is-spinning");
      postAction({ action: "refresh" });
    });
    rail.appendChild(refreshBtn);

    if (packages.length > 0) {
      var expandBtn = el("button", "icon-btn");
      expandBtn.type = "button";
      expandBtn.title = "Expand All";
      expandBtn.setAttribute("aria-label", "Expand All");
      expandBtn.appendChild(svgEl(["M5 6.5L8 3.5L11 6.5", "M5 9.5L8 12.5L11 9.5"]));
      expandBtn.addEventListener("click", function () {
        onExpandToggle(true);
      });
      rail.appendChild(expandBtn);

      var collapseBtn = el("button", "icon-btn");
      collapseBtn.type = "button";
      collapseBtn.title = "Collapse All";
      collapseBtn.setAttribute("aria-label", "Collapse All");
      collapseBtn.appendChild(svgEl(["M5 4L8 7L11 4", "M5 12L8 9L11 12"]));
      collapseBtn.addEventListener("click", function () {
        onExpandToggle(false);
      });
      rail.appendChild(collapseBtn);
    }
    return rail;
  }

  function createActionLink(label, onClick) {
    var btn = el("button", "action-link", label);
    btn.type = "button";
    btn.addEventListener("click", onClick);
    return btn;
  }

  function renderDetails(detailPane) {
    detailPane.textContent = "";

    if (packages.length === 0) {
      var empty = el("div", "empty-pane");
      empty.appendChild(el(
        "div",
        "empty-title",
        model.coverageComplete
          ? "No known Packagist advisories affect locked dependencies."
          : "Coverage is incomplete. No applicable advisories in the available results."
      ));
      var sub = el(
        "div",
        "empty-text",
        "Checked against Packagist security advisories for " + (model.projectLabel || "this project") + "."
      );
      empty.appendChild(sub);
      var btn = el("button", "btn-primary", "Refresh Security Check");
      btn.type = "button";
      btn.addEventListener("click", function () {
        postAction({ action: "refresh" });
      });
      empty.appendChild(btn);
      detailPane.appendChild(empty);
      return;
    }

    var pkg = packages.find(function (item) { return item.name === state.selectedName; }) || null;
    if (!pkg) {
      var hint = el("div", "empty-pane");
      hint.appendChild(el("div", "empty-title", model.projectLabel || "Composer Project"));
      hint.appendChild(el("div", "empty-text", "Select a dependency in the tree to inspect its Packagist security advisories."));
      detailPane.appendChild(hint);
      return;
    }

    var header = el("div", "detail-header");
    var headline = el("div", "detail-headline");
    headline.appendChild(document.createTextNode("Dependency "));
    headline.appendChild(el("strong", null, "php:" + pkg.name + ":" + pkg.version));
    headline.appendChild(document.createTextNode(pkg.verified ? " is vulnerable" : " may be affected"));
    header.appendChild(headline);

    var powered = el("div", "powered-by");
    powered.appendChild(document.createTextNode("Results powered by "));
    var packagistLink = createActionLink("Packagist", function () {
      postAction({ action: "openUrl", url: model.packagistHomeUrl || "https://packagist.org" });
    });
    packagistLink.style.fontSize = "12px";
    powered.appendChild(packagistLink);
    header.appendChild(powered);
    detailPane.appendChild(header);

    var actions = el("div", "actions-stack");

    function addCopyAction(label, textToCopy) {
      var row = el("div", "action-row");
      var feedback = el("span", "copied-pill", "");
      var link = createActionLink(label, function () {
        postAction({ action: "copy", text: textToCopy });
        feedback.textContent = "Copied";
        setTimeout(function () { feedback.textContent = ""; }, 1800);
      });
      row.appendChild(link);
      row.appendChild(feedback);
      actions.appendChild(row);
    }

    addCopyAction("Copy description to clipboard", pkg.descriptionText || "");
    if (pkg.safeVersion) {
      addCopyAction("Copy safe version (" + pkg.safeVersion + ") to clipboard", pkg.safeVersion);
      if (pkg.canUpdate) {
        actions.appendChild(createActionLink("Update to " + pkg.safeVersion, function () {
          postAction({ action: "updatePackage", package: pkg.name, version: pkg.safeVersion });
        }));
      }
    }
    actions.appendChild(createActionLink("View on Packagist \u2197", function () {
      postAction({ action: "openUrl", url: pkg.packagistUrl });
    }));

    if (pkg.stale) {
      actions.appendChild(el("div", "warning-note", "Cached Packagist advisory data may be stale. Click Refresh to re-check."));
    }
    detailPane.appendChild(actions);

    var list = el("div", "advisories-list");
    (pkg.advisories || []).forEach(function (adv) {
      var card = el("article", "advisory-card");
      var advHeader = el("div", "advisory-header");
      advHeader.appendChild(createSeverityBadge(adv.severity, adv.severityBadge));
      var titleText = adv.id + (adv.severityDisplay ? ", " + adv.severityDisplay : "");
      advHeader.appendChild(el("span", "advisory-id", titleText));
      if (!adv.versionVerified) {
        advHeader.appendChild(el("span", "pill-unverified", "Unverified version range"));
      }
      card.appendChild(advHeader);

      var hasDetails = Boolean(adv.details && adv.details !== adv.title);
      if (adv.title) {
        card.appendChild(el("p", hasDetails ? "advisory-body has-details" : "advisory-body", adv.title));
      }
      if (hasDetails) {
        card.appendChild(el("p", "advisory-details", adv.details));
      }

      var meta = el("div", "advisory-meta");
      var affected = el("span");
      affected.appendChild(document.createTextNode("Affected versions: "));
      affected.appendChild(el("code", null, adv.affectedVersions || "*"));
      meta.appendChild(affected);
      if (adv.reportedAt) {
        meta.appendChild(el("span", null, "Reported: " + adv.reportedAt));
      }
      card.appendChild(meta);

      if (adv.readMoreUrl || adv.cveUrl) {
        var links = el("div", "advisory-links");
        if (adv.readMoreUrl) {
          links.appendChild(createActionLink("Read More \u2197", function () {
            postAction({ action: "openUrl", url: adv.readMoreUrl });
          }));
        }
        if (adv.readMoreUrl && adv.cveUrl) {
          links.appendChild(el("span", "link-sep", "|"));
        }
        if (adv.cveUrl) {
          links.appendChild(createActionLink("CVE Record \u2197", function () {
            postAction({ action: "openUrl", url: adv.cveUrl });
          }));
        }
        card.appendChild(links);
      }

      list.appendChild(card);
    });
    detailPane.appendChild(list);
  }

  function matchesFilters(pkg) {
    if (state.severityFilter === "unverified") {
      if (pkg.verified) return false;
    } else if (state.severityFilter !== "all" && pkg.severity !== state.severityFilter) {
      return false;
    }
    var q = state.query.trim().toLowerCase();
    if (!q) return true;
    if ((pkg.name || "").toLowerCase().indexOf(q) >= 0) return true;
    if ((pkg.version || "").toLowerCase().indexOf(q) >= 0) return true;
    return (pkg.advisories || []).some(function (adv) {
      return (adv.id || "").toLowerCase().indexOf(q) >= 0;
    });
  }

  function render() {
    var root = document.getElementById("app");
    root.textContent = "";

    var detailPane = el("main", "detail-pane");
    var treePane = null;
    var rootBtn = null;
    var childrenBox = null;
    var emptyNotice = null;
    var pkgButtons = [];
    var filteredPackages = [];

    function syncSelection(scrollIntoView) {
      if (rootBtn) {
        rootBtn.classList.toggle("is-selected", state.selectedName === null && filteredPackages.length > 0);
      }
      pkgButtons.forEach(function (entry) {
        var active = entry.name === state.selectedName;
        entry.btn.classList.toggle("is-selected", active);
        if (active && scrollIntoView) {
          entry.btn.scrollIntoView({ block: "nearest" });
        }
      });
      renderDetails(detailPane);
    }

    function applyFilter(scrollSelection) {
      filteredPackages = packages.filter(matchesFilters);
      childrenBox.textContent = "";
      pkgButtons = [];
      if (filteredPackages.length > 0) {
        if (!filteredPackages.some(function (p) { return p.name === state.selectedName; })) {
          state.selectedName = filteredPackages[0].name;
        }
        filteredPackages.forEach(function (pkg) {
          var itemBtn = el("button", "tree-item");
          itemBtn.type = "button";
          itemBtn.appendChild(createSeverityBadge(pkg.severity, pkg.severityBadge));
          itemBtn.appendChild(svgEl([
            "M8 2.1L13.2 5V11L8 13.9L2.8 11V5L8 2.1Z",
            "M8 8V13.9",
            "M2.8 5L8 8L13.2 5"
          ], "pkg-icon"));
          itemBtn.appendChild(el("span", "tree-item-label", "php:" + pkg.name + ":" + pkg.version));
          itemBtn.addEventListener("click", function () {
            state.selectedName = pkg.name;
            syncSelection(false);
          });
          pkgButtons.push({ name: pkg.name, btn: itemBtn });
          childrenBox.appendChild(itemBtn);
        });
        if (emptyNotice) emptyNotice.style.display = "none";
      } else {
        if (emptyNotice) emptyNotice.style.display = "block";
      }
      syncSelection(Boolean(scrollSelection));
    }

    function setExpanded(nextExpanded) {
      state.expanded = nextExpanded;
      if (rootBtn) rootBtn.setAttribute("aria-expanded", nextExpanded ? "true" : "false");
      if (childrenBox) childrenBox.classList.toggle("is-collapsed", !nextExpanded);
    }

    root.appendChild(createSummaryPane());
    root.appendChild(createToolbarRail(setExpanded));

    if (packages.length > 0) {
      treePane = el("nav", "tree-pane");
      treePane.tabIndex = 0;
      treePane.setAttribute("aria-label", "Vulnerable packages");

      var controls = el("div", "tree-controls");
      var searchInput = el("input", "tree-search");
      searchInput.type = "search";
      searchInput.placeholder = "Filter packages or CVEs...";
      searchInput.value = state.query;
      searchInput.addEventListener("input", function () {
        state.query = searchInput.value || "";
        applyFilter(false);
      });
      controls.appendChild(searchInput);

      var filterDefs = [
        { key: "all", label: "All (" + packages.length + ")" },
        { key: "critical", label: "Critical" },
        { key: "high", label: "High" },
        { key: "medium", label: "Medium" },
        { key: "low", label: "Low" },
        { key: "unverified", label: "Unverified" }
      ];
      var filterBar = el("div", "filter-bar");
      var filterButtons = [];
      filterDefs.forEach(function (def) {
        var count = def.key === "all"
          ? packages.length
          : def.key === "unverified"
            ? packages.filter(function (p) { return !p.verified; }).length
            : packages.filter(function (p) { return p.severity === def.key; }).length;
        if (def.key !== "all" && count === 0) return;
        var chip = el("button", "filter-chip" + (state.severityFilter === def.key ? " is-active" : ""), def.key === "all" ? def.label : def.label + " (" + count + ")");
        chip.type = "button";
        chip.addEventListener("click", function () {
          state.severityFilter = def.key;
          filterButtons.forEach(function (entry) {
            entry.btn.classList.toggle("is-active", entry.key === state.severityFilter);
          });
          applyFilter(false);
        });
        filterButtons.push({ key: def.key, btn: chip });
        filterBar.appendChild(chip);
      });
      if (filterButtons.length > 1) {
        controls.appendChild(filterBar);
      }
      treePane.appendChild(controls);

      rootBtn = el("button", "tree-root");
      rootBtn.type = "button";
      rootBtn.setAttribute("aria-expanded", "true");
      rootBtn.appendChild(svgEl(["M4.5 6L8 9.5L11.5 6"], "chevron"));
      rootBtn.appendChild(svgEl(["M2 3.5H6L7.3 5H14V12.5H2V3.5Z"], "folder-icon"));
      rootBtn.appendChild(el("span", "tree-item-label", model.projectLabel || "Composer"));
      rootBtn.addEventListener("click", function () {
        state.selectedName = null;
        setExpanded(!state.expanded);
        syncSelection(false);
      });
      treePane.appendChild(rootBtn);

      childrenBox = el("div", "tree-children");
      treePane.appendChild(childrenBox);

      emptyNotice = el("div", "tree-empty", "No matching vulnerable dependencies.");
      emptyNotice.style.display = "none";
      treePane.appendChild(emptyNotice);

      treePane.addEventListener("keydown", function (event) {
        if (event.target && event.target.tagName === "INPUT") return;
        if (filteredPackages.length === 0) return;
        var idx = filteredPackages.findIndex(function (p) { return p.name === state.selectedName; });
        if (event.key === "ArrowDown") {
          event.preventDefault();
          if (!state.expanded) setExpanded(true);
          var next = idx < 0 ? 0 : Math.min(filteredPackages.length - 1, idx + 1);
          state.selectedName = filteredPackages[next].name;
          syncSelection(true);
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          var prev = idx <= 0 ? 0 : idx - 1;
          state.selectedName = filteredPackages[prev].name;
          syncSelection(true);
        } else if (event.key === "Home") {
          event.preventDefault();
          state.selectedName = filteredPackages[0].name;
          syncSelection(true);
        } else if (event.key === "End") {
          event.preventDefault();
          state.selectedName = filteredPackages[filteredPackages.length - 1].name;
          syncSelection(true);
        } else if (event.key === "ArrowLeft" && state.expanded) {
          event.preventDefault();
          setExpanded(false);
        } else if (event.key === "ArrowRight" && !state.expanded) {
          event.preventDefault();
          setExpanded(true);
        }
      });

      var splitter = el("div", "splitter");
      splitter.addEventListener("pointerdown", function (startEvent) {
        startEvent.preventDefault();
        splitter.classList.add("is-dragging");
        var startX = startEvent.clientX;
        var startWidth = treePane.getBoundingClientRect().width;
        function onMove(moveEvent) {
          var nextWidth = Math.max(200, Math.min(640, startWidth + (moveEvent.clientX - startX)));
          treePane.style.width = nextWidth + "px";
        }
        function onUp() {
          splitter.classList.remove("is-dragging");
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        }
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      });

      root.appendChild(treePane);
      root.appendChild(splitter);
      applyFilter(Boolean(model.initialSelected));
    }

    root.appendChild(detailPane);
    if (packages.length === 0) {
      syncSelection(false);
    }
  }

  render();
})();
</script>
</body>
</html>
"##;
