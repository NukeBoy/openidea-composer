use openidea_plugin::{Error, HttpRequest, host};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::metadata::fetch_with_identity_retry;
use super::{
    CachedSecurityProject, PACKAGIST_AGENT, advisory_severity, encode_component, valid_cve,
};

const CACHE_FILE: &str = "cve-details-v1.json";
const MAX_CACHE_ENTRIES: usize = 512;
const MAX_CACHE_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const SUCCESS_TTL_SECS: u64 = 7 * 86_400;
const FAILURE_TTL_SECS: u64 = 3_600;
const MAX_ENRICH_PER_PASS: usize = 32;

#[derive(Default)]
pub(super) struct CveCache {
    loaded: bool,
    dirty: bool,
    entries: HashMap<String, CachedCveEntry>,
    cveawg_denied: bool,
    osv_denied: bool,
}

#[derive(Clone, Deserialize, Serialize)]
struct CachedCveEntry {
    checked_at: u64,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

impl CachedCveEntry {
    fn is_fresh(&self, now: u64) -> bool {
        let ttl = if self.score.is_some() || self.severity.is_some() {
            SUCCESS_TTL_SECS
        } else {
            FAILURE_TTL_SECS
        };
        now.saturating_sub(self.checked_at) < ttl
    }

    fn effective_severity(&self) -> Option<String> {
        if let Some(score) = self.score {
            Some(format!("{score:.1}"))
        } else {
            self.severity.clone()
        }
    }
}

impl CveCache {
    /// Fills missing CVSS severities and enriches CVE descriptions for matched advisories.
    pub(super) fn enrich_project(
        &mut self,
        project: &mut CachedSecurityProject,
        force: bool,
    ) {
        self.load();
        let now = unix_seconds();

        // Collect unique CVEs across triggered findings, prioritizing advisories
        // whose severity is completely missing, then those lacking a numeric CVSS score.
        let mut priority_missing: Vec<String> = Vec::new();
        let mut priority_other: Vec<String> = Vec::new();
        for package in project.packages.values() {
            for matched in &package.advisories {
                let Some(cve) = matched
                    .advisory
                    .cve
                    .as_deref()
                    .filter(|id| valid_cve(id))
                else {
                    continue;
                };
                let existing = advisory_severity(&matched.advisory);
                let has_numeric = existing
                    .as_deref()
                    .is_some_and(|raw| raw.trim().parse::<f64>().is_ok());
                if existing.is_none() {
                    priority_missing.push(cve.to_owned());
                } else if !has_numeric {
                    priority_other.push(cve.to_owned());
                }
            }
        }
        priority_missing.sort_unstable();
        priority_missing.dedup();
        priority_other.sort_unstable();
        priority_other.dedup();
        priority_other.retain(|cve| priority_missing.binary_search(cve).is_err());

        let mut candidates = priority_missing;
        candidates.extend(priority_other);

        let due: Vec<String> = candidates
            .into_iter()
            .filter(|cve| force || !self.entries.get(cve).is_some_and(|entry| entry.is_fresh(now)))
            .take(MAX_ENRICH_PER_PASS)
            .collect();

        if !due.is_empty() && !(self.cveawg_denied && self.osv_denied) {
            let task = host::begin_task("Composer: fetching CVE severity scores", true);
            let total = due.len() as u32;
            for (index, cve) in due.iter().enumerate() {
                if task.is_cancelled() || (self.cveawg_denied && self.osv_denied) {
                    break;
                }
                task.report(
                    index as u32,
                    Some(total),
                    Some(&format!("Checking {cve} ({}/{total})", index + 1)),
                );
                if let Some(entry) = self.fetch_cve_entry(cve) {
                    self.entries.insert(cve.clone(), entry);
                    self.dirty = true;
                }
            }
            self.flush();
        }

        for package in project.packages.values_mut() {
            for matched in &mut package.advisories {
                let Some(cve) = matched
                    .advisory
                    .cve
                    .as_deref()
                    .filter(|id| valid_cve(id))
                else {
                    continue;
                };
                let Some(entry) = self.entries.get(cve) else {
                    continue;
                };
                let current_is_numeric = advisory_severity(&matched.advisory)
                    .is_some_and(|raw| raw.trim().parse::<f64>().is_ok());
                if (!current_is_numeric && entry.score.is_some())
                    || (advisory_severity(&matched.advisory).is_none()
                        && entry.effective_severity().is_some())
                {
                    if let Some(severity) = entry.effective_severity() {
                        matched.advisory.severity = Some(Value::String(severity));
                    }
                }
                if matched.advisory.details.is_none() {
                    matched.advisory.details = entry.description.clone();
                }
            }
        }
    }

    fn fetch_cve_entry(&mut self, cve: &str) -> Option<CachedCveEntry> {
        let now = unix_seconds();
        let mut best_score: Option<f64> = None;
        let mut best_severity: Option<String> = None;
        let mut best_description: Option<String> = None;
        let mut any_network_ok = false;

        if !self.cveawg_denied {
            let url = format!("https://cveawg.mitre.org/api/cve/{}", encode_component(cve));
            match fetch_json(&url) {
                Ok(Some(json)) => {
                    any_network_ok = true;
                    let (score, severity, description) = parse_cveawg_record(&json);
                    best_score = score;
                    best_severity = severity;
                    best_description = description;
                }
                Ok(None) => {
                    any_network_ok = true;
                }
                Err(Error::Denied(_)) => {
                    self.cveawg_denied = true;
                }
                Err(_) => {}
            }
        }

        if best_score.is_none() && !self.osv_denied {
            let url = format!("https://api.osv.dev/v1/vulns/{}", encode_component(cve));
            match fetch_json(&url) {
                Ok(Some(json)) => {
                    any_network_ok = true;
                    let (score, severity, description) = parse_osv_record(&json);
                    if best_score.is_none() {
                        best_score = score;
                    }
                    if best_severity.is_none() {
                        best_severity = severity;
                    }
                    if best_description.is_none() {
                        best_description = description;
                    }
                }
                Ok(None) => {
                    any_network_ok = true;
                }
                Err(Error::Denied(_)) => {
                    self.osv_denied = true;
                }
                Err(_) => {}
            }
        }

        if !any_network_ok {
            return None;
        }
        Some(CachedCveEntry {
            checked_at: now,
            score: best_score,
            severity: best_severity,
            description: best_description,
        })
    }

    fn load(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let Ok(path) = cache_file_path() else {
            return;
        };
        let Ok(info) = host::fs::stat(&path) else {
            return;
        };
        if info.size > MAX_CACHE_BYTES as u64 {
            return;
        }
        let Ok(bytes) = host::fs::read_bytes(&path) else {
            return;
        };
        let Ok(parsed) = serde_json::from_slice::<BTreeMap<String, CachedCveEntry>>(&bytes) else {
            return;
        };
        self.entries = parsed.into_iter().take(MAX_CACHE_ENTRIES).collect();
    }

    fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let Ok(path) = cache_file_path() else {
            return;
        };
        let mut sorted: BTreeMap<&str, &CachedCveEntry> = BTreeMap::new();
        for (key, value) in &self.entries {
            sorted.insert(key.as_str(), value);
        }
        while sorted.len() > MAX_CACHE_ENTRIES {
            let Some(oldest) = sorted
                .iter()
                .min_by_key(|(_, entry)| entry.checked_at)
                .map(|(&key, _)| key)
            else {
                break;
            };
            sorted.remove(oldest);
        }
        if let Ok(bytes) = serde_json::to_vec(&sorted)
            && bytes.len() <= MAX_CACHE_BYTES
        {
            let _ = host::fs::write_bytes(&path, &bytes);
        }
    }
}

fn cache_file_path() -> Result<String, Error> {
    let root = host::fs::plugin_dir()?;
    Ok(Path::new(&root)
        .join(CACHE_FILE)
        .to_string_lossy()
        .into_owned())
}

fn fetch_json(url: &str) -> Result<Option<Value>, Error> {
    let mut request = HttpRequest::get(url);
    request.timeout_ms = Some(6_000);
    request.headers.extend([
        ("Accept".into(), "application/json".into()),
        ("User-Agent".into(), PACKAGIST_AGENT.into()),
    ]);
    let response = fetch_with_identity_retry(request, 8_000)?;
    if response.status == 404 {
        return Ok(None);
    }
    if response.status != 200 || response.body.len() > MAX_RESPONSE_BYTES {
        return Err(format!("HTTP {}", response.status).into());
    }
    let parsed: Value = serde_json::from_slice(&response.body)
        .map_err(|err| Error::Invalid(format!("invalid CVE JSON: {err}")))?;
    Ok(Some(parsed))
}

pub(super) fn parse_cveawg_record(doc: &Value) -> (Option<f64>, Option<String>, Option<String>) {
    let cna = doc.get("containers").and_then(|c| c.get("cna"));
    let mut metrics: Vec<&Value> = Vec::new();
    if let Some(items) = cna.and_then(|c| c.get("metrics")).and_then(Value::as_array) {
        metrics.extend(items);
    }
    if let Some(adp_items) = doc
        .get("containers")
        .and_then(|c| c.get("adp"))
        .and_then(Value::as_array)
    {
        for adp in adp_items {
            if let Some(items) = adp.get("metrics").and_then(Value::as_array) {
                metrics.extend(items);
            }
        }
    }

    let mut score = None;
    let mut severity = None;
    for key in ["cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"] {
        for metric in &metrics {
            let Some(cvss) = metric.get(key) else {
                continue;
            };
            if score.is_none() {
                score = cvss
                    .get("baseScore")
                    .and_then(Value::as_f64)
                    .filter(|s| (0.0..=10.0).contains(s));
            }
            if severity.is_none() {
                severity = cvss
                    .get("baseSeverity")
                    .and_then(Value::as_str)
                    .map(normalize_severity_word)
                    .filter(|s| !s.is_empty());
            }
            if score.is_some() {
                break;
            }
        }
        if score.is_some() {
            break;
        }
    }

    let description = cna
        .and_then(|c| c.get("descriptions"))
        .and_then(Value::as_array)
        .and_then(|descriptions| {
            descriptions
                .iter()
                .find(|item| {
                    item.get("lang")
                        .and_then(Value::as_str)
                        .is_some_and(|lang| lang.to_ascii_lowercase().starts_with("en"))
                })
                .or_else(|| descriptions.first())
                .and_then(|item| item.get("value"))
                .and_then(Value::as_str)
                .map(clean_description)
                .filter(|text| !text.is_empty())
        });

    (score, severity, description)
}

pub(super) fn parse_osv_record(doc: &Value) -> (Option<f64>, Option<String>, Option<String>) {
    let mut score = None;
    if let Some(items) = doc.get("severity").and_then(Value::as_array) {
        for item in items {
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            let raw_score = item.get("score").and_then(Value::as_str).unwrap_or("");
            if kind == "CVSS_V3" || raw_score.starts_with("CVSS:3.") {
                if let Some(parsed) = cvss_v3_base_score(raw_score) {
                    score = Some(parsed);
                    break;
                }
            } else if let Ok(num) = raw_score.trim().parse::<f64>()
                && (0.0..=10.0).contains(&num)
            {
                score = Some(num);
                break;
            }
        }
    }

    let severity = doc
        .get("database_specific")
        .and_then(|db| db.get("severity"))
        .and_then(Value::as_str)
        .map(normalize_severity_word)
        .filter(|s| !s.is_empty());

    let description = doc
        .get("details")
        .or_else(|| doc.get("summary"))
        .and_then(Value::as_str)
        .map(clean_description)
        .filter(|text| !text.is_empty());

    (score, severity, description)
}

/// Computes the CVSS v3.0 / v3.1 base score from a standard CVSS vector string.
pub(super) fn cvss_v3_base_score(vector: &str) -> Option<f64> {
    let mut av = None;
    let mut ac = None;
    let mut pr = None;
    let mut ui = None;
    let mut scope_changed = None;
    let mut conf = None;
    let mut integ = None;
    let mut avail = None;

    for part in vector.split('/') {
        let Some((key, val)) = part.split_once(':') else {
            continue;
        };
        match key {
            "CVSS" => {
                if !val.starts_with("3.") {
                    return None;
                }
            }
            "AV" => {
                av = match val {
                    "N" => Some(0.85),
                    "A" => Some(0.62),
                    "L" => Some(0.55),
                    "P" => Some(0.20),
                    _ => return None,
                };
            }
            "AC" => {
                ac = match val {
                    "L" => Some(0.77),
                    "H" => Some(0.44),
                    _ => return None,
                };
            }
            "PR" => pr = Some(val),
            "UI" => {
                ui = match val {
                    "N" => Some(0.85),
                    "R" => Some(0.62),
                    _ => return None,
                };
            }
            "S" => {
                scope_changed = match val {
                    "U" => Some(false),
                    "C" => Some(true),
                    _ => return None,
                };
            }
            "C" => conf = cia_weight(val),
            "I" => integ = cia_weight(val),
            "A" => avail = cia_weight(val),
            _ => {}
        }
    }

    let changed = scope_changed?;
    let pr_weight = match (pr?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };

    let iss = 1.0 - ((1.0 - conf?) * (1.0 - integ?) * (1.0 - avail?));
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av? * ac? * pr_weight * ui?;
    let raw = if changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(roundup_tenth(raw))
}

fn cia_weight(val: &str) -> Option<f64> {
    match val {
        "N" => Some(0.0),
        "L" => Some(0.22),
        "H" => Some(0.56),
        _ => None,
    }
}

fn roundup_tenth(value: f64) -> f64 {
    let scaled = (value * 100_000.0).round();
    if scaled <= 0.0 {
        return 0.0;
    }
    (scaled / 10_000.0).ceil() / 10.0
}

fn normalize_severity_word(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn clean_description(raw: &str) -> String {
    raw.replace('\u{00a0}', " ").trim().to_owned()
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::{HttpResponse, mock::MockHost};

    #[test]
    fn parses_cveawg_metrics_with_cvss_v3_priority_and_cleans_description() {
        let json: Value = serde_json::from_str(
            r#"{
              "containers": {
                "cna": {
                  "descriptions": [{"lang": "en", "value": "  Improper\u00a0handling in Serializer.  "}],
                  "metrics": [
                    {"cvssV4_0": {"baseScore": 6.9, "baseSeverity": "MEDIUM"}},
                    {"cvssV3_1": {"baseScore": 6.5, "baseSeverity": "MEDIUM"}}
                  ]
                }
              }
            }"#,
        )
        .unwrap();
        let (score, severity, desc) = parse_cveawg_record(&json);
        assert_eq!(score, Some(6.5));
        assert_eq!(severity.as_deref(), Some("medium"));
        assert_eq!(desc.as_deref(), Some("Improper handling in Serializer."));
    }

    #[test]
    fn computes_cvss_v3_base_scores_from_vectors() {
        assert_eq!(
            cvss_v3_base_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
            Some(7.8)
        );
        assert_eq!(
            cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
    }

    #[test]
    fn falls_back_to_osv_when_cveawg_returns_404_and_persists_cache() {
        let host = MockHost::install().with_capabilities(&["net:cveawg.mitre.org", "net:api.osv.dev"]);
        host.on_fetch(|req| {
            if req.url.contains("cveawg.mitre.org") {
                Ok(HttpResponse {
                    status: 404,
                    headers: vec![],
                    body: Vec::new(),
                })
            } else {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"details":"Local cache directory privilege escalation.","severity":[{"type":"CVSS_V3","score":"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}]}"#.to_vec(),
                })
            }
        });

        let mut cache = CveCache::default();
        let entry = cache.fetch_cve_entry("CVE-2015-5723").unwrap();
        assert_eq!(entry.score, Some(7.8));
        assert_eq!(
            entry.description.as_deref(),
            Some("Local cache directory privilege escalation.")
        );
        cache.entries.insert("CVE-2015-5723".into(), entry);
        cache.dirty = true;
        cache.flush();

        let mut reloaded = CveCache::default();
        reloaded.load();
        let details = reloaded.entries.get("CVE-2015-5723").unwrap();
        assert_eq!(details.effective_severity().as_deref(), Some("7.8"));
        assert_eq!(
            details.description.as_deref(),
            Some("Local cache directory privilege escalation.")
        );
    }
}
