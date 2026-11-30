use std::collections::HashMap;
use std::time::{Duration, Instant};

use openidea_plugin::{Error, HttpRequest, host};
use serde::Deserialize;

use super::metadata::{fetch_with_identity_retry, retry_delay};
use super::{PACKAGIST_AGENT, SecurityAdvisory, encode_component, match_security_advisory};

const BATCH_SIZE: usize = 100;
const RETRY_DELAY: Duration = Duration::from_secs(60);
const SUCCESS_TTL: Duration = Duration::from_secs(3600);
const UNKNOWN_TTL: Duration = Duration::from_secs(600);
const URL: &str = "https://packagist.org/api/security-advisories/";

#[derive(Default)]
pub(super) struct AdvisoryCache {
    entries: HashMap<String, AdvisoryEntry>,
    retry_after: Option<Instant>,
}

pub(super) struct AdvisoryEntry {
    pub known: Option<bool>,
    pub advisories: Vec<SecurityAdvisory>,
    pub error: Option<String>,
    checked_at: Instant,
}

impl AdvisoryEntry {
    pub(super) fn stale(&self) -> bool {
        self.error.is_some() || self.needs_check()
    }

    fn needs_check(&self) -> bool {
        let ttl = if self.error.is_some() {
            RETRY_DELAY
        } else if self.known == Some(false) {
            UNKNOWN_TTL
        } else {
            SUCCESS_TTL
        };
        self.checked_at.elapsed() >= ttl
    }
}

impl AdvisoryCache {
    pub(super) fn get(&self, name: &str) -> Option<&AdvisoryEntry> {
        self.entries.get(name)
    }

    pub(super) fn refresh(&mut self, names: &[String], force: bool) -> bool {
        if self.retry_after.is_some_and(|until| until > Instant::now()) {
            return false;
        }
        let mut due: Vec<_> = names
            .iter()
            .map(String::as_str)
            .filter(|name| force || self.get(name).is_none_or(AdvisoryEntry::needs_check))
            .collect();
        due.sort_unstable();
        due.dedup();
        if due.is_empty() {
            return false;
        }

        let task = host::begin_task("Composer: checking security advisories", true);
        let total = due.len() as u32;
        let mut completed = 0;
        for names in due.chunks(BATCH_SIZE) {
            if task.is_cancelled() {
                break;
            }
            let end = completed + names.len() as u32;
            task.report(
                completed,
                Some(total),
                Some(&format!("Checking packages {} to {end}", completed + 1)),
            );
            let response = self.fetch(names);
            if task.is_cancelled() {
                break;
            }
            let checked_at = Instant::now();
            match response {
                Ok(mut matches) => {
                    for &name in names {
                        let advisories = matches.remove(name);
                        let known = advisories.is_some();
                        let advisories = advisories.unwrap_or_default();
                        if advisories.iter().any(|advisory| {
                            !advisory.package_name.is_empty() && advisory.package_name != name
                        }) {
                            self.record_failure(
                                name,
                                "Packagist returned an advisory for another package",
                                checked_at,
                            );
                            continue;
                        }
                        self.entries.insert(
                            name.to_owned(),
                            AdvisoryEntry {
                                known: Some(known),
                                advisories,
                                error: None,
                                checked_at,
                            },
                        );
                    }
                }
                Err(error) => {
                    let message = error.to_string();
                    for &name in names {
                        self.record_failure(name, &message, checked_at);
                    }
                }
            }
            completed = end;
            task.report(
                completed,
                Some(total),
                Some(&format!("Checked {completed}/{total} packages")),
            );
            if self.retry_after.is_some_and(|until| until > Instant::now()) {
                break;
            }
        }
        completed > 0
    }

    fn record_failure(&mut self, name: &str, message: &str, checked_at: Instant) {
        let entry = self
            .entries
            .entry(name.to_owned())
            .or_insert_with(|| AdvisoryEntry {
                known: None,
                advisories: Vec::new(),
                error: None,
                checked_at,
            });
        entry.checked_at = checked_at;
        entry.error = Some(message.to_owned());
    }

    fn fetch(&mut self, names: &[&str]) -> Result<HashMap<String, Vec<SecurityAdvisory>>, Error> {
        let body = names
            .iter()
            .map(|name| format!("packages%5B%5D={}", encode_component(name)))
            .collect::<Vec<_>>()
            .join("&");
        let mut request = HttpRequest::post(URL, body.into_bytes());
        request.timeout_ms = Some(15_000);
        request.headers.extend([
            ("Accept".into(), "application/json".into()),
            ("Accept-Encoding".into(), "gzip".into()),
            ("User-Agent".into(), PACKAGIST_AGENT.into()),
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
        ]);
        let response = fetch_with_identity_retry(request, 25_000)?;
        if matches!(response.status, 429 | 503) {
            self.retry_after = Instant::now().checked_add(retry_delay(&response));
        }
        if response.status != 200 {
            return Err(format!("Packagist returned HTTP {}", response.status).into());
        }
        if response.body.len() > 2 * 1024 * 1024 {
            return Err("Packagist advisory response is unexpectedly large".into());
        }
        let parsed: AdvisoryResponse = serde_json::from_slice(&response.body)
            .map_err(|error| format!("Invalid Packagist advisory response: {error}"))?;
        Ok(match parsed.advisories {
            AdvisoryMap::Packages(packages) => packages,
            AdvisoryMap::Empty([]) => HashMap::new(),
        })
    }
}

#[derive(Deserialize)]
struct AdvisoryResponse {
    advisories: AdvisoryMap,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AdvisoryMap {
    Packages(HashMap<String, Vec<SecurityAdvisory>>),
    Empty([(); 0]),
}

pub(super) fn candidate_is_unaffected(version: &str, advisories: &[SecurityAdvisory]) -> bool {
    advisories.iter().all(|advisory| {
        match_security_advisory(&advisory.package_name, version, advisory.clone()).is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::{HttpResponse, mock::MockHost};

    #[test]
    fn batches_names_and_reuses_successful_results() {
        let host = MockHost::install().with_capabilities(&["net:packagist.org"]);
        host.on_fetch(|request| {
            assert_eq!(request.method, "POST");
            assert_eq!(request.url, URL);
            let body = std::str::from_utf8(request.body.as_deref().unwrap()).unwrap();
            assert!(body.starts_with("packages%5B%5D=vendor%2F"));
            let body = if body.contains("vendor%2Fpkg000") {
                assert_eq!(body.split('&').count(), BATCH_SIZE);
                br#"{"advisories":{"vendor/pkg000":[]}}"#.as_slice()
            } else {
                assert_eq!(body, "packages%5B%5D=vendor%2Fpkg100");
                br#"{"advisories":[]}"#
            };
            Ok(HttpResponse {
                status: 200,
                body: body.to_vec(),
                headers: vec![],
            })
        });
        let names: Vec<_> = (0..=BATCH_SIZE)
            .map(|i| format!("vendor/pkg{i:03}"))
            .collect();
        let mut cache = AdvisoryCache::default();
        assert!(cache.refresh(&names, false));
        assert_eq!(cache.get(&names[0]).unwrap().known, Some(true));
        assert_eq!(cache.get(&names[1]).unwrap().known, Some(false));
        assert_eq!(cache.get(&names[BATCH_SIZE]).unwrap().known, Some(false));
        assert!(!cache.refresh(&names, false));
        assert_eq!(host.requests().len(), 2);
    }

    #[test]
    fn failures_keep_advisories_and_retry_only_failed_names() {
        let host = MockHost::install().with_capabilities(&["net:packagist.org"]);
        let mut cache = AdvisoryCache::default();
        let library = "vendor/library".to_owned();
        let other = "vendor/other".to_owned();
        host.on_fetch(|_| Ok(HttpResponse {
            status: 200,
            body: br#"{"advisories":{"vendor/library":[{"packageName":"vendor/library","affectedVersions":"<1.1.0"},{"packageName":"vendor/library","affectedVersions":">=1.2.0,<1.3.0"}],"vendor/other":[]}}"#.to_vec(),
            headers: vec![],
        }));
        assert!(cache.refresh(&[library.clone(), other.clone()], false));

        host.on_fetch(|_| {
            Ok(HttpResponse {
                status: 200,
                body: b"{}".to_vec(),
                headers: vec![],
            })
        });
        assert!(cache.refresh(std::slice::from_ref(&library), true));
        let entry = cache.get(&library).unwrap();
        assert_eq!(entry.known, Some(true));
        assert!(entry.error.is_some());
        assert_eq!(entry.advisories.len(), 2);
        assert!(!candidate_is_unaffected("1.2.0", &entry.advisories));
        assert!(candidate_is_unaffected("1.1.0", &entry.advisories));
        assert!(!candidate_is_unaffected("1.3.0-beta", &entry.advisories));
        assert!(!cache.refresh(&[library.clone(), other.clone()], false));

        cache.entries.get_mut(&library).unwrap().checked_at -= RETRY_DELAY;
        host.on_fetch(|request| {
            assert_eq!(
                request.body.as_deref(),
                Some(b"packages%5B%5D=vendor%2Flibrary".as_slice())
            );
            Ok(HttpResponse {
                status: 200,
                body: br#"{"advisories":{"vendor/library":[]}}"#.to_vec(),
                headers: vec![],
            })
        });
        assert!(cache.refresh(&[library.clone(), other], false));
        let entry = cache.get(&library).unwrap();
        assert!(entry.advisories.is_empty());
        assert!(entry.error.is_none());
    }

    #[test]
    fn request_backoff_applies_to_manual_refresh_and_other_projects() {
        let host = MockHost::install().with_capabilities(&["net:packagist.org"]);
        host.on_fetch(|_| {
            Ok(HttpResponse {
                status: 429,
                headers: vec![("retry-after".into(), "90".into())],
                body: vec![],
            })
        });
        let mut cache = AdvisoryCache::default();
        assert!(cache.refresh(&["vendor/library".into()], false));
        let failed = cache.get("vendor/library").unwrap();
        assert_eq!(failed.known, None);
        assert!(failed.error.as_ref().unwrap().contains("429"));
        assert!(!cache.refresh(&["vendor/other".into()], true));
        assert_eq!(host.requests().len(), 1);
    }

    #[test]
    fn retries_advisories_without_compression_after_body_decoding_fails() {
        let host = MockHost::install().with_capabilities(&["net:packagist.org"]);
        host.on_fetch(|request| {
            if request.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("Accept-Encoding") && value == "identity"
            }) {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"advisories":{"vendor/library":[]}}"#.to_vec(),
                })
            } else {
                Err(Error::Failed("error decoding response body".into()))
            }
        });
        let mut cache = AdvisoryCache::default();
        assert!(cache.refresh(&["vendor/library".into()], false));
        let entry = cache.get("vendor/library").unwrap();
        assert_eq!(entry.known, Some(true));
        assert!(entry.error.is_none());
        assert_eq!(host.requests().len(), 2);
    }
}
