use openidea_plugin::{Error, HttpRequest, HttpResponse, host};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{PACKAGIST_AGENT, encode_package_path, is_package_name};

const CACHE_FILE: &str = "packagist-p2-v1.json";
const CATALOG_FILE: &str = "packagist-public-names-v1.json";
const CATALOG_COMPACT_FILE: &str = "packagist-public-names-v1.txt";
const CATALOG_URL: &str = "https://packagist.org/packages/list.json";
const CATALOG_TTL: u64 = 86_400;
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 512;
const MAX_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_FEED_BYTES: usize = 1024 * 1024;
const FRESH_FOR: u64 = 3600;
const NOT_FOUND_FOR: u64 = 300;
const RETRY_AFTER: Duration = Duration::from_secs(60);
const FEED_THRESHOLD: usize = 8;
const FEED_LOOKBACK: u64 = 23 * 3600;
const FEED_OVERLAP: u64 = 300;
const CURSOR_UNITS_PER_SECOND: u64 = 10_000;

#[derive(Default)]
pub(super) struct MetadataCache {
    catalog: PublicCatalog,
    loaded: bool,
    dirty: bool,
    entries: HashMap<String, CachedMetadata>,
    failed: HashMap<String, Instant>,
    feed_failed_at: Option<Instant>,
    retry_until: Option<Instant>,
}

#[derive(Default)]
struct PublicCatalog {
    blob: String,
    offsets: Vec<u32>,
    checked_at: u64,
    loaded: bool,
    retry_until: Option<Instant>,
    error: Option<String>,
}

struct CompactNamesVisitor;

impl<'de> serde::de::Visitor<'de> for CompactNamesVisitor {
    type Value = (String, Vec<u32>);

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("an array of package name strings")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut blob = String::new();
        let mut offsets = Vec::new();
        let mut sorted = true;
        let mut prev_start = 0usize;
        let mut prev_end = 0usize;
        while let Some(name) = seq.next_element::<std::borrow::Cow<'de, str>>()? {
            if name.is_empty() || name.contains('\n') {
                continue;
            }
            let start = blob.len();
            if !offsets.is_empty() {
                blob.push('\n');
            }
            let line_start = blob.len();
            blob.push_str(&name);
            let line_end = blob.len();
            if !offsets.is_empty()
                && sorted
                && blob[prev_start..prev_end] > blob[line_start..line_end]
            {
                sorted = false;
            }
            let Ok(offset) = u32::try_from(line_start) else {
                let _ = start;
                return Err(serde::de::Error::custom("catalog exceeds 4 GiB"));
            };
            offsets.push(offset);
            prev_start = line_start;
            prev_end = line_end;
        }
        if sorted {
            return Ok((blob, offsets));
        }
        let mut order: Vec<usize> = (0..offsets.len()).collect();
        order.sort_unstable_by(|&a, &b| {
            line_slice(&blob, &offsets, a).cmp(line_slice(&blob, &offsets, b))
        });
        let mut sorted_blob = String::with_capacity(blob.len());
        let mut sorted_offsets = Vec::with_capacity(offsets.len());
        for idx in order {
            if !sorted_offsets.is_empty() {
                sorted_blob.push('\n');
            }
            sorted_offsets.push(sorted_blob.len() as u32);
            sorted_blob.push_str(line_slice(&blob, &offsets, idx));
        }
        Ok((sorted_blob, sorted_offsets))
    }
}

struct PackageNames {
    blob: String,
    offsets: Vec<u32>,
}

impl<'de> Deserialize<'de> for PackageNames {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RootVisitor;

        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = PackageNames;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a Packagist packageNames object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                struct NamesSeq;
                impl<'de> serde::de::DeserializeSeed<'de> for NamesSeq {
                    type Value = (String, Vec<u32>);
                    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
                    where
                        D: serde::Deserializer<'de>,
                    {
                        deserializer.deserialize_seq(CompactNamesVisitor)
                    }
                }

                let mut found = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key == "packageNames" {
                        found = Some(map.next_value_seed(NamesSeq)?);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                let (blob, offsets) =
                    found.ok_or_else(|| serde::de::Error::missing_field("packageNames"))?;
                Ok(PackageNames { blob, offsets })
            }
        }

        deserializer.deserialize_map(RootVisitor)
    }
}

fn line_slice<'a>(blob: &'a str, offsets: &[u32], index: usize) -> &'a str {
    let start = offsets[index] as usize;
    let end = offsets
        .get(index + 1)
        .map_or(blob.len(), |&next| (next as usize).saturating_sub(1));
    &blob[start..end]
}

impl PublicCatalog {
    fn parse_json(bytes: &[u8]) -> Result<(String, Vec<u32>), Error> {
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err("Packagist package list exceeds the IDE response limit".into());
        }
        let list: PackageNames = serde_json::from_slice(bytes)
            .map_err(|error| format!("Invalid Packagist package list: {error}"))?;
        if list.offsets.is_empty() {
            return Err("Packagist returned an empty package list".into());
        }
        Ok((list.blob, list.offsets))
    }

    fn parse_compact(bytes: &[u8]) -> Result<(String, Vec<u32>), Error> {
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err("Packagist package list exceeds the IDE cache limit".into());
        }
        let blob = String::from_utf8(bytes.to_vec())
            .map_err(|error| format!("Invalid Packagist compact cache: {error}"))?;
        let mut offsets = Vec::new();
        let mut sorted = true;
        let mut prev_start = 0usize;
        let mut prev_end = 0usize;
        let mut start = 0usize;
        for (idx, byte) in blob.bytes().enumerate() {
            if byte == b'\n' {
                if idx > start {
                    if !offsets.is_empty()
                        && sorted
                        && blob[prev_start..prev_end] > blob[start..idx]
                    {
                        sorted = false;
                    }
                    offsets.push(start as u32);
                    prev_start = start;
                    prev_end = idx;
                }
                start = idx + 1;
            }
        }
        if start < blob.len() {
            if !offsets.is_empty() && sorted && blob[prev_start..prev_end] > blob[start..blob.len()]
            {
                sorted = false;
            }
            offsets.push(start as u32);
        }
        if offsets.is_empty() || !sorted {
            return Err("Invalid Packagist compact cache ordering".into());
        }
        Ok((blob, offsets))
    }

    fn load_compact_only(&mut self) -> bool {
        if self.loaded {
            return !self.offsets.is_empty();
        }
        if let Ok(path) = plugin_cache_path(CATALOG_COMPACT_FILE)
            && let Ok(stat) = host::fs::stat(&path)
            && stat.size <= MAX_CATALOG_BYTES as u64
            && let Ok(bytes) = host::fs::read_bytes(&path)
            && let Ok((blob, offsets)) = Self::parse_compact(&bytes)
        {
            self.blob = blob;
            self.offsets = offsets;
            self.checked_at = stat.modified.unwrap_or_default();
            self.loaded = true;
            return true;
        }
        false
    }

    fn load(&mut self) {
        if self.loaded {
            return;
        }
        if self.load_compact_only() {
            return;
        }
        self.loaded = true;
        if let Ok(path) = plugin_cache_path(CATALOG_FILE)
            && let Ok(stat) = host::fs::stat(&path)
            && stat.size <= MAX_CATALOG_BYTES as u64
            && let Ok(bytes) = host::fs::read_bytes(&path)
            && let Ok((blob, offsets)) = Self::parse_json(&bytes)
        {
            self.blob = blob;
            self.offsets = offsets;
            self.checked_at = stat.modified.unwrap_or_default();
            if let Ok(compact_path) = plugin_cache_path(CATALOG_COMPACT_FILE) {
                let _ = host::fs::write_bytes(&compact_path, self.blob.as_bytes());
            }
        }
    }

    fn refresh(&mut self, force: bool) -> bool {
        let now = unix_seconds();
        if (!force
            && !self.offsets.is_empty()
            && now
                .checked_sub(self.checked_at)
                .is_some_and(|age| age < CATALOG_TTL))
            || (!force && self.retry_until.is_some_and(|until| until > Instant::now()))
        {
            return false;
        }
        let task = host::begin_task("Composer: loading the public Packagist package list", true);
        let mut request = HttpRequest::get(CATALOG_URL)
            .header("Accept", "application/json")
            .header("Accept-Encoding", "gzip")
            .header("User-Agent", PACKAGIST_AGENT);
        request.timeout_ms = Some(25_000);
        let mut response = host::fetch(&request);
        if should_retry_with_identity(&response) && !task.is_cancelled() {
            task.report(0, None, Some("Retrying without HTTP compression"));
            request.timeout_ms = Some(35_000);
            set_header(&mut request, "Accept-Encoding", "identity");
            response = host::fetch(&request);
        }
        let mut delay = RETRY_AFTER;
        let result = response.and_then(|response| {
            if matches!(response.status, 429 | 503) {
                delay = retry_delay(&response);
            }
            if response.status != 200 {
                return Err(format!("Packagist returned HTTP {}", response.status).into());
            }
            Self::parse_json(&response.body)
        });
        match result {
            Ok((blob, offsets)) => {
                self.blob = blob;
                self.offsets = offsets;
                self.checked_at = unix_seconds();
                self.loaded = true;
                self.retry_until = None;
                self.error = None;
                if let Ok(path) = plugin_cache_path(CATALOG_COMPACT_FILE) {
                    let _ = host::fs::write_bytes(&path, self.blob.as_bytes());
                }
                true
            }
            Err(error) => {
                self.retry_until = Instant::now().checked_add(delay);
                self.error = Some(error.to_string());
                false
            }
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
struct CachedMetadata {
    // None is a confirmed 404. Transport failures never replace a snapshot.
    versions: Option<Vec<String>>,
    last_modified: Option<String>,
    checked_at: u64,
    #[serde(default)]
    p2_checked_at: u64,
    #[serde(default)]
    feed_cursor: u64,
    #[serde(default)]
    pending_change: Option<FeedChange>,
    #[serde(default)]
    abandoned: Option<String>,
}

#[derive(Deserialize)]
struct ChangesFeed {
    timestamp: u64,
    actions: Vec<FeedAction>,
}

#[derive(Deserialize)]
struct FeedAction {
    package: String,
    #[serde(rename = "type")]
    kind: ChangeKind,
    time: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct FeedChange {
    #[serde(rename = "type")]
    kind: ChangeKind,
    time: u64,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum ChangeKind {
    Update,
    Delete,
    Resync,
}

impl CachedMetadata {
    fn record_p2_check(&mut self, now: u64) {
        self.checked_at = now;
        self.p2_checked_at = now;
        // shortcut: overlap initial checks by five minutes for CDN lag, keep periodic P2 validation.
        self.feed_cursor = now.saturating_sub(FEED_OVERLAP) * CURSOR_UNITS_PER_SECOND;
        self.pending_change = None;
    }
}

#[derive(Deserialize)]
struct PackageResponse {
    packages: HashMap<String, Vec<PackageVersion>>,
}

#[derive(Deserialize)]
struct PackageVersion {
    version: String,
    #[serde(default)]
    abandoned: Option<serde_json::Value>,
}

impl MetadataCache {
    pub(super) fn preload_compact(&mut self) {
        self.load();
        self.catalog.load_compact_only();
    }

    pub(super) fn has_catalog(&mut self) -> bool {
        self.catalog.load_compact_only();
        !self.catalog.offsets.is_empty()
    }

    /// Returns `Some(Some(replacement))` when abandoned with a suggested replacement,
    /// `Some(None)` when abandoned without a replacement, or `None` when active/unknown.
    pub(super) fn abandoned_info(&self, name: &str) -> Option<Option<&str>> {
        let value = self.entries.get(name)?.abandoned.as_deref()?;
        Some((!value.is_empty()).then_some(value))
    }

    pub(super) fn load_catalog(&mut self) {
        self.catalog.load();
    }

    pub(super) fn refresh_catalog(&mut self, force: bool) -> bool {
        self.catalog.load();
        self.catalog.refresh(force)
    }

    pub(super) fn is_listed(&self, name: &str) -> bool {
        let idx = catalog_lower_bound(&self.catalog.blob, &self.catalog.offsets, name);
        idx < self.catalog.offsets.len()
            && line_slice(&self.catalog.blob, &self.catalog.offsets, idx) == name
    }

    /// Searches cached public package names by prefix, prioritizing exact `vendor/` matches.
    pub(super) fn search_catalog(&mut self, prefix: &str, limit: usize) -> (Vec<String>, bool) {
        self.load();
        self.catalog.load_compact_only();
        if limit == 0 {
            return (Vec::new(), false);
        }
        let needle = prefix.trim().to_ascii_lowercase();
        let count = self.catalog.offsets.len();
        if count == 0 {
            let mut keys: Vec<_> = self
                .entries
                .keys()
                .filter(|name| needle.is_empty() || name.starts_with(&needle))
                .cloned()
                .collect();
            keys.sort_unstable();
            let has_more = keys.len() > limit;
            keys.truncate(limit);
            return (keys, has_more || needle.len() < 3);
        }

        let mut results = Vec::new();
        let mut has_more = false;
        let mut skip_start = usize::MAX;
        let mut skip_end = usize::MAX;
        if !needle.is_empty() && !needle.contains('/') {
            let vendor_prefix = format!("{needle}/");
            let vendor_cap = (limit / 2).max(1);
            skip_start =
                catalog_lower_bound(&self.catalog.blob, &self.catalog.offsets, &vendor_prefix);
            let mut idx = skip_start;
            while idx < count {
                let candidate = line_slice(&self.catalog.blob, &self.catalog.offsets, idx);
                if !candidate.starts_with(&vendor_prefix) {
                    break;
                }
                if results.len() < vendor_cap {
                    results.push(candidate.to_owned());
                    idx += 1;
                } else {
                    has_more = true;
                    break;
                }
            }
            skip_end = idx;
        }

        let mut idx = catalog_lower_bound(&self.catalog.blob, &self.catalog.offsets, &needle);
        while idx < count {
            if idx >= skip_start && idx < skip_end {
                idx = skip_end;
                continue;
            }
            let candidate = line_slice(&self.catalog.blob, &self.catalog.offsets, idx);
            if !needle.is_empty() && !candidate.starts_with(&needle) {
                break;
            }
            if results.len() < limit {
                results.push(candidate.to_owned());
            } else {
                has_more = true;
                break;
            }
            idx += 1;
        }
        let incomplete = has_more || needle.len() < 3;
        (results, incomplete)
    }

    pub(super) fn catalog_error(&self) -> Option<&str> {
        self.catalog
            .error
            .as_deref()
            .filter(|_| self.catalog.offsets.is_empty())
    }

    pub(super) fn peek(&self, name: &str) -> Option<&[String]> {
        self.entries.get(name)?.versions.as_deref()
    }

    pub(super) fn has_known_package(&self, name: &str) -> bool {
        self.entries
            .get(name)
            .is_some_and(|cached| cached.versions.is_some())
    }

    pub(super) fn is_confirmed_not_found(&self, name: &str) -> bool {
        self.entries
            .get(name)
            .is_some_and(|cached| cached.versions.is_none())
    }

    pub(super) fn get(&mut self, name: &str) -> Option<&[String]> {
        self.load();
        self.peek(name)
    }

    pub(super) fn needs_check(&mut self, name: &str) -> bool {
        self.load();
        if self.retry_until.is_some_and(|until| until > Instant::now())
            || self
                .failed
                .get(name)
                .is_some_and(|last| last.elapsed() < RETRY_AFTER)
        {
            return false;
        }
        let now = unix_seconds();
        !self.entries.get(name).is_some_and(|cached| {
            if cached.pending_change.is_some() {
                return false;
            }
            let ttl = if cached.versions.is_some() {
                FRESH_FOR
            } else {
                NOT_FOUND_FOR
            };
            now.checked_sub(cached.checked_at)
                .is_some_and(|age| age < ttl)
        })
    }

    pub(super) fn sync_due(&mut self, names: &[String]) {
        self.load();
        if self
            .feed_failed_at
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
        {
            return;
        }
        let now = unix_seconds();
        let earliest = now.saturating_sub(FEED_LOOKBACK) * CURSOR_UNITS_PER_SECOND;
        let mut count = 0;
        let mut since = u64::MAX;
        for name in names {
            if self.needs_check(name)
                && let Some(cached) = self.entries.get(name)
                && cached.versions.is_some()
                && cached.pending_change.is_none()
                && cached.p2_checked_at >= now.saturating_sub(FEED_LOOKBACK)
                && cached.feed_cursor >= earliest
            {
                count += 1;
                since = since.min(cached.feed_cursor);
            }
        }
        if count < FEED_THRESHOLD {
            return;
        }

        let url = format!("https://packagist.org/metadata/changes.json?since={since}");
        let mut request = HttpRequest::get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", PACKAGIST_AGENT);
        request.timeout_ms = Some(3_000);
        let feed = fetch_with_identity_retry(request, 6_000)
            .ok()
            .filter(|response| response.status == 200 && response.body.len() <= MAX_FEED_BYTES)
            .and_then(|response| serde_json::from_slice::<ChangesFeed>(&response.body).ok());
        let Some(feed) = feed.filter(|feed| {
            feed.timestamp >= since
                && feed.timestamp / CURSOR_UNITS_PER_SECOND <= now.saturating_add(60)
                && feed.actions.iter().all(|action| {
                    action.kind != ChangeKind::Resync
                        && action.time <= feed.timestamp / CURSOR_UNITS_PER_SECOND
                })
        }) else {
            self.feed_failed_at = Some(Instant::now());
            return;
        };

        let mut changed: HashMap<String, FeedChange> = HashMap::new();
        for FeedAction {
            package,
            kind,
            time,
        } in feed.actions
        {
            if !self.entries.contains_key(&package) {
                continue;
            }
            // Updates with a ~dev suffix are separate from the tagged P2 file.
            let change = FeedChange { kind, time };
            let latest = changed.entry(package).or_insert(change);
            if change.time >= latest.time {
                *latest = change;
            }
        }
        for (name, cached) in &mut self.entries {
            if cached.versions.is_none()
                || cached.feed_cursor < since
                || cached.feed_cursor > feed.timestamp
                || cached.p2_checked_at < now.saturating_sub(FEED_LOOKBACK)
            {
                continue;
            }
            if let Some(&change) = changed.get(name).filter(|change| {
                change.time >= cached.feed_cursor / CURSOR_UNITS_PER_SECOND
                    && cached
                        .pending_change
                        .is_none_or(|pending| change.time >= pending.time)
            }) {
                cached.pending_change = Some(change);
            } else if cached.pending_change.is_none() {
                cached.checked_at = now;
            }
            cached.feed_cursor = feed.timestamp;
            self.dirty = true;
        }
        self.feed_failed_at = None;
    }

    pub(super) fn refresh(&mut self, name: &str) -> Result<(), Error> {
        self.refresh_with_timeout(name, 4_000)
    }

    pub(super) fn refresh_with_timeout(
        &mut self,
        name: &str,
        timeout_ms: u32,
    ) -> Result<(), Error> {
        if !is_package_name(name) || name.split('/').any(|part| matches!(part, "." | "..")) {
            return Err(Error::Invalid("Invalid Packagist package name".into()));
        }
        self.load();
        let url = format!(
            "https://repo.packagist.org/p2/{}.json",
            encode_package_path(name)
        );
        let mut request = HttpRequest::get(&url)
            .header("Accept", "application/json")
            .header("User-Agent", PACKAGIST_AGENT);
        request.timeout_ms = Some(timeout_ms);
        let cached = self.entries.get(name);
        let pending_change = cached.and_then(|cached| cached.pending_change);
        if let Some(last_modified) = cached.and_then(|cached| {
            cached.versions.as_ref()?;
            cached
                .last_modified
                .as_deref()
                .filter(|_| pending_change.is_none())
        }) {
            request = request.header("If-Modified-Since", last_modified);
        }

        let checked_at = unix_seconds();
        let result = fetch_with_identity_retry(request.clone(), 8_000).and_then(|response| {
            if matches!(response.status, 429 | 503) {
                self.retry_until = Instant::now().checked_add(retry_delay(&response));
            }
            match response.status {
                304 if request
                    .headers
                    .iter()
                    .any(|(key, _)| key == "If-Modified-Since") =>
                {
                    Ok(None)
                }
                404 if pending_change.is_none_or(|change| {
                    change.kind == ChangeKind::Delete
                        || checked_at.saturating_sub(change.time) >= FRESH_FOR
                }) =>
                {
                    Ok(Some(CachedMetadata::default()))
                }
                200 if response.body.len() <= MAX_RESPONSE_BYTES => {
                    let last_modified = response
                        .headers
                        .into_iter()
                        .find(|(key, value)| {
                            key.eq_ignore_ascii_case("Last-Modified") && value.len() <= 128
                        })
                        .map(|(_, value)| value);
                    if pending_change.is_some_and(|change| {
                        !last_modified
                            .as_deref()
                            .and_then(http_date_seconds)
                            .is_some_and(|time| time >= change.time)
                    }) {
                        return Err(Error::Failed(
                            "Packagist mirror has not published the latest package metadata yet"
                                .into(),
                        ));
                    }
                    let mut metadata: PackageResponse = serde_json::from_slice(&response.body)
                        .map_err(|error| {
                            Error::Invalid(format!("Invalid Packagist response: {error}"))
                        })?;
                    let entries = metadata.packages.remove(name).ok_or_else(|| {
                        Error::Invalid(
                            "Packagist response did not contain the requested package".into(),
                        )
                    })?;
                    let abandoned =
                        entries
                            .iter()
                            .find_map(|item| match item.abandoned.as_ref()? {
                                serde_json::Value::String(replacement)
                                    if is_package_name(replacement) =>
                                {
                                    Some(replacement.clone())
                                }
                                serde_json::Value::String(_) | serde_json::Value::Bool(true) => {
                                    Some(String::new())
                                }
                                _ => None,
                            });
                    let versions = entries.into_iter().map(|item| item.version).collect();
                    Ok(Some(CachedMetadata {
                        versions: Some(versions),
                        last_modified,
                        abandoned,
                        ..CachedMetadata::default()
                    }))
                }
                200 => Err(Error::Invalid(
                    "Packagist response is unexpectedly large".into(),
                )),
                status => Err(Error::Failed(format!("Packagist returned HTTP {status}"))),
            }
        });
        match result {
            Ok(Some(mut snapshot)) => {
                snapshot.record_p2_check(checked_at);
                self.entries.insert(name.to_owned(), snapshot);
                self.trim();
            }
            Ok(None) => {
                if let Some(cached) = self.entries.get_mut(name) {
                    cached.record_p2_check(checked_at);
                }
            }
            Err(error) => {
                self.failed.retain(|_, last| last.elapsed() < RETRY_AFTER);
                self.failed.insert(name.to_owned(), Instant::now());
                return Err(error);
            }
        }
        self.failed.remove(name);
        self.dirty = true;
        Ok(())
    }

    pub(super) fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        if let (Ok(path), Ok(bytes)) = (
            plugin_cache_path(CACHE_FILE),
            serde_json::to_vec(&self.entries),
        ) && bytes.len() <= MAX_CACHE_BYTES
            && host::fs::write_bytes(&path, &bytes).is_ok()
        {
            self.dirty = false;
        }
    }

    fn load(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        if let Ok(path) = plugin_cache_path(CACHE_FILE)
            && let Ok(info) = host::fs::stat(&path)
            && info.size <= MAX_CACHE_BYTES as u64
            && let Ok(bytes) = host::fs::read_bytes(&path)
            && bytes.len() <= MAX_CACHE_BYTES
            && let Ok(entries) = serde_json::from_slice(&bytes)
        {
            self.entries = entries;
            self.trim();
        }
    }

    fn trim(&mut self) {
        // JSON escaping can use up to six bytes per original byte, plus delimiters.
        let estimated_bytes = |(name, cached): (&String, &CachedMetadata)| {
            256 + 6 * name.len()
                + cached
                    .last_modified
                    .as_ref()
                    .map_or(0, |value| 6 * value.len())
                + cached.versions.as_ref().map_or(0, |versions| {
                    versions.iter().map(|version| 3 + 6 * version.len()).sum()
                })
        };
        let mut total: usize = self.entries.iter().map(estimated_bytes).sum();
        if self.entries.len() <= MAX_CACHE_ENTRIES && total <= MAX_CACHE_BYTES {
            return;
        }
        let mut entries = self
            .entries
            .iter()
            .map(|(name, cached)| {
                (
                    cached.checked_at,
                    name.clone(),
                    estimated_bytes((name, cached)),
                )
            })
            .collect::<Vec<_>>();
        entries.sort_unstable();
        for (_, name, bytes) in entries {
            if self.entries.len() <= MAX_CACHE_ENTRIES && total <= MAX_CACHE_BYTES {
                break;
            }
            self.entries.remove(&name);
            total -= bytes;
        }
    }
}

fn set_header(request: &mut HttpRequest, name: &str, value: &str) {
    request
        .headers
        .retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    request.headers.push((name.into(), value.into()));
}

fn should_retry_with_identity(response: &Result<HttpResponse, Error>) -> bool {
    let Err(Error::Failed(details)) = response else {
        return false;
    };
    let lower = details.to_ascii_lowercase();
    lower.contains("error decoding response body")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("unexpected eof")
}

pub(super) fn fetch_with_identity_retry(
    mut request: HttpRequest,
    retry_timeout_ms: u32,
) -> Result<HttpResponse, Error> {
    let response = host::fetch(&request);
    if should_retry_with_identity(&response) {
        request.timeout_ms = Some(retry_timeout_ms.max(request.timeout_ms.unwrap_or(0)));
        set_header(&mut request, "Accept-Encoding", "identity");
        return host::fetch(&request);
    }
    response
}

fn catalog_lower_bound(blob: &str, offsets: &[u32], target: &str) -> usize {
    let (mut left, mut right) = (0usize, offsets.len());
    while left < right {
        let mid = left + (right - left) / 2;
        if line_slice(blob, offsets, mid) < target {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    left
}

fn plugin_cache_path(file: &str) -> Result<String, Error> {
    let root = host::fs::plugin_dir()?;
    Ok(Path::new(&root).join(file).to_string_lossy().into_owned())
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn retry_delay(response: &HttpResponse) -> Duration {
    response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Retry-After"))
        .and_then(|(_, value)| {
            value.trim().parse::<u64>().ok().or_else(|| {
                http_date_seconds(value).map(|deadline| deadline.saturating_sub(unix_seconds()))
            })
        })
        .map(Duration::from_secs)
        .unwrap_or(RETRY_AFTER)
}

fn http_date_seconds(header: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let fields: Vec<_> = header.split_ascii_whitespace().collect();
    let [_, day, month, year, time, "GMT"] = fields.as_slice() else {
        return None;
    };
    let (day, year): (u64, u64) = (day.parse().ok()?, year.parse().ok()?);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let month = MONTHS.iter().position(|name| name == month)?;
    let leap_days = |year: u64| year / 4 - year / 100 + year / 400;
    let february = 28 + leap_days(year) - leap_days(year - 1);
    let month_days = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=month_days[month]).contains(&day) {
        return None;
    }
    let mut time = time.split(':');
    let (hour, minute, second): (u64, u64, u64) = (
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
    );
    if hour >= 24 || minute >= 60 || second >= 60 || time.next().is_some() {
        return None;
    }
    let days = 365 * (year - 1970) + leap_days(year - 1) - leap_days(1969)
        + month_days[..month].iter().sum::<u64>()
        + day
        - 1;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::{HttpResponse, mock::MockHost};

    const NAME: &str = "vendor/package";
    const LAST_MODIFIED: &str = "Mon, 16 Nov 2026 10:45:39 GMT";

    #[test]
    fn retries_catalog_without_compression_after_body_decoding_fails() {
        let mock = MockHost::install().with_capabilities(&["net:packagist.org"]);
        mock.on_fetch(|request| {
            assert_eq!(request.url, CATALOG_URL);
            if request.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("Accept-Encoding") && value == "identity"
            }) {
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"packageNames":["vendor/package"]}"#.to_vec(),
                    ..Default::default()
                })
            } else {
                Err(Error::Failed("error decoding response body".into()))
            }
        });
        let mut cache = MetadataCache::default();
        assert!(cache.refresh_catalog(false));
        assert!(cache.is_listed(NAME));
        assert!(cache.catalog_error().is_none());
        assert!(!cache.refresh_catalog(false));
        assert_eq!(mock.requests().len(), 2);

        let mut restored = MetadataCache::default();
        restored.load_catalog();
        assert!(restored.is_listed(NAME));
    }

    #[test]
    fn persists_public_versions_and_revalidates_conditionally() {
        let mock = MockHost::install().with_capabilities(&["net:repo.packagist.org"]);
        mock.on_fetch(|request| {
            assert!(request.url.ends_with("/p2/vendor/package.json"));
            if let Some((_, modified)) = request
                .headers
                .iter()
                .find(|(key, _)| key == "If-Modified-Since")
            {
                assert_eq!(modified, LAST_MODIFIED);
                Ok(HttpResponse {
                    status: 304,
                    ..HttpResponse::default()
                })
            } else {
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![("last-modified".into(), LAST_MODIFIED.into())],
                    body: br#"{"packages":{"vendor/package":[{"version":"v1.1.0"}]}}"#.to_vec(),
                })
            }
        });
        let mut cache = MetadataCache::default();
        assert!(cache.needs_check(NAME));
        cache.refresh(NAME).unwrap();
        cache.flush();

        let mut restored = MetadataCache::default();
        assert!(!restored.needs_check(NAME));
        assert_eq!(restored.get(NAME).unwrap(), ["v1.1.0"]);
        assert_eq!(mock.requests().len(), 1);
        restored.entries.get_mut(NAME).unwrap().checked_at -= FRESH_FOR;
        assert!(restored.needs_check(NAME));
        restored.refresh(NAME).unwrap();
        assert!(!restored.needs_check(NAME));
        assert_eq!(restored.get(NAME).unwrap(), ["v1.1.0"]);
        assert_eq!(mock.requests().len(), 2);
    }

    #[test]
    fn failed_revalidation_preserves_data_and_a_404_expires_sooner() {
        let mock = MockHost::install().with_capabilities(&["net:repo.packagist.org"]);
        mock.on_fetch(|_| {
            Ok(HttpResponse {
                status: 200,
                body: br#"{"packages":{}}"#.to_vec(),
                ..HttpResponse::default()
            })
        });
        let mut cache = MetadataCache::default();
        cache.load();
        cache.entries.insert(
            NAME.into(),
            CachedMetadata {
                versions: Some(vec!["1.0.0".into()]),
                last_modified: Some(LAST_MODIFIED.into()),
                checked_at: unix_seconds() - FRESH_FOR,
                ..CachedMetadata::default()
            },
        );
        assert!(cache.refresh(NAME).is_err());
        assert!(!cache.needs_check(NAME));
        assert_eq!(cache.get(NAME).unwrap(), ["1.0.0"]);

        mock.on_fetch(|_| {
            Ok(HttpResponse {
                status: 404,
                ..HttpResponse::default()
            })
        });
        cache.refresh(NAME).unwrap();
        assert!(cache.get(NAME).is_none());
        assert!(!cache.needs_check(NAME));
        cache.entries.get_mut(NAME).unwrap().checked_at -= NOT_FOUND_FOR;
        assert!(cache.needs_check(NAME));
    }

    #[test]
    fn changes_feed_skips_unchanged_packages_and_keeps_mirror_lag_pending() {
        let mock =
            MockHost::install().with_capabilities(&["net:packagist.org", "net:repo.packagist.org"]);
        let now = unix_seconds();
        let names: Vec<_> = (0..FEED_THRESHOLD)
            .map(|i| format!("vendor/dep{i}"))
            .collect();
        let changed = names[0].clone();
        let mut cache = MetadataCache::default();
        cache.load();
        for name in &names {
            let mut metadata = CachedMetadata {
                versions: Some(vec!["1.0.0".into()]),
                last_modified: Some(LAST_MODIFIED.into()),
                ..CachedMetadata::default()
            };
            metadata.record_p2_check(now - FRESH_FOR);
            cache.entries.insert(name.clone(), metadata);
        }

        let expected_since = cache.entries[&changed].feed_cursor;
        let change_time = now - 20;
        let feed = serde_json::json!({
            "timestamp": now * CURSOR_UNITS_PER_SECOND,
            "actions": [
                {"type":"update", "package":changed, "time":change_time},
                {"type":"update", "package":format!("{}~dev",names[1]), "time":change_time}
            ]
        })
        .to_string();
        mock.on_fetch(move |request| {
            if request.url.contains("metadata/changes.json") {
                assert!(request.url.ends_with(&expected_since.to_string()));
                Ok(HttpResponse {
                    status: 200,
                    body: feed.as_bytes().to_vec(),
                    ..HttpResponse::default()
                })
            } else {
                assert!(
                    !request
                        .headers
                        .iter()
                        .any(|(name, _)| name == "If-Modified-Since")
                );
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![(
                        "Last-Modified".into(),
                        "Thu, 01 Jan 1970 00:00:00 GMT".into(),
                    )],
                    body: br#"{"packages":{"vendor/dep0":[{"version":"v1.1.0"}]}}"#.to_vec(),
                })
            }
        });
        cache.sync_due(&names);
        assert_eq!(mock.requests().len(), 1);
        assert!(cache.needs_check(&changed));
        assert!(names[1..].iter().all(|name| !cache.needs_check(name)));
        assert!(cache.refresh(&changed).is_err());
        assert_eq!(cache.get(&changed).unwrap(), ["1.0.0"]);
        cache.flush();

        let mut restored = MetadataCache::default();
        assert!(restored.needs_check(&changed));
        assert_eq!(restored.get(&changed).unwrap(), ["1.0.0"]);
    }

    #[test]
    fn revalidates_via_p2_on_resync() {
        let mock = MockHost::install().with_capabilities(&["net:packagist.org"]);
        let now = unix_seconds();
        let names: Vec<_> = (0..FEED_THRESHOLD)
            .map(|i| format!("vendor/dep{i}"))
            .collect();
        let mut cache = MetadataCache::default();
        cache.load();
        for name in &names {
            let mut metadata = CachedMetadata {
                versions: Some(vec!["1.0.0".into()]),
                ..CachedMetadata::default()
            };
            metadata.record_p2_check(now - FRESH_FOR);
            cache.entries.insert(name.clone(), metadata);
        }
        mock.on_fetch(move |_| {
            Ok(HttpResponse {
                status: 200,
                body: serde_json::json!({
                    "timestamp": now * CURSOR_UNITS_PER_SECOND,
                    "actions": [{"type":"resync", "package":"*", "time":now}],
                })
                .to_string()
                .into_bytes(),
                ..HttpResponse::default()
            })
        });
        cache.sync_due(&names);
        assert_eq!(mock.requests().len(), 1);
        assert!(names.iter().all(|name| cache.needs_check(name)));
    }

    #[test]
    fn parses_packagist_last_modified_dates() {
        assert_eq!(http_date_seconds("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            http_date_seconds("Tue, 29 Feb 2000 00:00:00 GMT"),
            Some(951_782_400)
        );
        assert_eq!(http_date_seconds("Mon, 29 Feb 2100 00:00:00 GMT"), None);
    }

    #[test]
    fn migrates_legacy_unsorted_json_catalog_to_compact_sorted_cache() {
        let _mock = MockHost::install();
        let dir = host::fs::plugin_dir().unwrap();
        let legacy = Path::new(&dir).join(CATALOG_FILE);
        let compact = Path::new(&dir).join(CATALOG_COMPACT_FILE);
        host::fs::write_bytes(
            legacy.to_str().unwrap(),
            br#"{"packageNames":["zeta/pkg","alpha/pkg","mid/pkg"],"extra":1}"#,
        )
        .unwrap();

        let mut cache = MetadataCache::default();
        cache.load_catalog();
        assert!(cache.is_listed("alpha/pkg"));
        assert!(cache.is_listed("mid/pkg"));
        assert!(cache.is_listed("zeta/pkg"));
        assert!(!cache.is_listed("missing/pkg"));
        assert!(host::fs::stat(compact.to_str().unwrap()).is_ok());

        let mut fast = MetadataCache::default();
        fast.preload_compact();
        assert!(fast.is_listed("alpha/pkg"));
        assert!(fast.is_listed("zeta/pkg"));
    }
}
