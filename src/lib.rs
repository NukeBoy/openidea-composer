use openidea_plugin::details::{Details, Pane, Tab};
use openidea_plugin::diagnostics::{DiagnosticsProvider, Document as EditorDocument};
use openidea_plugin::hover::{Hover, HoverProvider};
use openidea_plugin::language_features::{DocumentLink, GutterAction, LanguageFeatures};
use openidea_plugin::providers::{
    CodeAction, CompletionItem, CompletionKind, CompletionList, Document, Providers,
};
use openidea_plugin::views::{Button, View, ViewEvent, Viewport, Views};
use openidea_plugin::{
    Decoration, Diagnostic, Error, Event, EventKind, HttpRequest, HttpResponse, Invocation,
    Location, NotificationLevel, PickItem, Plugin, PluginRunConfiguration, Position, Project,
    Range, RunConfigurations, Severity, TextEdit, host, register_plugin,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod composer_run;
mod cve;
mod metadata;
mod security;
mod security_view;
mod semver;

use semver::{ParsedVersion, composer_constraint_allows, composer_constraint_match};

const VERSION_DECORATIONS: &str = "composer-versions";
const PACKAGIST_AGENT: &str = concat!("OpenIDEA-Composer-Helper/", env!("CARGO_PKG_VERSION"));

const ROOT_KEYS: &[&str] = &[
    "name",
    "description",
    "version",
    "type",
    "keywords",
    "homepage",
    "readme",
    "time",
    "license",
    "authors",
    "support",
    "funding",
    "require",
    "require-dev",
    "conflict",
    "replace",
    "provide",
    "suggest",
    "autoload",
    "autoload-dev",
    "include-path",
    "target-dir",
    "bin",
    "archive",
    "repositories",
    "minimum-stability",
    "prefer-stable",
    "config",
    "scripts",
    "extra",
];
const AUTOLOAD_KEYS: &[&str] = &[
    "psr-4",
    "psr-0",
    "classmap",
    "files",
    "exclude-from-classmap",
];
const PACKAGE_TYPES: &[&str] = &[
    "library",
    "project",
    "metapackage",
    "composer-plugin",
    "composer-installer",
    "magento2-module",
    "magento2-theme",
    "typo3-cms-extension",
];
const STABILITIES: &[&str] = &["stable", "RC", "beta", "alpha", "dev"];

#[derive(Default)]
pub struct ComposerHelper {
    metadata: metadata::MetadataCache,
    advisories: security::AdvisoryCache,
    cve_cache: cve::CveCache,
    runs: composer_run::ComposerRuns,
    snapshots: HashMap<String, ComposerSnapshot>,
    security_projects: HashMap<String, CachedSecurityProject>,
    selected_security_package: Option<String>,
}

struct ComposerSnapshot {
    source: String,
    root: Value,
    locked: Result<HashMap<String, LockedPackage>, String>,
    installed: HashMap<String, InstalledPackage>,
    installed_path: String,
    public_exceptions: BTreeSet<String>,
}

struct InstalledPackage {
    version: String,
    path: Option<String>,
}

#[derive(Clone)]
struct LockedPackage {
    version: String,
    development: bool,
}

#[derive(Default)]
struct CachedSecurityProject {
    error: Option<String>,
    skipped: usize,
    unavailable: usize,
    checked_at_unix: u64,
    packages: HashMap<String, CachedSecurityPackage>,
}

impl PartialEq for CachedSecurityProject {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self.skipped == other.skipped
            && self.unavailable == other.unavailable
            && self.packages == other.packages
    }
}

#[derive(Clone, PartialEq)]
struct CachedSecurityPackage {
    version: String,
    development: bool,
    known: bool,
    stale: bool,
    advisories: Vec<MatchedSecurityAdvisory>,
}

#[derive(Clone, PartialEq)]
struct MatchedSecurityAdvisory {
    advisory: SecurityAdvisory,
    version_verified: bool,
}

#[derive(Clone, Deserialize, PartialEq)]
struct SecurityAdvisory {
    #[serde(
        default,
        rename = "advisoryId",
        deserialize_with = "deserialize_null_default"
    )]
    advisory_id: String,
    #[serde(
        default,
        rename = "packageName",
        deserialize_with = "deserialize_null_default"
    )]
    package_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    title: String,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    cve: Option<String>,
    #[serde(
        default,
        rename = "affectedVersions",
        deserialize_with = "deserialize_null_default"
    )]
    affected_versions: String,
    #[serde(default)]
    severity: Option<Value>,
    #[serde(default, rename = "reportedAt")]
    reported_at: Option<String>,
    #[serde(skip)]
    details: Option<String>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

impl Plugin for ComposerHelper {
    fn activate(&mut self, _ctx: &openidea_plugin::Context) -> Result<(), Error> {
        self.metadata.preload_compact();
        host::subscribe_paths("file-opened", &["composer.json", "**/composer.json"])?;
        host::subscribe_paths("file-saved", &["composer.json", "**/composer.json"])?;
        host::subscribe_paths(
            "files-changed",
            &[
                "composer.lock",
                "**/composer.lock",
                "**/composer/installed.json",
            ],
        )?;
        host::subscribe_paths("document-changed", &["composer.json", "**/composer.json"])?;
        host::subscribe(EventKind::SettingsChanged)?;
        host::subscribe(EventKind::RunExited)?;
        host::subscribe(EventKind::EditorFocused)
    }

    fn handle_events(&mut self, events: &[Event], ctx: &Invocation) {
        let mut refresh = BTreeSet::new();
        for event in events {
            match event {
                Event::EditorFocused(path) => {
                    let _ = host::set_context(
                        "composerJsonOpen",
                        path.as_deref().is_some_and(is_composer_file),
                    );
                    if path
                        .as_ref()
                        .is_some_and(|path| self.security_projects.contains_key(path))
                    {
                        host::refresh_view("security");
                    }
                }
                Event::FileOpened(path) | Event::FileSaved(path) if is_composer_file(path) => {
                    let _ = host::set_context("composerJsonOpen", true);
                    refresh.insert(path.clone());
                }
                Event::FilesChanged(batch) => {
                    for changed in batch
                        .created
                        .iter()
                        .chain(&batch.modified)
                        .chain(&batch.removed)
                    {
                        if Path::new(changed)
                            .file_name()
                            .is_some_and(|name| name == "composer.lock")
                        {
                            let manifest = sibling(changed, "composer.json");
                            if self.snapshots.contains_key(&manifest)
                                || current_manifest(ctx).ok().as_ref() == Some(&manifest)
                            {
                                refresh.insert(manifest);
                            }
                        }
                        refresh.extend(self.snapshots.iter().filter_map(|(path, snapshot)| {
                            (snapshot.installed_path == *changed).then(|| path.clone())
                        }));
                    }
                }
                Event::DocumentChanged(change) => {
                    let path = change.project.as_ref().map_or_else(
                        || change.path.clone(),
                        |root| {
                            Path::new(root)
                                .join(&change.path)
                                .to_string_lossy()
                                .into_owned()
                        },
                    );
                    self.publish_versions(&path);
                    self.publish_all_diagnostics(&path);
                }
                Event::Other { kind, .. } if kind == EventKind::SettingsChanged.name() => {
                    if let Some(root) = ctx.project().and_then(|project| project.root().ok()) {
                        refresh.extend(
                            self.snapshots
                                .keys()
                                .filter(|path| Path::new(path).starts_with(&root))
                                .cloned(),
                        );
                    }
                }
                _ => {}
            }
            if let Some(run) = event.run_exited()
                && let Some(outcome) = self.runs.exited(&run)
            {
                if let Some(name) = &outcome.package {
                    notify_package_run(&outcome.path, name, outcome.succeeded);
                }
                refresh.insert(outcome.path);
            }
        }
        for path in refresh {
            self.refresh_project(&path);
        }
    }

    fn run_command(
        &mut self,
        id: &str,
        ctx: &Invocation,
        arg: Option<&str>,
    ) -> Result<Option<String>, Error> {
        match id {
            "add-dependency" => add_dependency(ctx).map(Some),
            "update-package" => self.update_package(ctx, arg).map(Some),
            "check-versions" => {
                let path = current_manifest(ctx)?;
                self.load_snapshot(&path)?;
                if !self.refresh_public_catalog(&path, true) && !self.metadata.has_catalog() {
                    let _ = self.metadata.refresh_catalog(true);
                }
                self.publish_versions(&path);
                self.check_updates(&path, true);
                Ok(None)
            }
            "show-security" => {
                self.show_security_details(ctx, arg)?;
                Ok(None)
            }
            "run-script"
            | "composer-install"
            | "composer-update"
            | "composer-show-log"
            | "composer-validate"
            | "composer-simulate-update"
            | "composer-dump-autoload"
            | "composer-audit" => self.runs.command(id, ctx, arg).map(Some),
            _ => Err(Error::NotFound(format!("unknown command {id}"))),
        }
    }
}

impl RunConfigurations for ComposerHelper {
    fn configurations(&mut self, project_root: &str) -> Vec<PluginRunConfiguration> {
        composer_run::configurations(project_root)
    }
}

impl Providers for ComposerHelper {
    fn completion_list(
        &mut self,
        doc: &Document,
        at: Position,
        _trigger: Option<&str>,
    ) -> CompletionList {
        if !is_composer_file(&doc.path) {
            return CompletionList::default();
        }
        let Some(cursor) = byte_offset_at(&doc.text, at) else {
            return CompletionList::default();
        };
        let Some(context) = completion_context(&doc.text, cursor) else {
            return CompletionList::default();
        };
        if let [section] = context.path.as_slice()
            && context.kind == CompletionContextKind::Key
            && matches!(section.as_str(), "require" | "require-dev")
        {
            return self.package_name_completions(doc, section, &context, cursor);
        }
        if let [section, name] = context.path.as_slice()
            && context.kind == CompletionContextKind::Value
            && matches!(section.as_str(), "require" | "require-dev")
        {
            return self.package_version_completions(doc, name, &context);
        }
        let candidates = match context.kind {
            CompletionContextKind::Key => match context.path.as_slice() {
                [] => ROOT_KEYS,
                [p] if p == "autoload" || p == "autoload-dev" => AUTOLOAD_KEYS,
                _ => &[],
            },
            CompletionContextKind::Value => match context.path.as_slice() {
                [p] if p == "type" => PACKAGE_TYPES,
                [p] if p == "minimum-stability" => STABILITIES,
                [p] if p == "prefer-stable" => &["true", "false"],
                [p, key] if p == "config" && key == "sort-packages" => &["true", "false"],
                _ => &[],
            },
        };
        let range = Range::new(
            position_at(&doc.text, context.start),
            position_at(&doc.text, context.end),
        );
        let items = candidates
            .iter()
            .filter(|label| label.starts_with(&context.prefix))
            .map(|label| {
                let mut item = CompletionItem::new(label, CompletionKind::Property);
                item.replace = Some(range);
                item
            })
            .collect();
        CompletionList {
            items,
            incomplete: false,
        }
    }
    fn code_actions(&mut self, doc: &Document, selection: Range) -> Vec<CodeAction> {
        self.security_code_actions(doc, selection)
    }

    fn definition(&mut self, doc: &Document, at: Position) -> Vec<Location> {
        package_name_at(doc, at)
            .and_then(|name| {
                self.snapshots
                    .get(&doc.path)?
                    .installed
                    .get(&name)?
                    .path
                    .clone()
            })
            .filter(|path| {
                host::project_of(&doc.path).is_some_and(|project| project.read_bytes(path).is_ok())
            })
            .map(|path| Location {
                path,
                range: Range::new(Position::new(0, 0), Position::new(0, 0)),
            })
            .into_iter()
            .collect()
    }
}

impl LanguageFeatures for ComposerHelper {
    fn gutter_actions(&mut self, doc: &Document) -> Vec<GutterAction> {
        if !is_composer_file(&doc.path) {
            return Vec::new();
        }
        let Ok(root) = serde_json::from_str::<Value>(&doc.text) else {
            return Vec::new();
        };
        let mut actions = dependency_members(&doc.text, &root)
            .into_iter()
            .filter_map(|(name, member)| {
                let constraint = dependency_constraint(&root, &name)?;
                let snapshot = self.snapshots.get(&doc.path)?;
                let (version, _) = snapshot.version(&name)?;
                let latest = candidate(&mut self.metadata, snapshot, &name, version, constraint)?;
                Some(GutterAction {
                    line: position_at(&doc.text, member.key_start).line,
                    icon: Some("icons/update.svg".into()),
                    tooltip: format!("Update {name} to {latest}"),
                    command: "update-package".into(),
                    argument: Some(name),
                })
            })
            .collect::<Vec<_>>();
        actions.extend(
            script_members(&doc.text, &root)
                .into_iter()
                .map(|(name, member)| GutterAction {
                    line: position_at(&doc.text, member.key_start).line,
                    icon: Some("icons/run.svg".into()),
                    tooltip: format!("Run Composer script {name}"),
                    command: "run-script".into(),
                    argument: Some(name),
                }),
        );
        actions.sort_by_key(|action| action.line);
        actions
    }

    fn document_links(&mut self, doc: &Document) -> Vec<DocumentLink> {
        if !is_composer_file(&doc.path) {
            return Vec::new();
        }
        let Ok(root) = serde_json::from_str::<Value>(&doc.text) else {
            return Vec::new();
        };
        dependency_members(&doc.text, &root)
            .into_iter()
            .filter(|(name, _)| self.package_on_packagist(&doc.path, &root, name))
            .map(|(name, member)| DocumentLink {
                range: range_for_bytes(&doc.text, member.key_start, member.key_end),
                target: format!(
                    "https://packagist.org/packages/{}",
                    encode_package_path(&name)
                ),
            })
            .collect()
    }
}

impl DiagnosticsProvider for ComposerHelper {
    fn diagnostics(&mut self, doc: &EditorDocument) -> Vec<Diagnostic> {
        if !is_composer_file(&doc.path) {
            return Vec::new();
        }
        validate_composer_json(doc)
    }
}

impl HoverProvider for ComposerHelper {
    fn hover(&mut self, doc: &Document, at: Position) -> Option<Hover> {
        if !is_composer_file(&doc.path) {
            return None;
        }
        let cursor = byte_offset_at(&doc.text, at)?;
        let root = serde_json::from_str::<Value>(&doc.text).ok()?;
        let (name, member) = dependency_members(&doc.text, &root)
            .into_iter()
            .find(|(_, member)| member.key_start <= cursor && cursor <= member.value_end)?;
        let exists = self.package_on_packagist(&doc.path, &root, &name);
        let constraint = dependency_constraint(&root, &name).map(str::to_owned);
        let safe_version = self
            .security_projects
            .get(&doc.path)
            .and_then(|security| security.packages.get(&name))
            .filter(|package| !package.advisories.is_empty())
            .cloned()
            .and_then(|package| {
                self.safe_version_for_package(&name, &package, constraint.as_deref())
            });
        let abandoned = self
            .metadata
            .abandoned_info(&name)
            .map(|replacement| replacement.map(str::to_owned));
        let lock_mismatch = constraint.as_deref().and_then(|constraint| {
            let locked_str = self
                .snapshots
                .get(&doc.path)
                .and_then(|snap| snap.locked.as_ref().ok())
                .and_then(|locked| locked.get(&name))
                .map(|pkg| pkg.version.as_str())?;
            let locked_ver = ParsedVersion::parse(locked_str)?;
            (composer_constraint_match(constraint, locked_ver) == Some(false))
                .then(|| (locked_str.to_owned(), constraint.to_owned()))
        });
        let notice = build_hover_notice(
            abandoned.as_ref().map(|rep| rep.as_deref()),
            lock_mismatch
                .as_ref()
                .map(|(locked, constraint)| (locked.as_str(), constraint.as_str())),
        );
        Some(build_package_hover(
            doc,
            &name,
            member,
            exists,
            self.security_projects.get(&doc.path),
            safe_version.as_deref(),
            notice.as_deref(),
            cursor,
        ))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecurityUpdateTarget {
    package: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
enum SecurityViewAction {
    Refresh,
    OpenUrl { url: String },
    Copy { text: String },
    UpdatePackage { package: String, version: String },
    UpdateAllSafe { targets: Vec<SecurityUpdateTarget> },
}

fn project_display_name(composer_path: &str, snapshot: Option<&ComposerSnapshot>) -> String {
    snapshot
        .and_then(|snap| snap.root.get("name").and_then(Value::as_str))
        .filter(|name| !name.is_empty())
        .or_else(|| Path::new(composer_path).parent()?.file_name()?.to_str())
        .unwrap_or("Composer")
        .to_owned()
}

impl Views for ComposerHelper {
    fn render(
        &mut self,
        view: &str,
        _viewport: Option<Viewport>,
        ctx: &Invocation,
    ) -> Result<View, Error> {
        if view != "security" {
            return Ok(View::message("Unknown Composer Helper view."));
        }
        let Ok(composer_path) = self.manifest_for_view(ctx) else {
            return Ok(View::message(
                "Open a Composer project to check its dependencies.",
            ));
        };
        if !self.security_projects.contains_key(&composer_path)
            && self.load_snapshot(&composer_path).is_ok()
        {
            self.refresh_public_catalog(&composer_path, false);
            self.publish_versions(&composer_path);
            let _ = self.run_security_check(&composer_path, false);
        }
        let Some(security) = self.security_projects.get(&composer_path) else {
            return Ok(
                View::message("Open composer.json or run Refresh to check composer.lock.")
                    .button(Button::new("refresh", "Refresh")),
            );
        };
        let snapshot = self.snapshots.get(&composer_path);
        let project_label = project_display_name(&composer_path, snapshot);
        let selected = self.selected_security_package.take();
        Ok(security_view::render_security_view(
            &project_label,
            security,
            snapshot,
            &self.advisories,
            &mut self.metadata,
            selected.as_deref(),
        ))
    }

    fn handle(&mut self, view: &str, event: ViewEvent, ctx: &Invocation) -> Result<(), Error> {
        if view != "security" {
            return Ok(());
        }
        match event {
            ViewEvent::Button(id) if id == "refresh" => self.refresh_security_view(view, ctx),
            ViewEvent::Message(payload) => {
                let action: SecurityViewAction = serde_json::from_str(&payload).map_err(|err| {
                    Error::Invalid(format!("invalid security view action: {err}"))
                })?;
                self.handle_security_action(view, action, ctx)
            }
            _ => Ok(()),
        }
    }
}

impl ComposerHelper {
    fn package_name_completions(
        &mut self,
        doc: &Document,
        section: &str,
        context: &CompletionContext,
        cursor: usize,
    ) -> CompletionList {
        const MAX_PACKAGE_COMPLETIONS: usize = 200;

        let (names, incomplete) = self
            .metadata
            .search_catalog(&context.prefix, MAX_PACKAGE_COMPLETIONS);
        let in_quotes =
            context.start > 0 && doc.text.as_bytes().get(context.start - 1) == Some(&b'"');
        let replace = if in_quotes {
            range_for_bytes(&doc.text, context.start, context.end)
        } else {
            range_for_bytes(&doc.text, cursor, cursor)
        };
        let existing: BTreeSet<String> = serde_json::from_str::<Value>(&doc.text)
            .ok()
            .or_else(|| {
                self.snapshots
                    .get(&doc.path)
                    .map(|snapshot| snapshot.root.clone())
            })
            .and_then(|root| root.get(section).and_then(Value::as_object).cloned())
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default();

        let prefix_lower = context.prefix.to_ascii_lowercase();
        let mut items = Vec::new();
        for (idx, name) in names
            .into_iter()
            .filter(|name| !existing.contains(name) || *name == prefix_lower)
            .enumerate()
        {
            let mut item = CompletionItem::new(&name, CompletionKind::Module);
            if !in_quotes {
                item.insert_text = format!("\"{name}\": \"$0\"");
                item.snippet = true;
            }
            item.filter_text = tail_after_last_separator(&name, &context.prefix);
            item.replace = Some(replace);
            item.sort_text = Some(format!("{idx:04}"));
            if let Some(versions) = self.metadata.peek(&name)
                && let Some(latest) = latest_stable_version(versions)
            {
                item.detail = Some(format!("latest {latest}"));
            }
            items.push(item);
        }
        CompletionList { items, incomplete }
    }

    fn package_version_completions(
        &mut self,
        doc: &Document,
        name: &str,
        context: &CompletionContext,
    ) -> CompletionList {
        if !is_package_name(name) {
            return CompletionList::default();
        }
        self.metadata.preload_compact();
        let private_catalog = doc_uses_public_catalog(&doc.path, &doc.text, &self.snapshots);
        let allowed = !private_catalog
            || self.metadata.is_listed(name)
            || self.metadata.has_known_package(name)
            || self
                .snapshots
                .get(&doc.path)
                .is_some_and(|snapshot| snapshot.public_exceptions.contains(name));
        if !allowed {
            return CompletionList::default();
        }

        if self.metadata.get(name).is_none()
            && self.metadata.needs_check(name)
            && self.metadata.refresh_with_timeout(name, 350).is_ok()
        {
            self.metadata.flush();
        }
        let Some(versions) = self.metadata.get(name) else {
            return CompletionList::default();
        };
        let replace = range_for_bytes(&doc.text, context.start, context.end);
        build_version_completions(versions, &context.prefix, replace)
    }

    fn safe_version_for_package(
        &mut self,
        name: &str,
        package: &CachedSecurityPackage,
        constraint: Option<&str>,
    ) -> Option<String> {
        let entry = self
            .advisories
            .get(name)
            .filter(|entry| !entry.stale() && entry.known == Some(true))?;
        let versions = self.metadata.get(name)?;
        unaffected_candidate_version(versions, package, constraint, &entry.advisories)
    }

    fn security_code_actions(&mut self, doc: &Document, selection: Range) -> Vec<CodeAction> {
        if !is_composer_file(&doc.path) {
            return Vec::new();
        }
        let Some(sel_start) = byte_offset_at(&doc.text, selection.start) else {
            return Vec::new();
        };
        let Some(sel_end) = byte_offset_at(&doc.text, selection.end) else {
            return Vec::new();
        };
        let Ok(root) = serde_json::from_str::<Value>(&doc.text) else {
            return Vec::new();
        };

        let overlapping: Vec<(String, MemberSpan)> = dependency_members(&doc.text, &root)
            .into_iter()
            .filter(|(_, member)| sel_start <= member.value_end && member.key_start <= sel_end)
            .collect();

        let mut actions = Vec::new();
        for (name, member) in overlapping {
            if let Some(Some(replacement)) = self.metadata.abandoned_info(&name)
                && dependency_constraint(&root, replacement).is_none()
            {
                actions.push(CodeAction {
                    title: format!("Replace abandoned package with {replacement}"),
                    kind: Some("quickfix".into()),
                    preferred: false,
                    edits: vec![(
                        doc.path.clone(),
                        vec![TextEdit {
                            range: range_for_bytes(
                                &doc.text,
                                member.key_start + 1,
                                member.key_end - 1,
                            ),
                            text: replacement.to_owned(),
                        }],
                    )],
                    data: None,
                });
            }

            let Some(package) = self
                .security_projects
                .get(&doc.path)
                .and_then(|security| security.packages.get(&name))
                .filter(|pkg| !pkg.advisories.is_empty())
                .cloned()
            else {
                continue;
            };
            let Some(current_raw) = doc
                .text
                .get(member.value_start + 1..member.value_end.saturating_sub(1))
            else {
                continue;
            };
            let Some(safe_version) =
                self.safe_version_for_package(&name, &package, Some(current_raw))
            else {
                continue;
            };
            let next_constraint = next_safe_constraint(current_raw, &safe_version);
            if next_constraint == current_raw {
                continue;
            }
            actions.push(CodeAction {
                title: format!(
                    "Update to unaffected version {}",
                    clean_version_label(&safe_version)
                ),
                kind: Some("quickfix".into()),
                preferred: true,
                edits: vec![(
                    doc.path.clone(),
                    vec![TextEdit {
                        range: range_for_bytes(
                            &doc.text,
                            member.value_start + 1,
                            member.value_end - 1,
                        ),
                        text: next_constraint,
                    }],
                )],
                data: None,
            });
        }
        actions
    }

    fn show_security_details(&mut self, ctx: &Invocation, arg: Option<&str>) -> Result<(), Error> {
        let mut selected = arg
            .map(str::trim)
            .filter(|name| is_package_name(name))
            .map(str::to_owned);
        if selected.is_none()
            && let Some(editor) = ctx.editor()
            && is_composer_file(&editor.path())
            && let Ok(doc) = editor.document()
            && let Ok(selections) = editor.selections()
            && let Some(caret) = selections.first()
            && let Some(offset) = byte_offset_at(&doc.text, caret.start)
            && let Ok(root) = serde_json::from_str::<Value>(&doc.text)
        {
            selected = dependency_members(&doc.text, &root)
                .into_iter()
                .find(|(_, member)| member.key_start <= offset && offset <= member.value_end)
                .map(|(name, _)| name);
        }
        self.selected_security_package = selected;
        host::refresh_view("security");
        let _ = host::reveal_view("security");
        Ok(())
    }

    fn refresh_security_view(&mut self, view: &str, ctx: &Invocation) -> Result<(), Error> {
        let path = self.manifest_for_view(ctx)?;
        self.load_snapshot(&path)?;
        self.refresh_public_catalog(&path, true);
        self.publish_versions(&path);
        self.run_security_check(&path, true);
        if let Some(vulnerable) = self.security_projects.get(&path).map(|security| {
            security
                .packages
                .iter()
                .filter(|(_, pkg)| !pkg.advisories.is_empty())
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>()
        }) && !vulnerable.is_empty()
        {
            let mut refreshed = false;
            for name in vulnerable {
                if self.metadata.get(&name).is_none()
                    && self
                        .snapshots
                        .get(&path)
                        .is_some_and(|snapshot| snapshot.public(&name, &self.metadata))
                    && self.metadata.needs_check(&name)
                    && self.metadata.refresh(&name).is_ok()
                {
                    refreshed = true;
                }
            }
            if refreshed {
                self.metadata.flush();
                self.publish_versions(&path);
            }
        }
        host::refresh_view(view);
        Ok(())
    }

    fn handle_security_action(
        &mut self,
        view: &str,
        action: SecurityViewAction,
        ctx: &Invocation,
    ) -> Result<(), Error> {
        match action {
            SecurityViewAction::Refresh => self.refresh_security_view(view, ctx),
            SecurityViewAction::OpenUrl { url } => {
                if !safe_https_url(&url) {
                    return Err(Error::Invalid("unsupported URL".into()));
                }
                host::open_url(&url)
            }
            SecurityViewAction::Copy { text } => {
                if let Err(err) = host::copy_to_clipboard(&text) {
                    if matches!(err, Error::Denied(_)) {
                        host::notify(
                            NotificationLevel::Warning,
                            "Clipboard access is disabled",
                            "Allow Clipboard permission in Composer Helper settings to copy from the Security view.",
                        );
                        return Ok(());
                    }
                    return Err(err);
                }
                Ok(())
            }
            SecurityViewAction::UpdatePackage { package, version } => {
                let path = self.manifest_for_view(ctx)?;
                let outcome = self.runs.update_package_at(&path, &package, &version);
                report_update_run(outcome)
            }
            SecurityViewAction::UpdateAllSafe { targets } => {
                let path = self.manifest_for_view(ctx)?;
                let pairs: Vec<(&str, &str)> = targets
                    .iter()
                    .map(|target| (target.package.as_str(), target.version.as_str()))
                    .collect();
                let outcome = self.runs.update_packages_at(&path, &pairs);
                report_update_run(outcome)
            }
        }
    }
}

fn report_update_run(outcome: Result<String, Error>) -> Result<(), Error> {
    match outcome {
        Ok(message) => {
            host::notify(NotificationLevel::Info, "Composer update started", &message);
            Ok(())
        }
        Err(Error::Cancelled) => Ok(()),
        Err(err) => Err(err),
    }
}

impl Details for ComposerHelper {
    fn detail(&mut self, view: &str, key: &str, ctx: &Invocation) -> Result<Vec<Tab>, Error> {
        if view != "security" {
            return Ok(Vec::new());
        }
        let composer_path = self.manifest_for_view(ctx)?;
        let text = if key == "composer-security-root" {
            "Select a vulnerable package to see its security advisories.".into()
        } else if let Some(package) = self
            .security_projects
            .get(&composer_path)
            .and_then(|security| security.packages.get(key))
            .cloned()
        {
            let mut text = security_package_detail(key, &package);
            let constraint = self
                .snapshots
                .get(&composer_path)
                .and_then(|snapshot| dependency_constraint(&snapshot.root, key))
                .map(str::to_owned);
            if let Some(version) =
                self.safe_version_for_package(key, &package, constraint.as_deref())
            {
                text.push_str(&format!(
                    "\n\nCandidate outside reported affected ranges: {version}"
                ));
            }
            text
        } else {
            "This dependency is no longer in composer.lock. Refresh the security view.".into()
        };
        Ok(vec![Tab::new(
            "security-details",
            "Security",
            Pane::Text(text),
        )])
    }
}

fn append_security_status(status: &mut String, result: &CachedSecurityProject, unknown: usize) {
    if unknown > 0 {
        status.push_str(&format!(" · {unknown} packages without Packagist data"));
    }
    if result.skipped > 0 {
        status.push_str(&format!(
            " · {} packages outside the public Packagist catalog",
            result.skipped
        ));
    }
    if result.unavailable > 0 {
        status.push_str(&format!(
            " · {} packages could not be refreshed",
            result.unavailable
        ));
    }
    if let Some(error) = &result.error {
        status.push_str(&format!(" · {error}"));
    }
}

impl ComposerHelper {
    fn load_snapshot(&mut self, path: &str) -> Result<(), Error> {
        let project = host::project_of(path).ok_or_else(|| Error::NotFound("project".into()))?;
        let source = read_disk_json(&project, path)?;
        let root: Value = serde_json::from_str(&source)
            .map_err(|error| Error::Invalid(format!("Invalid composer.json: {error}")))?;
        if !root.is_object() {
            return Err(Error::Invalid("composer.json must be a JSON object".into()));
        }
        let locked = read_disk_json(&project, &sibling(path, "composer.lock"))
            .and_then(|text| locked_packages(&text))
            .map_err(|error| error.to_string());
        let vendor = root
            .pointer("/config/vendor-dir")
            .and_then(Value::as_str)
            .unwrap_or("vendor");
        let installed_path = sibling(path, &format!("{vendor}/composer/installed.json"));
        let installed = read_disk_json(&project, &installed_path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .map(|json| installed_packages(&json, &installed_path))
            .unwrap_or_default();
        let public_exceptions = host::setting_string("packagistPublicPackages")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|name| is_package_name(name))
            .map(str::to_owned)
            .collect();
        let snapshot = ComposerSnapshot {
            source,
            root,
            locked,
            installed,
            installed_path,
            public_exceptions,
        };
        if snapshot.uses_public_catalog() {
            self.metadata.load_catalog();
        }
        self.snapshots.insert(path.to_owned(), snapshot);
        Ok(())
    }

    fn refresh_public_catalog(&mut self, path: &str, force: bool) -> bool {
        self.snapshots
            .get(path)
            .is_some_and(ComposerSnapshot::uses_public_catalog)
            && self.metadata.refresh_catalog(force)
    }

    fn refresh_project(&mut self, path: &str) {
        if self.load_snapshot(path).is_err() {
            self.snapshots.remove(path);
            self.security_projects.remove(path);
            let _ = host::set_decorations(path, VERSION_DECORATIONS, &[]);
            let _ = host::publish_diagnostics(path, &[]);
            host::refresh_view("security");
            return;
        }
        self.publish_versions(path);
        if self.refresh_public_catalog(path, false) {
            self.publish_versions(path);
        }
        self.check_security(path, false);
        self.check_updates(path, false);
    }

    fn check_updates(&mut self, path: &str, full: bool) {
        let Some(snapshot) = self.snapshots.get(path) else {
            return;
        };
        let names = dependency_members(&snapshot.source, &snapshot.root)
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| snapshot.public(name, &self.metadata))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if !names.iter().any(|name| self.metadata.needs_check(name)) {
            return;
        }
        let task = host::begin_task("Composer: checking package updates", true);
        self.metadata.sync_due(&names);
        let mut pending: Vec<_> = names
            .into_iter()
            .filter(|name| self.metadata.needs_check(name))
            .collect();
        pending.sort_by_key(|name| {
            let vulnerable = self
                .security_projects
                .get(path)
                .and_then(|security| security.packages.get(name))
                .is_some_and(|package| !package.advisories.is_empty());
            let uncached = !self.metadata.has_known_package(name);
            (!vulnerable, !uncached)
        });
        let total = pending.len() as u32;
        let mut failures = 0;
        let mut pending_publish = false;
        let mut last_publish = Instant::now();
        for (done, name) in pending.into_iter().enumerate() {
            if task.is_cancelled() {
                break;
            }
            if !self.metadata.needs_check(&name) {
                continue;
            }
            task.report(
                done as u32,
                Some(total),
                Some(&format!("Checking {name} on Packagist")),
            );
            let snapshot = &self.snapshots[path];
            let current = snapshot
                .version(&name)
                .zip(dependency_constraint(&snapshot.root, &name));
            let previous = current.and_then(|((version, _), constraint)| {
                candidate(&mut self.metadata, snapshot, &name, version, constraint)
            });
            if self.metadata.refresh(&name).is_err() {
                failures += 1;
            }
            let next = current.and_then(|((version, _), constraint)| {
                candidate(&mut self.metadata, snapshot, &name, version, constraint)
            });
            if previous != next {
                pending_publish = true;
                if last_publish.elapsed() >= Duration::from_millis(1500) {
                    self.publish_versions(path);
                    pending_publish = false;
                    last_publish = Instant::now();
                }
            }
            if (done + 1) % 10 == 0 {
                self.metadata.flush();
            }
        }
        if pending_publish {
            self.publish_versions(path);
        }
        self.metadata.flush();
        if full && failures > 0 {
            host::notify(
                openidea_plugin::NotificationLevel::Warning,
                "Some Composer updates could not be checked",
                &format!("Packagist checks failed for {failures} packages."),
            );
        }
    }

    fn publish_versions(&mut self, path: &str) {
        let Some(snapshot) = self.snapshots.get(path) else {
            return;
        };
        let doc = manifest_document(path, snapshot);
        let decorations = version_decorations(&doc, snapshot, &mut self.metadata);
        let _ = host::set_decorations(path, VERSION_DECORATIONS, &decorations);
        self.publish_all_diagnostics(path);
    }

    fn publish_all_diagnostics(&mut self, path: &str) {
        let Some(snapshot) = self.snapshots.get(path) else {
            return;
        };
        let doc = manifest_document(path, snapshot);
        let mut diagnostics = self
            .security_projects
            .get(path)
            .map(|security| security_diagnostics(&doc, security))
            .unwrap_or_default();
        diagnostics.extend(extra_project_diagnostics(&doc, snapshot, &self.metadata));
        let _ = host::publish_diagnostics(path, &diagnostics);
    }

    fn check_security(&mut self, path: &str, force: bool) {
        if self.run_security_check(path, force) {
            host::refresh_view("security");
        }
    }

    fn run_security_check(&mut self, path: &str, force: bool) -> bool {
        let Some(snapshot) = self.snapshots.get(path) else {
            return false;
        };
        let mut result = CachedSecurityProject::default();
        match &snapshot.locked {
            Ok(locked) => {
                let names: Vec<_> = locked
                    .keys()
                    .filter(|name| snapshot.public(name, &self.metadata))
                    .cloned()
                    .collect();
                let excluded = locked.len() - names.len();
                let mut first_error = None;
                if let Some(error) = self
                    .metadata
                    .catalog_error()
                    .filter(|_| snapshot.uses_public_catalog())
                {
                    result.unavailable = excluded;
                    first_error = Some(format!("Packagist package list: {}", truncate(error, 180)));
                } else {
                    result.skipped = excluded;
                }
                self.advisories.refresh(&names, force);
                for name in names {
                    let package = &locked[&name];
                    let Some(entry) = self.advisories.get(&name) else {
                        result.unavailable += 1;
                        continue;
                    };
                    let stale = entry.stale();
                    result.unavailable += usize::from(stale);
                    if let Some(error) = &entry.error {
                        first_error.get_or_insert_with(|| truncate(error, 240));
                    }
                    let Some(known) = entry.known else { continue };
                    let advisories = entry
                        .advisories
                        .iter()
                        .cloned()
                        .filter_map(|advisory| {
                            match_security_advisory(&name, &package.version, advisory)
                        })
                        .collect();
                    result.packages.insert(
                        name,
                        CachedSecurityPackage {
                            version: package.version.clone(),
                            development: package.development,
                            known,
                            stale,
                            advisories,
                        },
                    );
                }
                result.error = first_error;
                self.cve_cache.enrich_project(&mut result, force);
            }
            Err(error) => result.error = Some(error.clone()),
        }
        result.checked_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let changed = self.security_projects.get(path) != Some(&result);
        self.security_projects.insert(path.to_owned(), result);
        self.publish_all_diagnostics(path);
        changed
    }

    fn package_on_packagist(&self, doc_path: &str, root: &Value, name: &str) -> bool {
        if self.metadata.is_listed(name) || self.metadata.has_known_package(name) {
            return true;
        }
        if self
            .snapshots
            .get(doc_path)
            .is_some_and(|snapshot| snapshot.public_exceptions.contains(name))
        {
            return true;
        }
        if !uses_public_catalog(root) {
            return !self.metadata.is_confirmed_not_found(name);
        }
        false
    }

    fn manifest_for_view(&self, ctx: &Invocation) -> Result<String, Error> {
        if let Ok(path) = current_manifest(ctx) {
            return Ok(path);
        }
        let project = ctx
            .project()
            .ok_or_else(|| Error::NotFound("project".into()))?;
        let root = project.root()?;
        let root_manifest = Path::new(&root)
            .join("composer.json")
            .to_string_lossy()
            .into_owned();
        if self.snapshots.contains_key(&root_manifest)
            || self.security_projects.contains_key(&root_manifest)
            || project.read_bytes(&root_manifest).is_ok()
        {
            return Ok(root_manifest);
        }
        if let Some(existing) = self
            .security_projects
            .keys()
            .chain(self.snapshots.keys())
            .find(|path| Path::new(path).starts_with(&root))
        {
            return Ok(existing.clone());
        }
        Ok(root_manifest)
    }

    fn update_package(
        &mut self,
        ctx: &Invocation,
        argument: Option<&str>,
    ) -> Result<String, Error> {
        let path = current_manifest(ctx)?;
        self.load_snapshot(&path)?;
        let snapshot = &self.snapshots[&path];
        let mut updates: Vec<_> = dependency_members(&snapshot.source, &snapshot.root)
            .into_iter()
            .filter_map(|(name, _)| {
                let (version, _) = snapshot.version(&name)?;
                let constraint = dependency_constraint(&snapshot.root, &name)?;
                let latest = candidate(&mut self.metadata, snapshot, &name, version, constraint)?;
                Some((name, latest))
            })
            .collect();
        updates.sort_unstable();
        let name = match argument {
            Some(raw) => serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_owned()),
            None if updates.is_empty() => {
                return Err(
                    "No compatible Composer update is known. Run Check package versions.".into(),
                );
            }
            None => {
                let items: Vec<_> = updates
                    .iter()
                    .map(|(name, latest)| PickItem::new(name, &format!("{name} → {latest}")))
                    .collect();
                host::pick("Update Composer package", &items)?.ok_or(Error::Cancelled)?
            }
        };
        let latest = updates
            .iter()
            .find(|(package, _)| *package == name)
            .map(|(_, latest)| latest)
            .ok_or_else(|| Error::NotFound(format!("available update for {name}")))?;
        self.runs.update_package(ctx, &name, latest)
    }
}

fn uses_public_catalog(root: &Value) -> bool {
    match root.get("repositories") {
        None => false,
        Some(Value::Array(repos)) => !repos.is_empty(),
        Some(Value::Object(repos)) => !repos.is_empty(),
        _ => true,
    }
}

impl ComposerSnapshot {
    fn version(&self, name: &str) -> Option<(&str, bool)> {
        if let Some(package) = self.installed.get(name) {
            return Some((&package.version, true));
        }
        let package = self.locked.as_ref().ok()?.get(name)?;
        Some((&package.version, false))
    }

    fn uses_public_catalog(&self) -> bool {
        uses_public_catalog(&self.root)
    }

    fn public(&self, name: &str, metadata: &metadata::MetadataCache) -> bool {
        !self.uses_public_catalog()
            || metadata.is_listed(name)
            || self.public_exceptions.contains(name)
    }
}

fn installed_packages(json: &Value, installed_path: &str) -> HashMap<String, InstalledPackage> {
    let Some(entries) = json.as_array().or_else(|| json.get("packages")?.as_array()) else {
        return HashMap::new();
    };
    entries
        .iter()
        .filter_map(|entry| {
            let name = entry
                .get("name")?
                .as_str()
                .filter(|name| is_package_name(name))?;
            let version = entry.get("version")?.as_str()?;
            let path = entry
                .get("install-path")
                .and_then(Value::as_str)
                .and_then(|relative| {
                    if Path::new(relative).is_absolute() {
                        return None;
                    }
                    let path = Path::new(installed_path)
                        .parent()?
                        .join(relative)
                        .join("composer.json");
                    Some(path.to_str()?.to_owned())
                });
            Some((
                name.to_owned(),
                InstalledPackage {
                    version: version.to_owned(),
                    path,
                },
            ))
        })
        .collect()
}

fn candidate(
    metadata: &mut metadata::MetadataCache,
    snapshot: &ComposerSnapshot,
    name: &str,
    current: &str,
    constraint: &str,
) -> Option<String> {
    if !snapshot.public(name, metadata) {
        return None;
    }
    let current = ParsedVersion::parse(current)?;
    let locked = snapshot
        .locked
        .as_ref()
        .ok()
        .and_then(|packages| packages.get(name))
        .and_then(|package| ParsedVersion::parse(&package.version));
    let current = locked.map_or(current, |locked| current.max(locked));
    metadata
        .get(name)?
        .iter()
        .filter(|candidate| is_stable_version(candidate))
        .filter_map(|candidate| {
            let version = ParsedVersion::parse(candidate)?;
            (version > current && composer_constraint_allows(constraint, version))
                .then_some((version, candidate))
        })
        .max_by_key(|(version, _)| *version)
        .map(|(_, version)| version.clone())
}

fn version_decorations(
    doc: &Document,
    snapshot: &ComposerSnapshot,
    metadata: &mut metadata::MetadataCache,
) -> Vec<Decoration> {
    let Ok(root) = serde_json::from_str::<Value>(&doc.text) else {
        return Vec::new();
    };
    dependency_members(&doc.text, &root)
        .into_iter()
        .filter_map(|(name, member)| {
            let (version, installed) = snapshot.version(&name)?;
            let latest = dependency_constraint(&root, &name)
                .and_then(|constraint| candidate(metadata, snapshot, &name, version, constraint));
            let at = position_at(
                &doc.text,
                position_after_value_comma(&doc.text, member.value_end),
            );
            let mut label = version.to_owned();
            if !installed {
                label.push_str(" (locked)");
            }
            if let Some(latest) = &latest {
                label.push_str(", updates to ");
                label.push_str(latest);
            }
            Some(Decoration {
                range: Range::new(at, at),
                style: "muted".into(),
                hover: Some(match latest {
                    Some(_) => {
                        format!("{name}. Run Composer: Update Package to apply the candidate.")
                    }
                    None => format!("{name}: {version}"),
                }),
                after: Some(label),
            })
        })
        .collect()
}

fn current_manifest(ctx: &Invocation) -> Result<String, Error> {
    ctx.editor()
        .map(|editor| editor.path())
        .filter(|path| is_composer_file(path))
        .ok_or_else(|| Error::NotFound("focused composer.json".into()))
}

fn manifest_document(path: &str, snapshot: &ComposerSnapshot) -> Document {
    host::open_editors()
        .ok()
        .filter(|editors| {
            editors
                .iter()
                .any(|editor| editor.path == path && editor.dirty)
        })
        .and_then(|_| host::project_of(path)?.document(path).ok())
        .map(|doc| Document {
            path: path.to_owned(),
            language: "json".into(),
            version: doc.version,
            text: doc.text,
        })
        .unwrap_or_else(|| Document {
            path: path.to_owned(),
            language: "json".into(),
            version: 0,
            text: snapshot.source.clone(),
        })
}

fn sibling(path: &str, name: &str) -> String {
    Path::new(path)
        .with_file_name(name)
        .to_string_lossy()
        .into_owned()
}

fn read_disk_json(project: &Project, path: &str) -> Result<String, Error> {
    let bytes = project.read_bytes(path)?;
    let mut text = String::from_utf8(bytes).map_err(|error| Error::Invalid(error.to_string()))?;
    if text.starts_with('\u{feff}') {
        text.drain(..3);
    }
    Ok(text)
}

fn notify_package_run(path: &str, name: &str, success: bool) {
    use openidea_plugin::NotificationLevel;
    let Some(project) = host::project_of(path) else {
        return;
    };
    let locked = read_disk_json(&project, &sibling(path, "composer.lock"))
        .ok()
        .and_then(|text| locked_packages(&text).ok())
        .and_then(|mut packages| packages.remove(name));
    let (level, message) = if success {
        let message = locked.map_or_else(
            || format!("Composer finished. {name} is absent from composer.lock."),
            |package| format!("{name} is now locked to {}.", package.version),
        );
        (NotificationLevel::Info, message)
    } else {
        (
            NotificationLevel::Warning,
            format!("Update of {name} did not complete. See Run for details."),
        )
    };
    let _ = project.notify(level, "Composer package update", &message, &[]);
}

register_plugin!(
    ComposerHelper,
    providers,
    completion_list,
    diagnostics,
    hover,
    language_features,
    run_configurations,
    views,
    details
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionContextKind {
    Key,
    Value,
}

struct CompletionContext {
    kind: CompletionContextKind,
    path: Vec<String>,
    prefix: String,
    start: usize,
    end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContainerKind {
    Object,
    Array,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParseState {
    KeyOrEnd,
    Colon,
    Value,
    ArrayValueOrEnd,
    CommaOrEnd,
}

struct Frame {
    kind: ContainerKind,
    path: Vec<String>,
    key: Option<String>,
    state: ParseState,
}

fn completion_context(text: &str, cursor: usize) -> Option<CompletionContext> {
    let bytes = text.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    while i < cursor {
        match bytes[i] {
            b if b.is_ascii_whitespace() => i += 1,
            b'"' => {
                let close = string_end(bytes, i);
                if close.is_none_or(|end| end >= cursor) {
                    let frame = stack.last()?;
                    let (kind, path) = match (frame.kind, frame.state) {
                        (ContainerKind::Object, ParseState::KeyOrEnd) => {
                            (CompletionContextKind::Key, frame.path.clone())
                        }
                        (ContainerKind::Object, ParseState::Value) => {
                            (CompletionContextKind::Value, value_path(frame))
                        }
                        _ => return None,
                    };
                    let end = close.unwrap_or(cursor).min(text.len());
                    return Some(CompletionContext {
                        kind,
                        path,
                        prefix: text.get(i + 1..cursor)?.to_owned(),
                        start: i + 1,
                        end,
                    });
                }
                let end = close? + 1;
                let value = serde_json::from_str::<String>(&text[i..end]).ok()?;
                match stack.last_mut() {
                    Some(frame)
                        if frame.kind == ContainerKind::Object
                            && frame.state == ParseState::KeyOrEnd =>
                    {
                        frame.key = Some(value);
                        frame.state = ParseState::Colon;
                    }
                    Some(frame)
                        if frame.state == ParseState::Value
                            || frame.state == ParseState::ArrayValueOrEnd =>
                    {
                        finish_value(frame);
                    }
                    _ => {}
                }
                i = end;
            }
            b'{' => {
                let path = if stack.is_empty() {
                    Vec::new()
                } else {
                    consume_value(&mut stack)?
                };
                stack.push(Frame {
                    kind: ContainerKind::Object,
                    path,
                    key: None,
                    state: ParseState::KeyOrEnd,
                });
                i += 1;
            }
            b'[' => {
                let path = if stack.is_empty() {
                    Vec::new()
                } else {
                    consume_value(&mut stack)?
                };
                stack.push(Frame {
                    kind: ContainerKind::Array,
                    path,
                    key: None,
                    state: ParseState::ArrayValueOrEnd,
                });
                i += 1;
            }
            b'}' | b']' => {
                stack.pop()?;
                i += 1;
            }
            b':' => {
                if let Some(frame) = stack.last_mut() {
                    if frame.kind == ContainerKind::Object && frame.state == ParseState::Colon {
                        frame.state = ParseState::Value;
                    }
                }
                i += 1;
            }
            b',' => {
                if let Some(frame) = stack.last_mut() {
                    frame.key = None;
                    frame.state = if frame.kind == ContainerKind::Object {
                        ParseState::KeyOrEnd
                    } else {
                        ParseState::ArrayValueOrEnd
                    };
                }
                i += 1;
            }
            _ => {
                let path = consume_value(&mut stack)?;
                let _ = path;
                while i < cursor && !matches!(bytes[i], b',' | b'}' | b']') {
                    i += 1;
                }
            }
        }
    }
    let frame = stack.last()?;
    (frame.kind == ContainerKind::Object && frame.state == ParseState::KeyOrEnd).then(|| {
        CompletionContext {
            kind: CompletionContextKind::Key,
            path: frame.path.clone(),
            prefix: String::new(),
            start: cursor,
            end: cursor,
        }
    })
}

fn value_path(frame: &Frame) -> Vec<String> {
    let mut path = frame.path.clone();
    if let Some(key) = &frame.key {
        path.push(key.clone());
    }
    path
}

fn finish_value(frame: &mut Frame) {
    frame.key = None;
    frame.state = ParseState::CommaOrEnd;
}

fn consume_value(stack: &mut [Frame]) -> Option<Vec<String>> {
    let frame = stack.last_mut()?;
    match (frame.kind, frame.state) {
        (ContainerKind::Object, ParseState::Value) => {
            let path = value_path(frame);
            finish_value(frame);
            Some(path)
        }
        (ContainerKind::Array, ParseState::ArrayValueOrEnd) => {
            let path = frame.path.clone();
            finish_value(frame);
            Some(path)
        }
        _ => None,
    }
}

fn string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn byte_offset_at(text: &str, position: Position) -> Option<usize> {
    let mut start = 0;
    for _ in 0..position.line {
        start = text[start..].find('\n')? + start + 1;
    }
    let line_end = text[start..].find('\n').map_or(text.len(), |n| start + n);
    let line = text.get(start..line_end)?;
    let mut units = 0;
    for (offset, ch) in line.char_indices() {
        if units == position.character {
            return Some(start + offset);
        }
        units += ch.len_utf16() as u32;
        if units > position.character {
            return None;
        }
    }
    (units == position.character).then_some(line_end)
}

fn position_at(text: &str, byte_offset: usize) -> Position {
    let prefix = &text[..byte_offset];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() as u32;
    let column = prefix
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .encode_utf16()
        .count() as u32;
    Position::new(line, column)
}

fn is_composer_file(path: &str) -> bool {
    std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        == Some("composer.json")
}

fn package_name_at(doc: &Document, at: Position) -> Option<String> {
    if !is_composer_file(&doc.path) {
        return None;
    }
    let cursor = byte_offset_at(&doc.text, at)?;
    let root = serde_json::from_str::<Value>(&doc.text).ok()?;
    dependency_members(&doc.text, &root)
        .into_iter()
        .find(|(_, member)| member.key_start <= cursor && cursor <= member.value_end)
        .map(|(name, _)| name)
}

#[cfg(test)]
fn package_hover(
    doc: &Document,
    at: Position,
    exists: bool,
    security: Option<&CachedSecurityProject>,
) -> Option<Hover> {
    if !is_composer_file(&doc.path) {
        return None;
    }
    let cursor = byte_offset_at(&doc.text, at)?;
    let root = serde_json::from_str::<Value>(&doc.text).ok()?;
    let (name, member) = dependency_members(&doc.text, &root)
        .into_iter()
        .find(|(_, member)| member.key_start <= cursor && cursor <= member.value_end)?;
    Some(build_package_hover(
        doc, &name, member, exists, security, None, None, cursor,
    ))
}

fn build_hover_notice(
    abandoned: Option<Option<&str>>,
    lock_mismatch: Option<(&str, &str)>,
) -> Option<String> {
    let mut notes = Vec::new();
    if let Some(replacement) = abandoned {
        match replacement {
            Some(rep) => notes.push(format!(
                "**Abandoned package** — use [`{rep}`](https://packagist.org/packages/{}) instead.",
                encode_package_path(rep)
            )),
            None => notes.push("**Abandoned package** on Packagist.".into()),
        }
    }
    if let Some((locked, constraint)) = lock_mismatch {
        notes.push(format!(
            "Locked `{}` does not match `{}` — run Composer Update.",
            escape_markdown_code(locked),
            escape_markdown_code(constraint)
        ));
    }
    (!notes.is_empty()).then(|| notes.join("\n\n"))
}

#[allow(clippy::too_many_arguments)]
fn build_package_hover(
    doc: &Document,
    name: &str,
    member: MemberSpan,
    exists: bool,
    security: Option<&CachedSecurityProject>,
    safe_version: Option<&str>,
    notice: Option<&str>,
    cursor: usize,
) -> Hover {
    let has_vulnerabilities = security
        .and_then(|project| project.packages.get(name))
        .is_some_and(|package| !package.advisories.is_empty());
    let on_value = cursor >= member.value_start;
    let details = security_hover_details(name, security, safe_version);
    if has_vulnerabilities
        && on_value
        && let Some(card) = details
    {
        let content = match notice {
            Some(note) => format!("{note}\n\n{card}"),
            None => card,
        };
        return Hover::new(content).range(range_for_bytes(
            &doc.text,
            member.value_start,
            member.value_end,
        ));
    }

    let mut markdown = if exists {
        format!(
            "[`{name}` on packagist.org](https://packagist.org/packages/{})",
            encode_package_path(name)
        )
    } else {
        format!("`{name}`")
    };
    if let Some(note) = notice {
        markdown.push_str("\n\n");
        markdown.push_str(note);
    }
    if let Some(details) = details {
        markdown.push_str("\n\n");
        markdown.push_str(&details);
    }
    Hover::new(markdown).range(range_for_bytes(
        &doc.text,
        member.key_start,
        member.value_end,
    ))
}

fn dependency_members(text: &str, root: &Value) -> Vec<(String, MemberSpan)> {
    let Some(root_value) = root.as_object() else {
        return Vec::new();
    };
    let Ok(root_span) = root_object_span(text) else {
        return Vec::new();
    };
    let Some(root_members) = object_members(text, root_span) else {
        return Vec::new();
    };
    let mut dependencies = Vec::new();
    for section in ["require", "require-dev"] {
        let Some(section_values) = root_value.get(section).and_then(Value::as_object) else {
            continue;
        };
        let Some((_, section_member)) = root_members.iter().find(|(name, _)| name == section)
        else {
            continue;
        };
        let Some(close) = section_member.value_end.checked_sub(1) else {
            continue;
        };
        if text.as_bytes().get(section_member.value_start) != Some(&b'{') {
            continue;
        }
        let Some(members) = object_members(
            text,
            ObjectSpan {
                open: section_member.value_start,
                close,
            },
        ) else {
            continue;
        };
        dependencies.extend(members.into_iter().filter(|(name, _)| {
            is_package_name(name) && section_values.get(name).and_then(Value::as_str).is_some()
        }));
    }
    dependencies
}

fn script_members(text: &str, root: &Value) -> Vec<(String, MemberSpan)> {
    let Some(scripts) = root.get("scripts").and_then(Value::as_object) else {
        return Vec::new();
    };
    let Ok(root_span) = root_object_span(text) else {
        return Vec::new();
    };
    let Some(root_members) = object_members(text, root_span) else {
        return Vec::new();
    };
    let mut sections = root_members
        .into_iter()
        .filter(|(name, _)| name == "scripts");
    let Some((_, section)) = sections.next() else {
        return Vec::new();
    };
    if sections.next().is_some() {
        return Vec::new();
    }
    if text.as_bytes().get(section.value_start) != Some(&b'{') {
        return Vec::new();
    }
    let Some(close) = section.value_end.checked_sub(1) else {
        return Vec::new();
    };
    let Some(members) = object_members(
        text,
        ObjectSpan {
            open: section.value_start,
            close,
        },
    ) else {
        return Vec::new();
    };
    let mut seen = HashMap::new();
    if members
        .iter()
        .any(|(name, _)| seen.insert(name, ()).is_some())
    {
        return Vec::new();
    }
    members
        .into_iter()
        .filter(|(name, _)| {
            scripts
                .get(name)
                .is_some_and(|value| valid_script_entry(name, value))
        })
        .collect()
}

fn locked_packages(lock_text: &str) -> Result<HashMap<String, LockedPackage>, Error> {
    let lock = serde_json::from_str::<Value>(lock_text)
        .map_err(|error| format!("invalid composer.lock: {error}"))?;
    let Some(lock) = lock.as_object() else {
        return Err("composer.lock must contain a JSON object".into());
    };
    let mut locked = HashMap::new();
    for (section, development) in [("packages", false), ("packages-dev", true)] {
        if let Some(packages) = lock.get(section).and_then(Value::as_array) {
            for package in packages {
                let (Some(name), Some(version)) = (
                    package.get("name").and_then(Value::as_str),
                    package.get("version").and_then(Value::as_str),
                ) else {
                    continue;
                };
                if is_package_name(name) {
                    locked
                        .entry(name.to_owned())
                        .or_insert_with(|| LockedPackage {
                            version: version.to_owned(),
                            development,
                        });
                }
            }
        }
    }
    Ok(locked)
}

fn dependency_constraint<'a>(root: &'a Value, name: &str) -> Option<&'a str> {
    ["require", "require-dev"]
        .into_iter()
        .find_map(|section| root.get(section)?.get(name)?.as_str())
}

fn position_after_value_comma(text: &str, value_end: usize) -> usize {
    let bytes = text.as_bytes();
    let mut cursor = value_end;
    skip_whitespace(bytes, &mut cursor);
    if bytes.get(cursor) == Some(&b',') {
        cursor + 1
    } else {
        value_end
    }
}

fn validate_composer_json(doc: &EditorDocument) -> Vec<Diagnostic> {
    let value = match serde_json::from_str::<Value>(&doc.text) {
        Ok(value) => value,
        Err(error) => {
            let line_index = error.line().saturating_sub(1);
            let line = doc.text.lines().nth(line_index).unwrap_or_default();
            let byte_column = error.column().saturating_sub(1).min(line.len());
            let mut byte_column = byte_column;
            while !line.is_char_boundary(byte_column) {
                byte_column -= 1;
            }
            let position = Position::new(
                line_index as u32,
                line[..byte_column].encode_utf16().count() as u32,
            );
            return vec![diagnostic(
                Range::new(position, position),
                "json-syntax",
                format!("Invalid JSON: {error}"),
            )];
        }
    };
    let Some(root) = value.as_object() else {
        return vec![diagnostic(
            Range::new(Position::new(0, 0), Position::new(0, 0)),
            "root-object",
            "composer.json must contain a JSON object",
        )];
    };
    let mut out = Vec::new();
    if let Some(name) = root.get("name") {
        if !name.as_str().is_some_and(is_package_name) {
            out.push(field_diagnostic(
                &doc.text,
                "name",
                "name must use the vendor/package format",
            ));
        }
    }
    for field in [
        "require",
        "require-dev",
        "conflict",
        "replace",
        "provide",
        "suggest",
    ] {
        if let Some(dependencies) = root.get(field) {
            match dependencies.as_object() {
                Some(dependencies) => {
                    if dependencies
                        .values()
                        .any(|constraint| !constraint.is_string())
                    {
                        out.push(field_diagnostic(
                            &doc.text,
                            field,
                            format!("{field} values must be version strings"),
                        ));
                    }
                }
                None => out.push(field_diagnostic(
                    &doc.text,
                    field,
                    format!("{field} must be an object"),
                )),
            }
        }
    }
    for field in ["autoload", "autoload-dev", "config", "extra", "support"] {
        if root.get(field).is_some_and(|value| !value.is_object()) {
            out.push(field_diagnostic(
                &doc.text,
                field,
                format!("{field} must be an object"),
            ));
        }
    }
    if let Some(stability) = root.get("minimum-stability") {
        if !stability
            .as_str()
            .is_some_and(|value| STABILITIES.contains(&value))
        {
            out.push(field_diagnostic(
                &doc.text,
                "minimum-stability",
                "minimum-stability must be stable, RC, beta, alpha, or dev",
            ));
        }
    }
    if root
        .get("prefer-stable")
        .is_some_and(|value| !value.is_boolean())
    {
        out.push(field_diagnostic(
            &doc.text,
            "prefer-stable",
            "prefer-stable must be true or false",
        ));
    }
    if let Some(scripts) = root.get("scripts") {
        match scripts.as_object() {
            Some(scripts)
                if scripts
                    .iter()
                    .all(|(name, value)| valid_script_entry(name, value)) => {}
            Some(_) => out.push(field_diagnostic(
                &doc.text,
                "scripts",
                "scripts must contain strings or arrays of strings",
            )),
            None => out.push(field_diagnostic(
                &doc.text,
                "scripts",
                "scripts must be an object",
            )),
        }
    }
    out
}

fn valid_script(value: &Value) -> bool {
    value.is_string()
        || value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
}

fn valid_script_entry(name: &str, value: &Value) -> bool {
    if name == "auto-scripts" {
        value
            .as_object()
            .is_some_and(|scripts| scripts.values().all(Value::is_string))
    } else {
        valid_script(value)
    }
}

fn diagnostic(range: Range, code: &str, message: impl Into<String>) -> Diagnostic {
    let mut diagnostic = Diagnostic::new(range, Severity::Error, message);
    diagnostic.code = Some(code.to_owned());
    diagnostic.source = Some("Composer Helper".into());
    diagnostic
}

fn field_diagnostic(text: &str, field: &str, message: impl Into<String>) -> Diagnostic {
    let range = root_member(text, field)
        .map(|member| range_for_bytes(text, member.key_start, member.key_end))
        .unwrap_or_else(|| Range::new(Position::new(0, 0), Position::new(0, 0)));
    diagnostic(range, field, message)
}

fn is_package_name(name: &str) -> bool {
    let mut parts = name.split('/');
    let Some(vendor) = parts.next() else {
        return false;
    };
    let Some(package) = parts.next() else {
        return false;
    };
    parts.next().is_none() && valid_package_part(vendor) && valid_package_part(package)
}

fn valid_package_part(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

#[derive(Clone, Copy)]
struct ObjectSpan {
    open: usize,
    close: usize,
}

#[derive(Clone, Copy)]
struct MemberSpan {
    key_start: usize,
    key_end: usize,
    value_start: usize,
    value_end: usize,
}

fn root_object_span(text: &str) -> Result<ObjectSpan, String> {
    let open = text
        .find('{')
        .ok_or("composer.json root must be an object")?;
    let close =
        matching_delimiter(text.as_bytes(), open).ok_or("composer.json has an unclosed object")?;
    Ok(ObjectSpan { open, close })
}

fn matching_delimiter(bytes: &[u8], open: usize) -> Option<usize> {
    let mut stack = Vec::new();
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = string_end(bytes, i)? + 1,
            b'{' => {
                stack.push(b'}');
                i += 1;
            }
            b'[' => {
                stack.push(b']');
                i += 1;
            }
            b'}' | b']' => {
                if stack.pop()? != bytes[i] {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn root_member(text: &str, key: &str) -> Option<MemberSpan> {
    let root = root_object_span(text).ok()?;
    object_members(text, root)?
        .into_iter()
        .find_map(|(name, member)| (name == key).then_some(member))
}

fn object_members(text: &str, object: ObjectSpan) -> Option<Vec<(String, MemberSpan)>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = object.open + 1;
    while i < object.close {
        skip_whitespace(bytes, &mut i);
        if i >= object.close || bytes[i] == b'}' {
            break;
        }
        if bytes[i] != b'"' {
            return None;
        }
        let key_start = i;
        let key_end = string_end(bytes, i)? + 1;
        let found_key = serde_json::from_str::<String>(&text[key_start..key_end]).ok()?;
        i = key_end;
        skip_whitespace(bytes, &mut i);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        skip_whitespace(bytes, &mut i);
        let value_start = i;
        let value_end = skip_value(bytes, i)?;
        out.push((
            found_key,
            MemberSpan {
                key_start,
                key_end,
                value_start,
                value_end,
            },
        ));
        i = value_end;
        skip_whitespace(bytes, &mut i);
        if bytes.get(i) == Some(&b',') {
            i += 1;
        }
    }
    Some(out)
}

fn skip_value(bytes: &[u8], start: usize) -> Option<usize> {
    match *bytes.get(start)? {
        b'"' => Some(string_end(bytes, start)? + 1),
        b'{' | b'[' => Some(matching_delimiter(bytes, start)? + 1),
        _ => {
            let mut i = start;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']') {
                i += 1;
            }
            Some(i)
        }
    }
}

fn skip_whitespace(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn range_for_bytes(text: &str, start: usize, end: usize) -> Range {
    Range::new(position_at(text, start), position_at(text, end))
}

fn add_dependency(ctx: &Invocation) -> Result<String, Error> {
    let editor = ctx
        .editor()
        .ok_or("open composer.json and focus its editor first")?;
    if !is_composer_file(&editor.path()) {
        return Err("the active file is not composer.json".into());
    }
    let document = editor.document()?;
    let root: Value = serde_json::from_str(&document.text)
        .map_err(|error| format!("composer.json is invalid: {error}"))?;
    if !root.is_object() {
        return Err("composer.json root must be an object".into());
    }
    let query = host::input("Search Packagist", None)?.ok_or(Error::Cancelled)?;
    let query = query.trim();
    if query.is_empty() || query.len() > 200 {
        return Err("enter a package name or search phrase (up to 200 characters)".into());
    }
    let search_url = format!(
        "https://packagist.org/search.json?q={}&per_page=20",
        encode_component(query)
    );
    let search: SearchResponse = fetch_json(&search_url)?;
    let packages: Vec<_> = search
        .results
        .into_iter()
        .filter(|item| is_package_name(&item.name))
        .take(30)
        .collect();
    if packages.is_empty() {
        return Err(format!("Packagist found no packages for {query}").into());
    }
    let choices: Vec<_> = packages
        .iter()
        .map(|item| {
            PickItem::new(&item.name, &item.name).description(&truncate(&item.description, 160))
        })
        .collect();
    let Some(package) = host::pick("Select a Packagist package", &choices)? else {
        return Err(Error::Cancelled);
    };
    let details_url = format!(
        "https://repo.packagist.org/p2/{}.json",
        encode_package_path(&package)
    );
    let details: PackageResponse = fetch_json(&details_url)?;
    let versions = details
        .packages
        .get(&package)
        .ok_or_else(|| Error::NotFound(format!("Packagist package {package}")))?;
    let stable: Vec<_> = versions
        .iter()
        .filter(|item| is_stable_version(&item.version))
        .take(25)
        .collect();
    let versions = if stable.is_empty() {
        versions.iter().take(25).collect()
    } else {
        stable
    };
    if versions.is_empty() {
        return Err(format!("Packagist has no versions for {package}").into());
    }
    let choices: Vec<_> = versions
        .iter()
        .map(|item| {
            PickItem::new(&item.version, &item.version)
                .description(&truncate(&item.description, 120))
        })
        .collect();
    let Some(version) = host::pick("Select a version", &choices)? else {
        return Err(Error::Cancelled);
    };
    let default_constraint = if version.starts_with("dev-") {
        version.clone()
    } else {
        format!("^{}", version.trim_start_matches('v'))
    };
    let constraint = host::input("Composer version constraint", Some(&default_constraint))?
        .ok_or(Error::Cancelled)?;
    let constraint = constraint.trim();
    if constraint.is_empty() || constraint.len() > 256 || constraint.chars().any(char::is_control) {
        return Err("enter a valid, single-line Composer version constraint".into());
    }
    let section = host::pick(
        "Add dependency to",
        &[
            PickItem::new("require", "require"),
            PickItem::new("require-dev", "require-dev"),
        ],
    )?
    .ok_or(Error::Cancelled)?;
    let edit =
        dependency_edit(&document.text, &package, constraint, &section).map_err(Error::Failed)?;
    editor.apply_edits(document.version, &[edit])?;
    Ok(format!("Added {package} {constraint} to {section}."))
}

#[derive(Deserialize)]
struct SearchResponse {
    #[serde(default)]
    results: Vec<SearchResult>,
}

#[derive(Deserialize)]
struct SearchResult {
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct PackageResponse {
    #[serde(default)]
    packages: std::collections::HashMap<String, Vec<PackageVersion>>,
}

#[derive(Deserialize)]
struct PackageVersion {
    version: String,
    #[serde(default)]
    description: String,
}

fn fetch_json<T: for<'de> Deserialize<'de>>(url: &str) -> Result<T, Error> {
    let mut request = HttpRequest::get(url).header("User-Agent", PACKAGIST_AGENT);
    request.timeout_ms = Some(10_000);
    request
        .headers
        .push(("Accept".into(), "application/json".into()));
    let response: HttpResponse = metadata::fetch_with_identity_retry(request, 15_000)?;
    if !(200..300).contains(&response.status) {
        return Err(format!("Packagist returned HTTP {}", response.status).into());
    }
    if response.body.len() > 2 * 1024 * 1024 {
        return Err("Packagist response is unexpectedly large".into());
    }
    serde_json::from_slice(&response.body)
        .map_err(|error| format!("invalid Packagist response: {error}").into())
}

fn match_security_advisory(
    package_name: &str,
    installed_version: &str,
    advisory: SecurityAdvisory,
) -> Option<MatchedSecurityAdvisory> {
    if !advisory.package_name.is_empty() && advisory.package_name != package_name {
        return None;
    }
    // shortcut: installed prerelease versions stay unverified until prerelease ordering is available.
    let match_result =
        if advisory.affected_versions.trim().is_empty() || installed_version.contains('-') {
            None
        } else {
            ParsedVersion::parse(installed_version)
                .and_then(|version| composer_constraint_match(&advisory.affected_versions, version))
        };
    match match_result {
        Some(false) => None,
        Some(true) => Some(MatchedSecurityAdvisory {
            advisory,
            version_verified: true,
        }),
        None => Some(MatchedSecurityAdvisory {
            advisory,
            version_verified: false,
        }),
    }
}

fn encode_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encode_package_path(package: &str) -> String {
    package
        .split('/')
        .map(encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn is_stable_version(version: &str) -> bool {
    let version = version.to_ascii_lowercase();
    !["dev", "alpha", "beta", "rc", "snapshot"]
        .iter()
        .any(|marker| version.contains(marker))
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let result: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{result}…")
    } else {
        result
    }
}

fn dependency_edit(
    text: &str,
    package: &str,
    constraint: &str,
    section: &str,
) -> Result<TextEdit, String> {
    if !is_package_name(package) || !matches!(section, "require" | "require-dev") {
        return Err("invalid dependency or Composer section".into());
    }
    let root: Value =
        serde_json::from_str(text).map_err(|error| format!("composer.json is invalid: {error}"))?;
    let root_value = root
        .as_object()
        .ok_or("composer.json root must be an object")?;
    let root_span = root_object_span(text)?;
    let root_members =
        object_members(text, root_span).ok_or("composer.json has invalid object members")?;
    for name in ["require", "require-dev"] {
        let sections: Vec<_> = root_members
            .iter()
            .filter(|(member_name, _)| member_name == name)
            .collect();
        if sections.len() > 1 {
            return Err(format!("composer.json contains duplicate {name} fields"));
        }
        if let Some((_, member)) = sections.first() {
            if text.as_bytes()[member.value_start] == b'{' {
                let object = ObjectSpan {
                    open: member.value_start,
                    close: member.value_end - 1,
                };
                let dependencies = object_members(text, object)
                    .ok_or_else(|| format!("{name} contains invalid object members"))?;
                let mut seen = std::collections::HashSet::new();
                for (dependency, _) in &dependencies {
                    if !seen.insert(dependency.clone()) {
                        return Err(format!("{name} contains duplicate {dependency} entries"));
                    }
                }
                if seen.contains(package) {
                    return Err(format!(
                        "{package} already exists in {name}; edit its constraint directly"
                    ));
                }
            }
        }
    }
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let indent_unit = indent_unit(text);
    let package_key = serde_json::to_string(package).map_err(|error| error.to_string())?;
    let version_value = serde_json::to_string(constraint).map_err(|error| error.to_string())?;
    let property = format!("{package_key}: {version_value}");
    let (span, container_indent, property) = if let Some((_, member)) = root_members
        .iter()
        .find(|(member_name, _)| member_name == section)
    {
        if !root_value.get(section).is_some_and(Value::is_object)
            || text.as_bytes()[member.value_start] != b'{'
        {
            return Err(format!(
                "{section} must be an object before adding a package"
            ));
        }
        let span = ObjectSpan {
            open: member.value_start,
            close: member.value_end - 1,
        };
        let indent = line_indent(text, member.key_start);
        (span, indent, property)
    } else {
        let root_indent = line_indent(text, root_span.open);
        let child_indent = format!("{root_indent}{indent_unit}");
        let package_indent = format!("{child_indent}{indent_unit}");
        let object_value =
            format!("{{{newline}{package_indent}{property}{newline}{child_indent}}}");
        (
            root_span,
            root_indent,
            format!(
                "{}: {object_value}",
                serde_json::to_string(section).map_err(|error| error.to_string())?
            ),
        )
    };
    let bytes = text.as_bytes();
    let last_content = (span.open + 1..span.close)
        .rev()
        .find(|index| !bytes[*index].is_ascii_whitespace());
    let (start, content) = match last_content {
        Some(last) => (
            last + 1,
            format!(
                ",{newline}{container_indent}{indent_unit}{property}{newline}{container_indent}"
            ),
        ),
        None => (
            span.open + 1,
            format!(
                "{newline}{container_indent}{indent_unit}{property}{newline}{container_indent}"
            ),
        ),
    };
    Ok(TextEdit {
        range: range_for_bytes(text, start, span.close),
        text: content,
    })
}

fn doc_uses_public_catalog(
    path: &str,
    text: &str,
    snapshots: &HashMap<String, ComposerSnapshot>,
) -> bool {
    if let Ok(root) = serde_json::from_str::<Value>(text) {
        return uses_public_catalog(&root);
    }
    if let Some(snapshot) = snapshots.get(path) {
        return snapshot.uses_public_catalog();
    }
    text.contains("\"repositories\"")
}

fn latest_stable_version(versions: &[String]) -> Option<&str> {
    versions
        .iter()
        .filter(|version| is_stable_version(version))
        .filter_map(|version| Some((ParsedVersion::parse(version)?, version.as_str())))
        .max_by_key(|(parsed, _)| *parsed)
        .map(|(_, raw)| raw)
}

fn build_version_completions(versions: &[String], prefix: &str, replace: Range) -> CompletionList {
    const MAX_VERSION_COMPLETIONS: usize = 80;

    let (operator, raw_needle) = split_constraint_prefix(prefix);
    let keep_v = raw_needle.starts_with(['v', 'V']);
    let needle = clean_version_label(raw_needle).to_ascii_lowercase();

    let mut parsed: Vec<(ParsedVersion, bool, &str)> = versions
        .iter()
        .filter_map(|version| {
            let p = ParsedVersion::parse(version)?;
            Some((p, is_stable_version(version), version.as_str()))
        })
        .collect();
    parsed.sort_by(|left, right| right.0.cmp(&left.0));

    let mut items = Vec::new();
    let mut seen = BTreeSet::new();

    if operator.is_empty()
        && let Some(branch) = wildcard_branch(&needle)
    {
        let label = format!("{branch}.*");
        seen.insert(label.clone());
        let mut item = CompletionItem::new(&label, CompletionKind::Value);
        item.detail = Some("wildcard constraint".into());
        item.filter_text = tail_after_last_separator(&label, prefix);
        item.replace = Some(replace);
        item.sort_text = Some("0000".into());
        items.push(item);
    } else if operator.is_empty()
        && needle.is_empty()
        && let Some(latest) = parsed
            .iter()
            .find(|(_, stable, _)| *stable)
            .map(|(_, _, raw)| *raw)
    {
        let clean = clean_version_label(latest);
        let label = format!("^{clean}");
        seen.insert(label.clone());
        let mut item = CompletionItem::new(&label, CompletionKind::Value);
        item.detail = Some("latest stable constraint".into());
        item.replace = Some(replace);
        item.sort_text = Some("0000".into());
        items.push(item);
    }

    let prefix_only = !operator.is_empty() || needle.contains('.');
    let mut total_matching = 0usize;
    for (_, stable, original) in parsed {
        let display = if keep_v {
            original.to_owned()
        } else {
            clean_version_label(original).to_owned()
        };
        let display_lower = display.to_ascii_lowercase();
        if !needle.is_empty()
            && if prefix_only {
                !display_lower.starts_with(&needle)
            } else {
                !display_lower.contains(&needle)
            }
        {
            continue;
        }
        let label = format!("{operator}{display}");
        if !seen.insert(label.clone()) {
            continue;
        }
        total_matching += 1;
        if items.len() >= MAX_VERSION_COMPLETIONS {
            continue;
        }
        let mut item = CompletionItem::new(&label, CompletionKind::Value);
        item.filter_text = tail_after_last_separator(&label, prefix);
        item.replace = Some(replace);
        item.sort_text = Some(format!("{:04}", items.len()));
        if !stable {
            item.detail = Some("prerelease".into());
        } else if total_matching == 1 {
            item.detail = Some("latest stable".into());
        }
        items.push(item);
    }

    let incomplete = total_matching > items.len() || needle.len() < 2;
    CompletionList { items, incomplete }
}

fn tail_after_last_separator(full: &str, typed_prefix: &str) -> Option<String> {
    let sep_end = typed_prefix
        .char_indices()
        .rfind(|(_, ch)| !(ch.is_alphanumeric() || *ch == '_' || *ch == '$'))
        .map(|(idx, ch)| idx + ch.len_utf8())?;
    let head = typed_prefix.get(..sep_end)?;
    if full
        .get(..head.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(head))
    {
        Some(full[head.len()..].to_owned())
    } else {
        None
    }
}

fn split_constraint_prefix(prefix: &str) -> (&str, &str) {
    let trimmed = prefix.trim_start();
    for op in [">=", "<=", "!=", "^", "~", ">", "<", "="] {
        if let Some(rest) = trimmed.strip_prefix(op) {
            return (op, rest.trim_start());
        }
    }
    ("", trimmed)
}

fn wildcard_branch(needle: &str) -> Option<&str> {
    if needle.is_empty() {
        return None;
    }
    let stripped = needle.trim_end_matches('.');
    if stripped.is_empty() {
        return None;
    }
    let mut parts = stripped.split('.');
    let valid = parts.clone().count() <= 2
        && parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    valid.then_some(stripped)
}

fn clean_version_label(version: &str) -> &str {
    version.strip_prefix(['v', 'V']).unwrap_or(version)
}

fn next_safe_constraint(current: &str, safe_version: &str) -> String {
    let current = current.trim();
    let clean = clean_version_label(safe_version);
    if current.starts_with('~') {
        format!("~{clean}")
    } else if current.starts_with('^')
        || current.contains('*')
        || current.contains('>')
        || current.contains('<')
        || current.contains('|')
        || current.contains(' ')
    {
        format!("^{clean}")
    } else if current.starts_with(['v', 'V']) && !safe_version.starts_with(['v', 'V']) {
        format!("v{clean}")
    } else {
        clean.to_owned()
    }
}

fn security_hover_details(
    name: &str,
    security: Option<&CachedSecurityProject>,
    safe_version: Option<&str>,
) -> Option<String> {
    let security = security?;
    let package = security.packages.get(name)?;
    let mut markdown = String::new();
    if package.stale {
        markdown.push_str("**Showing the last available Packagist data.**\n\n");
    }
    if !package.known {
        markdown.push_str("Packagist has no security advisory data for this package.");
        return Some(markdown);
    }
    if package.advisories.is_empty() {
        markdown.push_str(&format!(
            "No known Packagist security advisories affect locked version `{}`.",
            escape_markdown_code(&package.version)
        ));
        return Some(markdown);
    }

    let count = package.advisories.len();
    let confirmed = package
        .advisories
        .iter()
        .any(|advisory| advisory.version_verified);
    let heading = match (confirmed, count) {
        (true, 1) => "1 vulnerability found in dependency:".to_owned(),
        (true, total) => format!("{total} vulnerabilities found in dependency:"),
        (false, 1) => "1 advisory may affect dependency:".to_owned(),
        (false, total) => format!("{total} advisories may affect dependency:"),
    };
    markdown.push_str(&format!("**{heading}**\n\n"));

    let mut advisories: Vec<_> = package.advisories.iter().collect();
    advisories.sort_by(|left, right| {
        let left_score = advisory_numeric_score(&left.advisory);
        let right_score = advisory_numeric_score(&right.advisory);
        right_score
            .partial_cmp(&left_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| right.version_verified.cmp(&left.version_verified))
            .then_with(|| left.advisory.advisory_id.cmp(&right.advisory.advisory_id))
    });

    markdown.push_str("| Advisory | Score | Details |\n| :--- | ---: | :--- |\n");
    for matched in advisories.iter().take(6) {
        let advisory = &matched.advisory;
        let valid_cve_id = advisory.cve.as_deref().filter(|cve| valid_cve(cve));
        let identifier = valid_cve_id.unwrap_or(&advisory.advisory_id);
        let id_cell = if let Some(cve) = valid_cve_id {
            format!(
                "[{}](<https://www.cve.org/CVERecord?id={}>)",
                escape_markdown_text(cve),
                encode_component(cve)
            )
        } else if let Some(link) = advisory.link.as_deref().filter(|link| safe_https_url(link)) {
            format!("[{}](<{link}>)", escape_markdown_text(identifier))
        } else {
            escape_markdown_text(identifier)
        };
        let score_cell = advisory_severity(advisory)
            .map(|sev| format!("**{}**", escape_markdown_text(&sev.to_uppercase())))
            .unwrap_or_else(|| "—".into());
        let summary = advisory_hover_summary(advisory, identifier);
        markdown.push_str(&format!(
            "| {id_cell} | {score_cell} | {} |\n",
            escape_markdown_text(&summary)
        ));
    }
    if advisories.len() > 6 {
        markdown.push_str(&format!(
            "\n*+{} more advisories in Composer Security view.*\n",
            advisories.len() - 6
        ));
    }

    let mut meta_parts = Vec::new();
    if let Some(first) = advisories.first() {
        let adv = &first.advisory;
        if let Some(link) = adv.link.as_deref().filter(|link| safe_https_url(link)) {
            meta_parts.push(format!("[Advisory details](<{link}>)"));
        }
        if !adv.affected_versions.is_empty() && advisories.len() <= 2 {
            meta_parts.push(format!(
                "Affected: `{}`",
                escape_markdown_code(&adv.affected_versions)
            ));
        }
    }
    if let Some(safe) = safe_version {
        meta_parts.push(format!("Safe version: `{}`", escape_markdown_code(safe)));
    }
    if !meta_parts.is_empty() {
        markdown.push('\n');
        markdown.push_str(&meta_parts.join(" · "));
        markdown.push('\n');
    }

    markdown.push_str(&format!(
        "\nResults powered by [Packagist](<https://packagist.org/packages/{}>)",
        encode_package_path(name)
    ));
    Some(markdown)
}

fn advisory_numeric_score(advisory: &SecurityAdvisory) -> f64 {
    let Some(raw) = advisory_severity(advisory) else {
        return -1.0;
    };
    if let Ok(score) = raw.trim().parse::<f64>() {
        return score;
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => 9.5,
        "high" => 7.5,
        "medium" | "moderate" => 5.0,
        "low" => 2.5,
        _ => -1.0,
    }
}

fn advisory_hover_summary(advisory: &SecurityAdvisory, identifier: &str) -> String {
    let mut text = one_line(&advisory.title);
    for prefix in [identifier, advisory.advisory_id.as_str()] {
        if prefix.is_empty() {
            continue;
        }
        if let Some(rest) = text.strip_prefix(prefix) {
            let trimmed = rest.trim_start_matches([':', '-', ' ']);
            if !trimmed.is_empty() {
                text = trimmed.to_owned();
            }
        }
    }
    if text.is_empty()
        && let Some(details) = advisory.details.as_deref()
    {
        text = one_line(details);
    }
    if text.is_empty() {
        "Security advisory".into()
    } else {
        truncate(&text, 68)
    }
}

fn advisory_severity(advisory: &SecurityAdvisory) -> Option<String> {
    let severity = advisory
        .severity
        .as_ref()
        .filter(|value| !value.is_null())?;
    let value = severity
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| severity.to_string());
    (!value.is_empty()).then_some(value)
}

fn extra_project_diagnostics(
    doc: &EditorDocument,
    snapshot: &ComposerSnapshot,
    metadata: &metadata::MetadataCache,
) -> Vec<Diagnostic> {
    let Ok(root) = serde_json::from_str::<Value>(&doc.text) else {
        return Vec::new();
    };
    let locked = snapshot.locked.as_ref().ok();
    let mut diagnostics = Vec::new();
    for (name, member) in dependency_members(&doc.text, &root) {
        if let Some(replacement) = metadata.abandoned_info(&name) {
            let message = match replacement {
                Some(rep) => {
                    format!("Package {name} is abandoned on Packagist. Use {rep} instead.")
                }
                None => format!(
                    "Package {name} is abandoned on Packagist with no suggested replacement."
                ),
            };
            let mut diag = Diagnostic::new(
                range_for_bytes(&doc.text, member.key_start, member.key_end),
                Severity::Warning,
                message,
            );
            diag.code = Some("abandoned-package".into());
            diag.source = Some("Packagist".into());
            diagnostics.push(diag);
        }
        if let Some(locked_pkg) = locked.and_then(|map| map.get(&name))
            && let Some(constraint) = dependency_constraint(&root, &name)
            && let Some(locked_ver) = ParsedVersion::parse(&locked_pkg.version)
            && composer_constraint_match(constraint, locked_ver) == Some(false)
        {
            let mut diag = Diagnostic::new(
                range_for_bytes(&doc.text, member.value_start, member.value_end),
                Severity::Warning,
                format!(
                    "Locked version {} does not match constraint {constraint} — run Composer Update",
                    one_line(&locked_pkg.version)
                ),
            );
            diag.code = Some("lock-out-of-sync".into());
            diag.source = Some("Composer Helper".into());
            diagnostics.push(diag);
        }
    }
    diagnostics
}

fn security_diagnostics(doc: &EditorDocument, security: &CachedSecurityProject) -> Vec<Diagnostic> {
    let Ok(root) = serde_json::from_str::<Value>(&doc.text) else {
        return Vec::new();
    };
    let direct = dependency_members(&doc.text, &root)
        .into_iter()
        .collect::<HashMap<_, _>>();
    let mut diagnostics = Vec::new();
    if let Some(error) = &security.error {
        let range = root_member(&doc.text, "require")
            .map(|member| range_for_bytes(&doc.text, member.key_start, member.key_end))
            .unwrap_or_else(|| Range::new(Position::new(0, 0), Position::new(0, 0)));
        let mut diagnostic = Diagnostic::new(
            range,
            Severity::Warning,
            format!(
                "Could not verify Packagist security advisories: {}",
                truncate(error, 240)
            ),
        );
        diagnostic.code = Some("security-check-failed".into());
        diagnostic.source = Some("Composer Helper".into());
        diagnostics.push(diagnostic);
    }

    let mut packages = security.packages.iter().collect::<Vec<_>>();
    packages.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (name, package) in packages {
        if package.advisories.is_empty() {
            continue;
        }
        let (range, transitive) = if let Some(member) = direct.get(name) {
            (
                range_for_bytes(&doc.text, member.value_start, member.value_end),
                false,
            )
        } else {
            let section = if package.development {
                "require-dev"
            } else {
                "require"
            };
            let range = root_member(&doc.text, section)
                .map(|member| range_for_bytes(&doc.text, member.key_start, member.key_end))
                .unwrap_or_else(|| Range::new(Position::new(0, 0), Position::new(0, 0)));
            (range, true)
        };
        let message = security_diagnostic_message(name, package, transitive);
        let mut diagnostic = Diagnostic::new(range, Severity::Warning, message);
        diagnostic.code = Some("security-advisory".into());
        diagnostic.source = Some("Packagist Security".into());
        diagnostics.push(diagnostic);
    }
    diagnostics
}

fn security_diagnostic_message(
    name: &str,
    package: &CachedSecurityPackage,
    transitive: bool,
) -> String {
    let confirmed = package
        .advisories
        .iter()
        .any(|advisory| advisory.version_verified);
    let possible = !confirmed
        && package
            .advisories
            .iter()
            .any(|advisory| !advisory.version_verified);
    let count = package.advisories.len();
    let ids = package
        .advisories
        .iter()
        .take(3)
        .map(|matched| {
            matched
                .advisory
                .cve
                .as_deref()
                .filter(|cve| valid_cve(cve))
                .unwrap_or(&matched.advisory.advisory_id)
        })
        .collect::<Vec<_>>()
        .join(", ");
    let extra = if count > 3 {
        format!(", +{} more", count - 3)
    } else {
        String::new()
    };
    let version = one_line(&package.version);
    if transitive {
        let kind = if possible {
            "Transitive package may be affected"
        } else {
            "Vulnerable transitive package"
        };
        return format!("{kind}: {name}@{version} ({ids}{extra})");
    }
    let headline = match (possible, count) {
        (true, 1) => "1 advisory may affect",
        (true, _) => "{count} advisories may affect",
        (false, 1) => "1 vulnerability found in",
        (false, _) => "{count} vulnerabilities found in",
    };
    let headline = headline.replace("{count}", &count.to_string());
    format!("{headline} {name}@{version} ({ids}{extra})")
}

fn security_package_detail(name: &str, package: &CachedSecurityPackage) -> String {
    let mut text = format!("Dependency: {name}@{}", package.version);
    for matched in &package.advisories {
        let advisory = &matched.advisory;
        let id = advisory
            .cve
            .as_deref()
            .filter(|cve| valid_cve(cve))
            .unwrap_or(&advisory.advisory_id);
        text.push_str(&format!("\n\n{id}"));
        if let Some(severity) = advisory_severity(advisory) {
            text.push_str(&format!(" · CVSS {severity}"));
        }
        if !advisory.title.is_empty() {
            text.push_str(&format!("\n{}", one_line(&advisory.title)));
        }
        if let Some(details) = &advisory.details
            && details != &one_line(&advisory.title)
        {
            text.push_str(&format!("\n{details}"));
        }
        text.push_str(&format!(
            "\nAffected versions: {}",
            advisory.affected_versions
        ));
        if !matched.version_verified {
            text.push_str("\nLocked version could not be checked automatically.");
        }
        if let Some(reported_at) = &advisory.reported_at {
            text.push_str(&format!("\nReported: {}", one_line(reported_at)));
        }
        if let Some(link) = advisory.link.as_deref().filter(|link| safe_https_url(link)) {
            text.push_str(&format!("\nAdvisory: {link}"));
        }
        if let Some(cve) = advisory.cve.as_deref().filter(|cve| valid_cve(cve)) {
            text.push_str(&format!(
                "\nCVE record: https://www.cve.org/CVERecord?id={cve}"
            ));
        }
    }
    text
}

fn unaffected_candidate_version(
    versions: &[String],
    package: &CachedSecurityPackage,
    constraint: Option<&str>,
    advisories: &[SecurityAdvisory],
) -> Option<String> {
    let current = ParsedVersion::parse(&package.version)?;
    versions
        .iter()
        .filter(|candidate| is_stable_version(candidate))
        .filter_map(|candidate| {
            let version = ParsedVersion::parse(candidate)?;
            (version > current
                && constraint.is_none_or(|constraint| {
                    composer_constraint_match(constraint, version) == Some(true)
                }))
            .then_some((version, candidate))
        })
        .filter(|(_, candidate)| security::candidate_is_unaffected(candidate, advisories))
        .min_by_key(|(version, _)| *version)
        .map(|(_, version)| version.clone())
}

fn escape_markdown_text(text: &str) -> String {
    let mut escaped = String::new();
    for ch in text.chars() {
        if ch.is_control() {
            escaped.push(' ');
        } else {
            if "\\`*_{}[]()#+-.!|>".contains(ch) {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
    }
    escaped
}

fn escape_markdown_code(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if ch == '`' || ch.is_control() {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn valid_cve(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.split('-');
    parts
        .next()
        .is_some_and(|year| year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none()
}

fn safe_https_url(value: &str) -> bool {
    value.starts_with("https://")
        && value.len() <= 2048
        && value
            .bytes()
            .all(|byte| byte > b' ' && !matches!(byte, b'<' | b'>' | b'`' | b'\\' | b'(' | b')'))
}

fn line_indent(text: &str, byte_offset: usize) -> String {
    let start = text[..byte_offset].rfind('\n').map_or(0, |index| index + 1);
    text[start..byte_offset]
        .chars()
        .take_while(|ch| matches!(ch, ' ' | '\t'))
        .collect()
}

fn indent_unit(text: &str) -> String {
    if text.lines().any(|line| line.starts_with('\t')) {
        "\t".into()
    } else if text
        .lines()
        .any(|line| line.starts_with("  ") && !line.starts_with("    "))
    {
        "  ".into()
    } else {
        "    ".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::mock::MockHost;
    use openidea_plugin::views::Body;

    fn doc(path: &str, text: &str) -> EditorDocument {
        EditorDocument {
            path: path.into(),
            language: "json".into(),
            version: 1,
            text: text.into(),
        }
    }

    #[test]
    fn completes_composer_keys_and_known_values_only_in_composer_json() {
        let mut plugin = ComposerHelper::default();
        let text = "{\n  \"name\": \"acme/app\",\n  \"minimum-stability\": \"sta\"\n}";
        let cursor = text.find("sta\"").unwrap() + 3;
        let at = position_at(text, cursor);
        let list = plugin.completion_list(
            &Document {
                path: "/project/composer.json".into(),
                language: "json".into(),
                version: 1,
                text: text.into(),
            },
            at,
            None,
        );
        assert_eq!(
            list.items
                .iter()
                .map(|item| item.label.as_str())
                .collect::<Vec<_>>(),
            ["stable"]
        );
        let other = plugin.completion_list(
            &Document {
                path: "/project/package.json".into(),
                language: "json".into(),
                version: 1,
                text: text.into(),
            },
            at,
            None,
        );
        assert!(other.items.is_empty());
    }

    #[test]
    fn offers_top_level_completions_after_an_open_object() {
        let mut plugin = ComposerHelper::default();
        let text = "{\n  \"name\": \"acme/app\",\n  \n}";
        let at = position_at(text, text.find("\n}").unwrap());
        let list = plugin.completion_list(
            &Document {
                path: "/project/composer.json".into(),
                language: "json".into(),
                version: 1,
                text: text.into(),
            },
            at,
            None,
        );
        assert!(list.items.iter().any(|item| item.label == "require"));
    }

    #[test]
    fn displays_installed_and_locked_versions_after_the_comma() {
        let host = MockHost::install().with_capabilities(&["editor.read", "project.read"]);
        let path = "/project/composer.json";
        let source = r#"{"require":{"vendor/first":"^1.0","vendor/second":"^2.0"},"config":{"vendor-dir":"deps"}}"#;
        host.add_file(path, source);
        host.add_file("/project/composer.lock", r#"{"packages":[{"name":"vendor/first","version":"1.4.1"},{"name":"vendor/second","version":"2.3.0"}]}"#);
        host.add_file("/project/deps/composer/installed.json", r#"{"packages":[{"name":"vendor/first","version":"1.4.0","install-path":"../vendor/first"}]}"#);
        let mut plugin = ComposerHelper::default();
        plugin.load_snapshot(path).unwrap();
        let hints = version_decorations(
            &doc(path, source),
            &plugin.snapshots[path],
            &mut plugin.metadata,
        );
        let first_end = source.find("\"^1.0\",").unwrap() + "\"^1.0\",".len();
        let last_end = source.find("\"^2.0\"").unwrap() + "\"^2.0\"".len();
        assert_eq!(hints[0].range.start, position_at(source, first_end));
        assert_eq!(hints[0].after.as_deref(), Some("1.4.0"));
        assert_eq!(hints[1].range.start, position_at(source, last_end));
        assert_eq!(hints[1].after.as_deref(), Some("2.3.0 (locked)"));
    }

    #[test]
    fn package_hover_links_only_when_verified_in_packagist() {
        let source = r#"{"require":{"vendor/library":"^1.0"}}"#;
        let doc = doc("/project/composer.json", source);
        let at = position_at(source, source.find("vendor/library").unwrap() + 5);
        let found = package_hover(&doc, at, true, None).unwrap();
        assert_eq!(
            found.markdown,
            "[`vendor/library` on packagist.org](https://packagist.org/packages/vendor/library)"
        );
        assert_eq!(
            found.range,
            Some(range_for_bytes(
                source,
                source.find(r#""vendor/library""#).unwrap(),
                source.find(r#""^1.0""#).unwrap() + r#""^1.0""#.len()
            ))
        );
        let missing = package_hover(&doc, at, false, None).unwrap();
        assert_eq!(missing.markdown, "`vendor/library`");
    }

    #[test]
    fn mirrored_public_packages_get_links_updates_and_advisories() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "net:packagist.org",
            "net:repo.packagist.org",
        ]);
        let path = "/project/composer.json";
        let source = r#"{"repositories":[{"type":"composer","url":"https://mirror.invalid"},{"packagist.org":false}],"require":{"vendor/public":"^1","private/library":"^1"}}"#;
        host.add_file(path, source);
        host.add_file("/project/composer.lock", r#"{"packages":[{"name":"vendor/public","version":"1.0.0"},{"name":"private/library","version":"1.0.0"},{"name":"vendor/transitive","version":"1.0.0"}]}"#);
        host.on_fetch(|request| {
            let body = if request.url == "https://packagist.org/packages/list.json" {
                assert!(request.body.is_none());
                br#"{"packageNames":["vendor/transitive","vendor/public"]}"#.to_vec()
            } else if request.url.contains("security-advisories") {
                let form = std::str::from_utf8(request.body.as_deref().unwrap()).unwrap();
                assert_eq!(form, "packages%5B%5D=vendor%2Fpublic&packages%5B%5D=vendor%2Ftransitive");
                br#"{"advisories":{"vendor/public":[{"advisoryId":"PKSA-test","packageName":"vendor/public","cve":"CVE-2024-1234","affectedVersions":"<1.1.0"}],"vendor/transitive":[]}}"#.to_vec()
            } else {
                assert!(request.url.ends_with("/vendor/public.json"));
                br#"{"packages":{"vendor/public":[{"version":"1.1.0"}]}}"#.to_vec()
            };
            Ok(HttpResponse { status: 200, headers: vec![], body })
        });
        let mut plugin = ComposerHelper::default();
        plugin.refresh_project(path);
        let checked = &plugin.security_projects[path];
        assert!(checked.packages["vendor/public"].advisories[0].version_verified);
        assert!(checked.packages["vendor/transitive"].known);
        assert_eq!(checked.skipped, 1);
        let document = doc(path, source);
        let public_at = position_at(source, source.find("vendor/public").unwrap());
        let private_at = position_at(source, source.find("private/library").unwrap());
        assert!(
            plugin
                .hover(&document, public_at)
                .unwrap()
                .markdown
                .contains("on packagist.org](https://packagist.org/packages/vendor/public)")
        );
        assert_eq!(
            plugin.hover(&document, private_at).unwrap().markdown,
            "`private/library`"
        );
        assert_eq!(
            plugin.gutter_actions(&document)[0].tooltip,
            "Update vendor/public to 1.1.0"
        );
        plugin.refresh_project(path);
        assert_eq!(host.requests().len(), 3);
    }

    #[test]
    fn failed_package_catalog_keeps_explicit_overrides_and_reports_incomplete_coverage() {
        let host = MockHost::install().with_capabilities(&["project.read", "net:packagist.org"]);
        let path = "/project/composer.json";
        host.add_file(path, r#"{"repositories":[{"packagist.org":false}]}"#);
        host.add_file("/project/composer.lock", r#"{"packages":[{"name":"vendor/public","version":"1.0.0"},{"name":"private/library","version":"1.0.0"}]}"#);
        host.set_setting("packagistPublicPackages", r#""vendor/public""#);
        host.on_fetch(|request| {
            if request.url == "https://packagist.org/packages/list.json" {
                return Err(Error::Failed("timed out".into()));
            }
            let form = std::str::from_utf8(request.body.as_deref().unwrap()).unwrap();
            assert_eq!(form, "packages%5B%5D=vendor%2Fpublic");
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: br#"{"advisories":{"vendor/public":[]}}"#.to_vec(),
            })
        });
        let mut plugin = ComposerHelper::default();
        plugin.refresh_project(path);
        let checked = &plugin.security_projects[path];
        assert!(checked.packages["vendor/public"].known);
        assert_eq!(checked.unavailable, 1);
        assert_eq!(checked.skipped, 0);
        assert!(
            checked
                .error
                .as_deref()
                .unwrap()
                .contains("Packagist package list")
        );
    }

    #[test]
    fn matches_security_ranges_and_marks_unsupported_versions_unverified() {
        let advisory: SecurityAdvisory = serde_json::from_str(
            r#"{"advisoryId":"PKSA-1234-abcd","packageName":"vendor/library","cve":"CVE-2024-1234","affectedVersions":">=1.0.0,<2.0.0"}"#,
        )
        .unwrap();

        assert!(
            match_security_advisory("vendor/library", "1.4.0", advisory.clone())
                .unwrap()
                .version_verified
        );
        assert!(match_security_advisory("vendor/library", "2.0.0", advisory.clone()).is_none());
        assert!(
            !match_security_advisory("vendor/library", "1.4.0-beta", advisory)
                .unwrap()
                .version_verified
        );

        let ranges: SecurityAdvisory = serde_json::from_str(
            r#"{"packageName":"vendor/library","affectedVersions":">=7.2.0,<7.3.0|>=7.3.0,<7.4.0|>=7.4.0,<7.4.23|>=8.0.0,<8.1.0"}"#,
        )
        .unwrap();
        assert!(
            match_security_advisory("vendor/library", "7.4.22", ranges.clone())
                .unwrap()
                .version_verified
        );
        assert!(match_security_advisory("vendor/library", "7.4.23", ranges).is_none());

        let guzzle: SecurityAdvisory = serde_json::from_str(
            r#"{"packageName":"guzzlehttp/guzzle","cve":"CVE-2016-5385","affectedVersions":">=6,<6.2.1|>=4.0.0-rc2,<4.2.4|>=5,<5.3.1"}"#,
        )
        .unwrap();
        assert!(match_security_advisory("guzzlehttp/guzzle", "8.5.5", guzzle.clone()).is_none());
        assert!(
            match_security_advisory("guzzlehttp/guzzle", "6.2.0", guzzle.clone())
                .unwrap()
                .version_verified
        );
        assert!(
            match_security_advisory("guzzlehttp/guzzle", "4.2.3", guzzle)
                .unwrap()
                .version_verified
        );
    }

    #[test]
    fn security_hover_shows_cve_severity_range_and_advisory_link() {
        let advisory: SecurityAdvisory = serde_json::from_str(
            r#"{"advisoryId":"PKSA-1234-abcd","packageName":"vendor/library","title":"Example vulnerability","link":"https://example.org/advisory","cve":"CVE-2024-1234","affectedVersions":">=1.0.0,<2.0.0","severity":7.5}"#,
        )
        .unwrap();
        let security = CachedSecurityProject {
            packages: HashMap::from([(
                "vendor/library".into(),
                CachedSecurityPackage {
                    version: "1.4.0".into(),
                    development: false,
                    known: true,
                    stale: false,
                    advisories: vec![MatchedSecurityAdvisory {
                        advisory,
                        version_verified: true,
                    }],
                },
            )]),
            ..Default::default()
        };

        let markdown =
            security_hover_details("vendor/library", Some(&security), Some("2.0.0")).unwrap();
        assert!(markdown.contains("1 vulnerability found in dependency:"));
        assert!(
            markdown
                .contains(r"[CVE\-2024\-1234](<https://www.cve.org/CVERecord?id=CVE-2024-1234>)")
        );
        assert!(markdown.contains("7\\.5"));
        assert!(markdown.contains("Affected: `>=1.0.0,<2.0.0`"));
        assert!(markdown.contains("Safe version: `2.0.0`"));
        assert!(markdown.contains("[Advisory details](<https://example.org/advisory>)"));
        assert!(markdown.contains("Results powered by [Packagist]"));

        let source = r#"{"require":{"vendor/library":"^1.0"}}"#;
        let hover_doc = doc("/project/composer.json", source);
        let on_version = position_at(source, source.find("^1.0").unwrap() + 1);
        let version_hover = package_hover(&hover_doc, on_version, true, Some(&security)).unwrap();
        assert!(
            version_hover
                .markdown
                .starts_with("**1 vulnerability found in dependency:**")
        );
        assert_eq!(
            version_hover.range,
            Some(range_for_bytes(
                source,
                source.find(r#""^1.0""#).unwrap(),
                source.find(r#""^1.0""#).unwrap() + r#""^1.0""#.len()
            ))
        );
    }

    #[test]
    fn security_diagnostics_mark_direct_and_transitive_vulnerabilities() {
        let source = r#"{"require":{"vendor/direct":"^1.0"}}"#;
        let editor_doc = doc("/project/composer.json", source);
        let advisory: SecurityAdvisory = serde_json::from_str(
            r#"{"advisoryId":"PKSA-1234-abcd","packageName":"vendor/direct","cve":"CVE-2024-1234","affectedVersions":"^1.0"}"#,
        )
        .unwrap();
        let package = |version: &str, development| CachedSecurityPackage {
            version: version.into(),
            development,
            known: true,
            stale: false,
            advisories: vec![MatchedSecurityAdvisory {
                advisory: advisory.clone(),
                version_verified: true,
            }],
        };
        let security = CachedSecurityProject {
            packages: HashMap::from([
                ("vendor/direct".into(), package("1.2.0", false)),
                ("vendor/transitive".into(), package("1.2.0", false)),
            ]),
            ..Default::default()
        };

        let diagnostics = security_diagnostics(&editor_doc, &security);
        assert_eq!(diagnostics.len(), 2);
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code.as_deref() == Some("security-advisory"))
        );
        let direct_diag = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.message.contains("vendor/direct"))
            .unwrap();
        assert!(
            direct_diag
                .message
                .contains("1 vulnerability found in vendor/direct@1.2.0")
        );
        assert_eq!(
            direct_diag.range,
            range_for_bytes(
                source,
                source.find(r#""^1.0""#).unwrap(),
                source.find(r#""^1.0""#).unwrap() + r#""^1.0""#.len()
            )
        );
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("Vulnerable transitive package: vendor/transitive")
        }));
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.message.contains("CVE-2024-1234"))
        );
    }

    #[test]
    fn security_code_action_updates_constraint_to_unaffected_version() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "net:packagist.org",
            "net:repo.packagist.org",
        ]);
        let path = "/project/composer.json";
        let source = r#"{"require":{"vendor/library":"6.4.*"}}"#;
        host.add_file(path, source);
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"vendor/library","version":"6.4.9"}]}"#,
        );
        host.on_fetch(|request| {
            let body = if request.url.starts_with("https://packagist.org/api/security-advisories/") {
                br#"{"advisories":{"vendor/library":[{"advisoryId":"PKSA-1","packageName":"vendor/library","affectedVersions":"<6.4.51","severity":7.5}]}}"#.to_vec()
            } else {
                br#"{"packages":{"vendor/library":[{"version":"6.4.51"},{"version":"6.4.9"}]}}"#.to_vec()
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body,
            })
        });

        let mut plugin = ComposerHelper::default();
        plugin.refresh_project(path);
        let doc = Document {
            path: path.into(),
            language: "json".into(),
            version: 1,
            text: source.into(),
        };
        let selection = range_for_bytes(
            source,
            source.find("6.4.*").unwrap(),
            source.find("6.4.*").unwrap() + "6.4.*".len(),
        );
        let actions = plugin.code_actions(&doc, selection);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].title, "Update to unaffected version 6.4.51");
        assert_eq!(actions[0].kind.as_deref(), Some("quickfix"));
        assert!(actions[0].preferred);
        assert_eq!(actions[0].edits[0].1[0].text, "^6.4.51");
    }

    #[test]
    fn shares_metadata_across_projects_without_editing_documents() {
        let host = MockHost::install().with_capabilities(&[
            "editor.read",
            "project.read",
            "net:repo.packagist.org",
            "net:packagist.org",
        ]);
        let path = "/project/composer.json";
        let other = "/project/module/composer.json";
        let source = r#"{"require":{"vendor/library":"^1.4"}}"#;
        let lock = r#"{"packages":[{"name":"vendor/library","version":"1.4.0"}]}"#;
        host.add_file(path, source);
        host.add_file(other, source);
        host.add_file("/project/composer.lock", lock);
        host.add_file("/project/module/composer.lock", lock);
        host.open_editor(path, "json", source, &[]);
        host.on_fetch(|request| {
            let body = if request.url.contains("security-advisories") {
                br#"{"advisories":{"vendor/library":[]}}"#.to_vec()
            } else {
                assert!(request.url.ends_with("/vendor/library.json"));
                br#"{"packages":{"vendor/library":[{"version":"1.4.1"},{"version":"1.9.0"},{"version":"2.0.0"}]}}"#.to_vec()
            };
            Ok(HttpResponse { status: 200, headers: vec![], body })
        });
        let mut plugin = ComposerHelper::default();
        let editor_version = host.editor_version();
        plugin.refresh_project(path);
        plugin.refresh_project(other);
        assert_eq!(host.requests().len(), 2);
        assert_eq!(host.editor_version(), editor_version);
        assert_eq!(host.editor_text(), source);
        assert_eq!(
            plugin.gutter_actions(&doc(path, source))[0].tooltip,
            "Update vendor/library to 1.9.0"
        );
        assert_eq!(
            host.decorations()[&(VERSION_DECORATIONS.into(), other.into())][0]
                .after
                .as_deref(),
            Some("1.4.0 (locked), updates to 1.9.0")
        );
        let at = position_at(source, source.find("vendor/library").unwrap());
        assert!(
            plugin
                .hover(&doc(path, source), at)
                .unwrap()
                .markdown
                .contains("](https://packagist.org")
        );
        assert_eq!(host.requests().len(), 2);

        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"vendor/library","version":"1.9.0"}]}"#,
        );
        plugin.handle_events(
            &[Event::FilesChanged(openidea_plugin::FilesChanged {
                modified: vec!["/project/composer.lock".into()],
                ..Default::default()
            })],
            &host.invocation(),
        );
        assert!(plugin.gutter_actions(&doc(path, source)).is_empty());
        assert_eq!(host.requests().len(), 2);
        assert_eq!(host.editor_version(), editor_version);
        assert_eq!(
            host.decorations()[&(VERSION_DECORATIONS.into(), path.into())][0]
                .after
                .as_deref(),
            Some("1.9.0 (locked)")
        );
    }

    #[test]
    fn shows_run_buttons_for_valid_composer_scripts() {
        let source = r#"{
  "scripts": {
    "test": "phpunit",
    "lint": ["phpstan", "php-cs-fixer"],
    "auto-scripts": {"cache:clear": "symfony-cmd"},
    "invalid": {"cache:clear": "symfony-cmd"}
  }
}"#;
        let actions =
            ComposerHelper::default().gutter_actions(&doc("/project/composer.json", source));

        assert_eq!(
            actions
                .iter()
                .map(|action| action.argument.as_deref().unwrap())
                .collect::<Vec<_>>(),
            ["test", "lint", "auto-scripts"]
        );
        assert!(actions.iter().all(|action| {
            action.icon.as_deref() == Some("icons/run.svg") && action.command == "run-script"
        }));
        assert_eq!(
            actions.iter().map(|action| action.line).collect::<Vec<_>>(),
            [2, 3, 4]
        );

        let duplicate_source = r#"{"scripts":{"test":"first"},"scripts":{"test":"second"}}"#;
        let duplicate_actions = ComposerHelper::default().gutter_actions(&Document {
            path: "/project/composer.json".into(),
            language: "json".into(),
            version: 1,
            text: duplicate_source.into(),
        });
        assert!(duplicate_actions.is_empty());
    }

    #[test]
    fn composer_install_update_and_log_use_the_ide_run_window() {
        let host = MockHost::install().with_capabilities(&[
            "editor.read",
            "project.read",
            "process:composer",
            "ide.commands",
        ]);
        let path = "/project/composer.json";
        let source = r#"{"scripts":{"test":"phpunit"}}"#;
        host.add_file(path, source);
        host.open_editor(path, "json", source, &[]);
        host.on_command("toolwindow.run", |_| Ok(None));
        let mut plugin = ComposerHelper::default();
        host.set_run_configurations(plugin.configurations("/project"));
        let ctx = host.invocation();

        plugin.run_command("composer-install", &ctx, None).unwrap();
        plugin.handle_events(
            &[Event::Other {
                kind: EventKind::RunExited.name().into(),
                data: serde_json::to_string(&openidea_plugin::RunExited {
                    id: host.configuration_runs()[0].0.clone(),
                    config: "composer-install".into(),
                    status: Some(0),
                    killed: false,
                })
                .unwrap(),
            }],
            &ctx,
        );
        assert_eq!(host.refreshed_views(), ["security"]);
        host.answer_next_prompt(Some(&["yes"]));
        plugin.run_command("composer-update", &ctx, None).unwrap();
        plugin.run_command("composer-show-log", &ctx, None).unwrap();

        assert_eq!(
            host.configuration_runs()
                .iter()
                .map(|run| run.1.as_str())
                .collect::<Vec<_>>(),
            ["composer-install", "composer-update"]
        );
        assert!(host.terminals().is_empty());
    }

    fn extract_security_view_json(html: &str) -> Value {
        let marker = r#"<script id="security-data" type="application/json">"#;
        let start = html.find(marker).expect("missing security-data script") + marker.len();
        let rest = &html[start..];
        let end = rest.find("</script>").expect("missing script closing tag");
        serde_json::from_str(&rest[..end]).expect("valid embedded security JSON")
    }

    #[test]
    fn security_view_lists_vulnerable_packages_and_details() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "net:packagist.org",
            "net:repo.packagist.org",
        ]);
        host.add_file(
            "/project/composer.json",
            r#"{"require":{"vendor/library":"^1.0"}}"#,
        );
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"vendor/library","version":"1.4.0"}]}"#,
        );
        host.on_fetch(|request| {
            let body = if request
                .url
                .starts_with("https://packagist.org/api/security-advisories/")
            {
                br#"{"advisories":{"vendor/library":[{"advisoryId":"PKSA-1234-abcd","packageName":"vendor/library","title":"Example vulnerability","link":"https://example.org/advisory","cve":"CVE-2024-1234","affectedVersions":">=1.0.0,<1.4.1","severity":6.3}]}}"#.to_vec()
            } else {
                assert!(request.url.starts_with("https://repo.packagist.org/p2/vendor/library.json"));
                br#"{"packages":{"vendor/library":[{"version":"1.5.0"},{"version":"1.4.1"},{"version":"1.4.0"}]}}"#.to_vec()
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body,
            })
        });
        let mut plugin = ComposerHelper::default();

        plugin.refresh_project("/project/composer.json");
        let request_count = host.requests().len();
        let view = plugin.render("security", None, &host.invocation()).unwrap();
        let Body::Html(html) = view.body else {
            panic!("expected HTML security view");
        };
        let model = extract_security_view_json(&html);
        assert_eq!(model["totalIssues"], 1);
        assert_eq!(model["packageCount"], 1);
        assert!(model["checkedAt"].as_u64().is_some_and(|ts| ts > 0));
        let package = &model["packages"][0];
        assert_eq!(package["name"], "vendor/library");
        assert_eq!(package["version"], "1.4.0");
        assert_eq!(package["severity"], "medium");
        assert_eq!(package["severityBadge"], "M");
        assert_eq!(package["safeVersion"], "1.4.1");
        assert_eq!(package["canUpdate"], true);
        assert_eq!(package["advisories"][0]["id"], "CVE-2024-1234");
        assert_eq!(package["advisories"][0]["severityDisplay"], "Score: 6.3");
        assert_eq!(
            package["advisories"][0]["readMoreUrl"],
            "https://example.org/advisory"
        );
        assert_eq!(
            package["advisories"][0]["cveUrl"],
            "https://www.cve.org/CVERecord?id=CVE-2024-1234"
        );

        let detail = plugin
            .detail("security", "vendor/library", &host.invocation())
            .unwrap();
        let Pane::Text(text) = &detail[0].body else {
            panic!("expected security details");
        };
        assert!(text.contains("CVE-2024-1234"));
        assert!(text.contains("Example vulnerability"));
        assert!(text.contains("Affected versions: >=1.0.0,<1.4.1"));
        assert!(text.contains("https://example.org/advisory"));
        assert!(text.contains("Candidate outside reported affected ranges: 1.4.1"));
        assert_eq!(host.requests().len(), request_count);
    }

    #[test]
    fn security_view_counts_unverified_advisories_separately() {
        let host = MockHost::install();
        let composer = r#"{"require":{"vendor/library":"^1.0"}}"#;
        let lock = r#"{"packages":[{"name":"vendor/library","version":"1.4.0"}]}"#;
        host.add_file("/project/composer.json", composer);
        host.add_file("/project/composer.lock", lock);
        let advisory: SecurityAdvisory = serde_json::from_str(
            r#"{"advisoryId":"PKSA-1234-abcd","packageName":"vendor/library","title":"Unparsed range","affectedVersions":"dev-main","severity":8.0}"#,
        )
        .unwrap();
        let mut plugin = ComposerHelper::default();
        plugin.security_projects.insert(
            "/project/composer.json".into(),
            CachedSecurityProject {
                packages: HashMap::from([(
                    "vendor/library".into(),
                    CachedSecurityPackage {
                        version: "1.4.0".into(),
                        development: false,
                        known: true,
                        stale: false,
                        advisories: vec![MatchedSecurityAdvisory {
                            advisory,
                            version_verified: false,
                        }],
                    },
                )]),
                ..Default::default()
            },
        );

        let view = plugin.render("security", None, &host.invocation()).unwrap();
        assert_eq!(
            view.status.as_deref(),
            Some("0 vulnerable packages · 1 unverified advisory")
        );
        assert!(
            security_diagnostic_message(
                "vendor/library",
                &plugin.security_projects["/project/composer.json"].packages["vendor/library"],
                false,
            )
            .starts_with("1 advisory may affect")
        );
        let Body::Html(html) = view.body else {
            panic!("expected HTML security view");
        };
        let model = extract_security_view_json(&html);
        assert_eq!(model["totalIssues"], 1);
        assert_eq!(model["vulnerableCount"], 0);
        assert_eq!(model["unverifiedCount"], 1);
        assert_eq!(model["packages"][0]["verified"], false);
        assert_eq!(
            model["packages"][0]["advisories"][0]["versionVerified"],
            false
        );
    }

    #[test]
    fn composer_editor_context_tracks_the_focused_file() {
        let host = MockHost::install();
        let mut plugin = ComposerHelper::default();

        plugin.handle_events(
            &[Event::EditorFocused(Some("/project/composer.json".into()))],
            &host.invocation(),
        );
        assert_eq!(
            host.context_keys().get("composerJsonOpen"),
            Some(&openidea_plugin::ContextValue::Flag(true))
        );

        plugin.handle_events(
            &[Event::EditorFocused(Some("/project/config.json".into()))],
            &host.invocation(),
        );
        assert_eq!(
            host.context_keys().get("composerJsonOpen"),
            Some(&openidea_plugin::ContextValue::Flag(false))
        );
    }

    #[test]
    fn matches_common_composer_version_constraints() {
        let version = |value| ParsedVersion::parse(value).unwrap();
        assert!(composer_constraint_allows("^7.4", version("7.4.9")));
        assert!(!composer_constraint_allows("^7.4", version("8.0.0")));
        assert!(composer_constraint_allows("~7.4", version("7.9.0")));
        assert!(!composer_constraint_allows("~7.4", version("8.0.0")));
        assert!(composer_constraint_allows("^0.2", version("0.2.9")));
        assert!(!composer_constraint_allows("^0.2", version("0.3.0")));
        assert!(composer_constraint_allows("^1.0 || ^2.0", version("2.4.0")));
        assert!(composer_constraint_allows("1.4.*", version("1.4.8")));
        assert!(!composer_constraint_allows("1.4.*", version("1.5.0")));
        assert!(composer_constraint_allows(">4.0.0-rc2", version("4.0.0")));
        assert!(!composer_constraint_allows("<=4.0.0-rc2", version("4.0.0")));
        assert!(composer_constraint_allows("!=4.0.0-rc2", version("4.0.0")));
        assert!(!composer_constraint_allows("=4.0.0-rc2", version("4.0.0")));
        assert!(!composer_constraint_allows("4.0.0-rc2", version("4.0.0")));
    }

    #[test]
    fn reports_json_syntax_and_common_composer_shape_errors() {
        let mut plugin = ComposerHelper::default();
        let invalid = doc("/project/composer.json", "{\n  \"require\": []\n}");
        let errors = plugin.diagnostics(&invalid);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].message, "require must be an object");
        let malformed = plugin.diagnostics(&doc("/project/composer.json", "{\n  \"name\": "));
        assert_eq!(malformed.len(), 1);
        assert_eq!(malformed[0].code.as_deref(), Some("json-syntax"));

        let symfony_auto_scripts = doc(
            "/project/composer.json",
            r#"{"scripts":{"auto-scripts":{"cache:clear":"symfony-cmd"}}}"#,
        );
        assert!(plugin.diagnostics(&symfony_auto_scripts).is_empty());
        let invalid_script_object = doc(
            "/project/composer.json",
            r#"{"scripts":{"post-install-cmd":{"cache:clear":"symfony-cmd"}}}"#,
        );
        assert_eq!(plugin.diagnostics(&invalid_script_object).len(), 1);
    }

    #[test]
    fn inserts_a_dependency_without_reformatting_existing_content() {
        let source = "{\n    \"name\": \"acme/app\",\n    \"require\": {\n        \"php\": \"^8.2\"\n    }\n}\n";
        let edit = dependency_edit(source, "symfony/console", "^7.2", "require").unwrap();
        let start = byte_offset_at(source, edit.range.start).unwrap();
        let end = byte_offset_at(source, edit.range.end).unwrap();
        let updated = format!("{}{}{}", &source[..start], edit.text, &source[end..]);
        let value: Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(value["require"]["symfony/console"], "^7.2");
        assert!(updated.contains("\"php\": \"^8.2\""));
    }

    #[test]
    fn creates_a_missing_dependency_section_and_rejects_duplicates() {
        let source = "{\n    \"name\": \"acme/app\"\n}\n";
        let edit = dependency_edit(source, "symfony/console", "^7.2", "require-dev").unwrap();
        let start = byte_offset_at(source, edit.range.start).unwrap();
        let end = byte_offset_at(source, edit.range.end).unwrap();
        let updated = format!("{}{}{}", &source[..start], edit.text, &source[end..]);
        assert_eq!(
            serde_json::from_str::<Value>(&updated).unwrap()["require-dev"]["symfony/console"],
            "^7.2"
        );
        assert!(dependency_edit(&updated, "symfony/console", "^7.3", "require").is_err());
    }

    #[test]
    fn refuses_to_edit_ambiguous_duplicate_json_members() {
        let duplicate_section = r#"{"require": {}, "require": {}}"#;
        assert!(
            dependency_edit(duplicate_section, "symfony/console", "^7.2", "require")
                .unwrap_err()
                .contains("duplicate require")
        );
        let duplicate_dependency = r#"{"require": {"vendor/lib": "^1", "vendor/lib": "^2"}}"#;
        assert!(
            dependency_edit(duplicate_dependency, "symfony/console", "^7.2", "require")
                .unwrap_err()
                .contains("duplicate vendor/lib")
        );
    }

    #[test]
    fn encodes_packagist_search_and_package_urls() {
        assert_eq!(encode_component("symfony console"), "symfony%20console");
        assert_eq!(encode_package_path("symfony/console"), "symfony/console");
        assert!(is_stable_version("v8.1.4"));
        assert!(!is_stable_version("v8.2.0-RC1"));
    }

    #[test]
    fn hover_and_document_links_work_for_public_packages_without_p2_cache() {
        let source = r#"{"require":{"symfony/console":"^7.0","php":"^8.4"}}"#;
        let document = doc("/project/composer.json", source);
        let at = position_at(source, source.find("symfony/console").unwrap() + 3);
        let mut plugin = ComposerHelper::default();

        let hover = plugin.hover(&document, at).unwrap();
        assert!(hover.markdown.contains(
            "[`symfony/console` on packagist.org](https://packagist.org/packages/symfony/console)"
        ));

        let links = plugin.document_links(&document);
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].target,
            "https://packagist.org/packages/symfony/console"
        );
    }

    #[test]
    fn security_view_automatically_checks_lockfile_when_opened_first() {
        let host = MockHost::install().with_capabilities(&["project.read", "net:packagist.org"]);
        host.add_file(
            "/project/composer.json",
            r#"{"require":{"vendor/library":"^1.0"}}"#,
        );
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"vendor/library","version":"1.4.0"}]}"#,
        );
        host.on_fetch(|request| {
            assert!(request.url.starts_with("https://packagist.org/api/security-advisories/"));
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: br#"{"advisories":{"vendor/library":[{"advisoryId":"PKSA-1","packageName":"vendor/library","title":null,"cve":"CVE-2024-9999","affectedVersions":"<1.5.0"}]}}"#.to_vec(),
            })
        });
        let mut plugin = ComposerHelper::default();
        let view = plugin.render("security", None, &host.invocation()).unwrap();
        let Body::Html(html) = view.body else {
            panic!("expected HTML view with security findings");
        };
        let model = extract_security_view_json(&html);
        assert_eq!(model["packageCount"], 1);
        assert_eq!(model["packages"][0]["name"], "vendor/library");
        assert_eq!(host.requests().len(), 1);
    }

    #[test]
    fn security_view_handles_actions_from_html_bridge() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "clipboard",
            "process:composer",
            "ide.commands",
            "net:packagist.org",
        ]);
        host.add_file(
            "/project/composer.json",
            r#"{"require":{"vendor/library":"^1.0"}}"#,
        );
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"vendor/library","version":"1.4.0"}]}"#,
        );
        host.on_fetch(|request| {
            assert!(
                request
                    .url
                    .starts_with("https://packagist.org/api/security-advisories/")
            );
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: br#"{"advisories":{"vendor/library":[]}}"#.to_vec(),
            })
        });

        let mut plugin = ComposerHelper::default();
        host.on_command("toolwindow.run", |_| Ok(None));
        host.set_run_configurations(vec![PluginRunConfiguration {
            id: "composer-command".into(),
            program: "composer".into(),
            ..Default::default()
        }]);
        let ctx = host.invocation();

        plugin
            .handle(
                "security",
                ViewEvent::Message(
                    r#"{"action":"openUrl","url":"https://packagist.org/packages/vendor/library"}"#
                        .into(),
                ),
                &ctx,
            )
            .unwrap();
        assert_eq!(
            host.opened_urls(),
            ["https://packagist.org/packages/vendor/library"]
        );

        assert!(
            plugin
                .handle(
                    "security",
                    ViewEvent::Message(
                        r#"{"action":"openUrl","url":"javascript:alert(1)"}"#.into()
                    ),
                    &ctx,
                )
                .is_err()
        );

        plugin
            .handle(
                "security",
                ViewEvent::Message(r#"{"action":"copy","text":"1.4.1"}"#.into()),
                &ctx,
            )
            .unwrap();
        assert_eq!(host.clipboard().as_deref(), Some("1.4.1"));

        plugin
            .handle(
                "security",
                ViewEvent::Message(r#"{"action":"refresh"}"#.into()),
                &ctx,
            )
            .unwrap();
        assert_eq!(host.refreshed_views(), ["security"]);

        host.answer_next_prompt(Some(&["yes"]));
        plugin
            .handle(
                "security",
                ViewEvent::Message(
                    r#"{"action":"updatePackage","package":"vendor/library","version":"1.4.1"}"#
                        .into(),
                ),
                &ctx,
            )
            .unwrap();
        assert_eq!(host.configuration_runs().len(), 1);
    }

    #[test]
    fn security_view_enriches_null_severity_from_cve_sources() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "net:packagist.org",
            "net:cveawg.mitre.org",
            "net:api.osv.dev",
        ]);
        host.add_file(
            "/project/composer.json",
            r#"{"require":{"symfony/expression-language":"^7.4"}}"#,
        );
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"symfony/expression-language","version":"v7.4.21"}]}"#,
        );
        host.on_fetch(|request| {
            let body = if request.url.starts_with("https://packagist.org/api/security-advisories/") {
                br#"{"advisories":{"symfony/expression-language":[{"advisoryId":"PKSA-9t6c","packageName":"symfony/expression-language","title":"Quadratic lexer comments","link":"https://symfony.com/cve-2026-134791","cve":"CVE-2026-134791","affectedVersions":">=7.4.0,<7.4.24","severity":null}]}}"#.to_vec()
            } else if request.url == "https://cveawg.mitre.org/api/cve/CVE-2026-134791" {
                br#"{"containers":{"cna":{"descriptions":[{"lang":"en","value":"Detailed\u00a0CVE explanation."}],"metrics":[{"cvssV4_0":{"baseScore":8.7,"baseSeverity":"HIGH"}}]}}}"#.to_vec()
            } else {
                return Ok(HttpResponse {
                    status: 404,
                    headers: vec![],
                    body: Vec::new(),
                });
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body,
            })
        });

        let mut plugin = ComposerHelper::default();
        let view = plugin.render("security", None, &host.invocation()).unwrap();
        let Body::Html(html) = view.body else {
            panic!("expected HTML security view");
        };
        let model = extract_security_view_json(&html);
        let package = &model["packages"][0];
        assert_eq!(package["severity"], "high");
        assert_eq!(package["severityBadge"], "H");
        assert_eq!(package["advisories"][0]["severityDisplay"], "Score: 8.7");
        assert_eq!(
            package["advisories"][0]["details"],
            "Detailed CVE explanation."
        );
    }

    #[test]
    fn check_updates_prioritizes_vulnerable_packages_and_offers_patch_update() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "net:packagist.org",
            "net:repo.packagist.org",
        ]);
        let path = "/project/composer.json";
        let source = r#"{"require":{"acme/alpha":"^1.0","symfony/expression-language":"^7.4"}}"#;
        host.add_file(path, source);
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"acme/alpha","version":"1.0.0"},{"name":"symfony/expression-language","version":"v7.4.21"}]}"#,
        );
        host.on_fetch(|request| {
            let body = if request.url.contains("security-advisories") {
                br#"{"advisories":{"acme/alpha":[],"symfony/expression-language":[{"advisoryId":"PKSA-1","packageName":"symfony/expression-language","affectedVersions":"<7.4.24"}]}}"#.to_vec()
            } else if request.url.ends_with("/p2/symfony/expression-language.json") {
                br#"{"packages":{"symfony/expression-language":[{"version":"v8.0.0"},{"version":"v7.4.25"},{"version":"v7.4.21"}]}}"#.to_vec()
            } else {
                assert!(request.url.ends_with("/p2/acme/alpha.json"));
                br#"{"packages":{"acme/alpha":[{"version":"1.0.0"}]}}"#.to_vec()
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body,
            })
        });
        let mut plugin = ComposerHelper::default();
        plugin.refresh_project(path);

        let p2_urls: Vec<_> = host
            .requests()
            .into_iter()
            .filter(|req| req.url.contains("/p2/"))
            .map(|req| req.url)
            .collect();
        assert_eq!(
            p2_urls[0],
            "https://repo.packagist.org/p2/symfony/expression-language.json"
        );
        assert_eq!(
            plugin.gutter_actions(&doc(path, source))[0].tooltip,
            "Update symfony/expression-language to v7.4.25"
        );
        assert!(
            host.decorations()[&(VERSION_DECORATIONS.into(), path.into())]
                .iter()
                .any(|item| item.after.as_deref() == Some("v7.4.21 (locked), updates to v7.4.25"))
        );
    }

    #[test]
    fn completes_package_names_in_require_from_public_catalog() {
        let _host = MockHost::install();
        let dir = host::fs::plugin_dir().unwrap();
        let compact = std::path::Path::new(&dir).join("packagist-public-names-v1.txt");
        host::fs::write_bytes(
            &compact.to_string_lossy(),
            b"acme/already\nsymfony-bro/erp\nsymfony/console\nsymfony/expression-language\nzircote/swagger-php\n",
        )
        .unwrap();

        let text = "{\n  \"require\": {\n    \"acme/already\": \"^1.0\",\n    \"symfony\"\n  }\n}";
        let cursor = text.find("symfony\"").unwrap() + "symfony".len();
        let mut plugin = ComposerHelper::default();
        let list = plugin.completion_list(
            &doc("/project/composer.json", text),
            position_at(text, cursor),
            None,
        );
        let labels: Vec<_> = list.items.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "symfony/console",
                "symfony/expression-language",
                "symfony-bro/erp"
            ]
        );
        assert!(
            list.items
                .iter()
                .all(|i| i.kind == Some(CompletionKind::Module))
        );

        let sub =
            "{\n  \"require\": {\n    \"acme/already\": \"^1.0\",\n    \"symfony/ex\"\n  }\n}";
        let sub_cursor = sub.find("symfony/ex\"").unwrap() + "symfony/ex".len();
        let filtered = plugin.completion_list(
            &doc("/project/composer.json", sub),
            position_at(sub, sub_cursor),
            None,
        );
        assert_eq!(
            filtered
                .items
                .iter()
                .map(|i| i.label.as_str())
                .collect::<Vec<_>>(),
            ["symfony/expression-language"]
        );
        assert_eq!(
            filtered.items[0].filter_text.as_deref(),
            Some("expression-language")
        );

        let slash =
            "{\n  \"require\": {\n    \"acme/already\": \"^1.0\",\n    \"symfony/\"\n  }\n}";
        let slash_cursor = slash.find("symfony/\"").unwrap() + "symfony/".len();
        let slash_list = plugin.completion_list(
            &doc("/project/composer.json", slash),
            position_at(slash, slash_cursor),
            None,
        );
        assert_eq!(
            slash_list
                .items
                .iter()
                .map(|i| i.label.as_str())
                .collect::<Vec<_>>(),
            ["symfony/console", "symfony/expression-language"]
        );
        assert_eq!(slash_list.items[0].filter_text.as_deref(), Some("console"));
    }

    #[test]
    fn completes_package_versions_sorted_with_wildcards_and_operators() {
        let host = MockHost::install().with_capabilities(&["net:repo.packagist.org"]);
        host.on_fetch(|req| {
            assert!(req.url.ends_with("/p2/zircote/swagger-php.json"));
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: br#"{"packages":{"zircote/swagger-php":[{"version":"4.6.2"},{"version":"6.0.0-RC4"},{"version":"6.20.4"},{"version":"7.4.0"},{"version":"5.7.4"}]}}"#.to_vec(),
            })
        });

        let mut plugin = ComposerHelper::default();
        let text = "{\n  \"require\": {\n    \"zircote/swagger-php\": \"4\"\n  }\n}";
        let cursor = text.find("\"4\"").unwrap() + 2;
        let list = plugin.completion_list(
            &doc("/project/composer.json", text),
            position_at(text, cursor),
            None,
        );
        let labels: Vec<_> = list.items.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(labels, ["4.*", "7.4.0", "6.20.4", "5.7.4", "4.6.2"]);

        let caret_text = "{\n  \"require\": {\n    \"zircote/swagger-php\": \"^6.2\"\n  }\n}";
        let caret_cursor = caret_text.find("^6.2").unwrap() + 4;
        let caret_list = plugin.completion_list(
            &doc("/project/composer.json", caret_text),
            position_at(caret_text, caret_cursor),
            None,
        );
        assert_eq!(
            caret_list
                .items
                .iter()
                .map(|i| i.label.as_str())
                .collect::<Vec<_>>(),
            ["^6.20.4"]
        );
    }

    #[test]
    fn diagnostics_and_quickfix_cover_abandoned_and_lock_out_of_sync() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "net:packagist.org",
            "net:repo.packagist.org",
        ]);
        let path = "/project/composer.json";
        let source = r#"{"require":{"swiftmailer/swiftmailer":"^6.3","vendor/lib":"^2.0"}}"#;
        host.add_file(path, source);
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"swiftmailer/swiftmailer","version":"v6.3.0"},{"name":"vendor/lib","version":"1.5.0"}]}"#,
        );
        host.on_fetch(|req| {
            let body = if req.url.starts_with("https://packagist.org/api/security-advisories/") {
                br#"{"advisories":{}}"#.to_vec()
            } else if req.url.ends_with("/p2/swiftmailer/swiftmailer.json") {
                br#"{"packages":{"swiftmailer/swiftmailer":[{"version":"v6.3.0","abandoned":"symfony/mailer"}]}}"#.to_vec()
            } else {
                br#"{"packages":{"vendor/lib":[{"version":"2.1.0"}]}}"#.to_vec()
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body,
            })
        });

        let mut plugin = ComposerHelper::default();
        plugin.refresh_project(path);
        let published = host.diagnostics().get(path).cloned().unwrap_or_default();
        assert!(published.iter().any(|d| {
            d.code.as_deref() == Some("abandoned-package") && d.message.contains("symfony/mailer")
        }));
        assert!(published.iter().any(|d| {
            d.code.as_deref() == Some("lock-out-of-sync") && d.message.contains("1.5.0")
        }));

        let document = doc(path, source);
        let pos = source.find("swiftmailer/swiftmailer").unwrap() + 2;
        let actions = plugin.code_actions(&document, range_for_bytes(source, pos, pos));
        assert_eq!(actions.len(), 1);
        assert_eq!(
            actions[0].title,
            "Replace abandoned package with symfony/mailer"
        );
        assert_eq!(actions[0].edits[0].1[0].text, "symfony/mailer");
    }

    #[test]
    fn security_view_supports_initial_selection_and_update_all_safe() {
        let host = MockHost::install().with_capabilities(&[
            "project.read",
            "editor.read",
            "process:composer",
            "net:packagist.org",
            "net:repo.packagist.org",
        ]);
        let path = "/project/composer.json";
        let source = r#"{"require":{"acme/one":"^1.0","acme/two":"^2.0"}}"#;
        host.add_file(path, source);
        host.open_editor(path, "json", source, &[(1, 30, 1, 30)]);
        host.add_file(
            "/project/composer.lock",
            r#"{"packages":[{"name":"acme/one","version":"1.0.0"},{"name":"acme/two","version":"2.0.0"}]}"#,
        );
        host.on_fetch(|req| {
            let body = if req.url.starts_with("https://packagist.org/api/security-advisories/") {
                br#"{"advisories":{"acme/one":[{"advisoryId":"PKSA-1","packageName":"acme/one","affectedVersions":"<1.0.5","severity":7.5}],"acme/two":[{"advisoryId":"PKSA-2","packageName":"acme/two","affectedVersions":"<2.0.3","severity":5.0}]}}"#.to_vec()
            } else if req.url.ends_with("/p2/acme/one.json") {
                br#"{"packages":{"acme/one":[{"version":"1.0.5"},{"version":"1.0.0"}]}}"#.to_vec()
            } else {
                br#"{"packages":{"acme/two":[{"version":"2.0.3"},{"version":"2.0.0"}]}}"#.to_vec()
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body,
            })
        });
        host.set_run_configurations(vec![PluginRunConfiguration {
            id: "composer-command".into(),
            program: "composer".into(),
            ..Default::default()
        }]);

        let mut plugin = ComposerHelper::default();
        plugin.refresh_project(path);
        let ctx = host.invocation();
        plugin
            .run_command("show-security", &ctx, Some("acme/two"))
            .unwrap();
        let view = plugin.render("security", None, &ctx).unwrap();
        let Body::Html(html) = view.body else {
            panic!("expected HTML view");
        };
        let model = extract_security_view_json(&html);
        assert_eq!(model["initialSelected"], "acme/two");
        assert_eq!(model["updatableTargets"].as_array().unwrap().len(), 2);

        host.answer_next_prompt(Some(&["yes"]));
        plugin
            .handle(
                "security",
                ViewEvent::Message(
                    r#"{"action":"updateAllSafe","targets":[{"package":"acme/one","version":"1.0.5"},{"package":"acme/two","version":"2.0.3"}]}"#
                        .into(),
                ),
                &ctx,
            )
            .unwrap();
        assert_eq!(host.configuration_runs().len(), 1);
    }
}
