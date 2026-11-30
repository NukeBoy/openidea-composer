use super::{dependency_constraint, is_composer_file, is_package_name, script_members};
use openidea_plugin::{Error, Invocation, PluginRunConfiguration, RunExited, host};
use serde_json::Value;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;

const COMMAND_CONFIG: &str = "composer-command";

#[derive(Default)]
pub(super) struct ComposerRuns {
    pending: HashMap<String, (String, Option<String>)>,
}

pub(super) struct RunOutcome {
    pub path: String,
    pub package: Option<String>,
    pub succeeded: bool,
}

impl ComposerRuns {
    pub(super) fn command(
        &mut self,
        id: &str,
        ctx: &Invocation,
        argument: Option<&str>,
    ) -> Result<String, Error> {
        if id == "composer-show-log" {
            manifest_path(ctx)?;
            host::execute_command("toolwindow.run", None)?;
            return Ok("Showing Composer output in the Run window.".into());
        }

        let (path, source) = saved_manifest(ctx)?;
        if id == "run-script" {
            let raw = argument.ok_or_else(|| Error::NotFound("script name".into()))?;
            let name = serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_owned());
            let root = parse_manifest(&source)?;
            if !script_members(&source, &root)
                .iter()
                .any(|(script, _)| script == &name)
            {
                return Err(Error::NotFound(format!("Composer script {name}")));
            }
            let project = ctx
                .project()
                .ok_or_else(|| Error::NotFound("project".into()))?;
            let project_root = project.root()?;
            let manifest = relative_manifest(&project_root, &path)?;
            let config = script_id(manifest, &name);
            match host::start_run(&config, &[], false) {
                Ok(_) => {}
                Err(Error::NotFound(_)) => {
                    start_command(&path, &["run-script", "--", &name])?;
                }
                Err(error) => return Err(error),
            }
            return Ok(format!("Running Composer script {name} in the Run window."));
        }

        let (args, changes_lock): (&[&str], bool) = match id {
            "composer-install" => (&["install"], true),
            "composer-update" => {
                if !host::confirm(
                    "Update Composer dependencies?",
                    "composer update can change composer.lock and installed packages, and may run Composer plugins and scripts.",
                )? {
                    return Err(Error::Cancelled);
                }
                (&["update"], true)
            }
            "composer-validate" => (
                &[
                    "validate",
                    "--no-plugins",
                    "--no-scripts",
                    "--no-check-publish",
                ],
                false,
            ),
            "composer-simulate-update" => (
                &["update", "--dry-run", "--no-plugins", "--no-scripts"],
                false,
            ),
            "composer-dump-autoload" => (&["dump-autoload"], false),
            "composer-audit" => {
                if !host::confirm(
                    "Audit locked Composer packages?",
                    "Composer can submit locked package names to configured advisory repositories, including public Packagist when enabled. The JSON report opens in Run.",
                )? {
                    return Err(Error::Cancelled);
                }
                (
                    &[
                        "audit",
                        "--locked",
                        "--format=json",
                        "--no-plugins",
                        "--no-scripts",
                    ],
                    false,
                )
            }
            _ => return Err(Error::NotFound(format!("unknown command {id}"))),
        };

        if changes_lock {
            self.ensure_idle(&path)?;
            let project = ctx
                .project()
                .ok_or_else(|| Error::NotFound("project".into()))?;
            let project_root = project.root()?;
            let manifest = relative_manifest(&project_root, &path)?;
            let operation = if manifest == Path::new("composer.json") {
                match host::start_run(id, &[], false) {
                    Ok(operation) => operation,
                    Err(Error::NotFound(_)) => start_command(&path, args)?,
                    Err(error) => return Err(error),
                }
            } else {
                start_command(&path, args)?
            };
            self.pending.insert(operation, (path, None));
        } else {
            start_command(&path, args)?;
        }
        Ok(format!("Composer {} started in the Run window.", args[0]))
    }

    pub(super) fn update_package(
        &mut self,
        ctx: &Invocation,
        package: &str,
        target: &str,
    ) -> Result<String, Error> {
        let (path, source) = saved_manifest(ctx)?;
        self.update_packages_with_source(&path, &source, &[(package, target)])
    }

    /// Runs `composer update <package>:<target>` for an explicit `composer.json` path on disk.
    pub(super) fn update_package_at(
        &mut self,
        path: &str,
        package: &str,
        target: &str,
    ) -> Result<String, Error> {
        self.update_packages_at(path, &[(package, target)])
    }

    /// Runs `composer update` for one or more direct dependencies at exact target versions.
    pub(super) fn update_packages_at(
        &mut self,
        path: &str,
        targets: &[(&str, &str)],
    ) -> Result<String, Error> {
        let project = host::project_of(path).ok_or_else(|| Error::NotFound("project".into()))?;
        let bytes = project.read_bytes(path)?;
        let source = source_text(&bytes)?;
        self.update_packages_with_source(path, source, targets)
    }

    fn update_packages_with_source(
        &mut self,
        path: &str,
        source: &str,
        targets: &[(&str, &str)],
    ) -> Result<String, Error> {
        if targets.is_empty() {
            return Err(Error::Invalid(
                "no packages selected for Composer update".into(),
            ));
        }
        let root = parse_manifest(source)?;
        let mut constraints = Vec::with_capacity(targets.len());
        for &(package, target) in targets {
            if !is_package_name(package) || dependency_constraint(&root, package).is_none() {
                return Err(Error::NotFound(format!("direct dependency {package}")));
            }
            if !is_exact_version(target) {
                return Err(Error::Invalid("invalid Composer update target".into()));
            }
            constraints.push(format!("{package}:{target}"));
        }
        self.ensure_idle(path)?;
        let joined = constraints.join(" ");
        let prompt_title = if targets.len() == 1 {
            "Update Composer package?"
        } else {
            "Update Composer packages?"
        };
        if !host::confirm(
            prompt_title,
            &format!(
                "Run `composer update {joined}`? Composer may change composer.lock and vendor, and run project plugins and scripts."
            ),
        )? {
            return Err(Error::Cancelled);
        }

        let mut args: Vec<&str> = Vec::with_capacity(3 + constraints.len());
        args.extend(["update", "--no-interaction", "--"]);
        for constraint in &constraints {
            args.push(constraint);
        }
        let operation = start_command(path, &args)?;
        let tracked_pkg = (targets.len() == 1).then(|| targets[0].0.into());
        self.pending.insert(operation, (path.into(), tracked_pkg));
        if targets.len() == 1 {
            Ok(format!(
                "Updating {} to {} in the Run window.",
                targets[0].0, targets[0].1
            ))
        } else {
            Ok(format!(
                "Updating {} packages in the Run window.",
                targets.len()
            ))
        }
    }

    fn ensure_idle(&self, path: &str) -> Result<(), Error> {
        if self.pending.values().any(|(manifest, _)| manifest == path) {
            return Err(Error::Invalid(
                "Composer is already changing dependencies for this manifest".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn exited(&mut self, run: &RunExited) -> Option<RunOutcome> {
        let (path, package) = self.pending.remove(&run.id)?;
        Some(RunOutcome {
            path,
            package,
            succeeded: !run.killed && run.status == Some(0),
        })
    }
}

pub(super) fn configurations(project_root: &str) -> Vec<PluginRunConfiguration> {
    let Some(project) = host::project_of(project_root) else {
        return Vec::new();
    };
    let root_manifest = Path::new(project_root).join("composer.json");
    let mut manifests = vec![root_manifest.clone()];
    manifests.extend(
        project
            .find_files("**/composer.json", 64)
            .unwrap_or_default()
            .into_iter()
            .map(std::path::PathBuf::from)
            .filter(|path| path != &root_manifest),
    );

    let mut configs = Vec::new();
    for manifest in manifests {
        let Some(path) = manifest.to_str() else {
            continue;
        };
        let Ok(relative) = relative_manifest(project_root, path) else {
            continue;
        };
        if relative
            .iter()
            .any(|part| matches!(part.to_str(), Some("vendor" | "node_modules")))
        {
            continue;
        }
        let Some(directory) = manifest.parent().and_then(Path::to_str) else {
            continue;
        };
        let Ok(bytes) = project.read_bytes(path) else {
            continue;
        };
        let Ok(source) = source_text(&bytes) else {
            continue;
        };
        let Ok(root) = parse_manifest(source) else {
            continue;
        };
        if manifest == root_manifest {
            for action in ["install", "update"] {
                let title = if action == "install" {
                    "Install"
                } else {
                    "Update"
                };
                configs.push(PluginRunConfiguration {
                    id: format!("composer-{action}"),
                    name: format!("Composer: {title}"),
                    program: "composer".into(),
                    args: vec![action.into()],
                    cwd: Some(directory.into()),
                    ..Default::default()
                });
            }
        }
        for (script, _) in script_members(source, &root) {
            if script.len() > 4096 || script.chars().any(char::is_control) {
                continue;
            }
            let mut name = format!("composer {script}");
            if manifest != root_manifest {
                let module = relative.parent().unwrap_or_else(|| Path::new(""));
                let module = module.display().to_string();
                name.push_str(&format!(" ({})", module.replace(char::is_control, " ")));
            }
            let mut end = name.len().min(128);
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            name.truncate(end);
            configs.push(PluginRunConfiguration {
                id: script_id(relative, &script),
                name,
                program: "composer".into(),
                args: vec!["run-script".into(), "--".into(), script],
                cwd: Some(directory.into()),
                ..Default::default()
            });
            if configs.len() >= 512 {
                return configs;
            }
        }
    }
    configs
}

fn manifest_path(ctx: &Invocation) -> Result<String, Error> {
    let editor = ctx
        .editor()
        .ok_or_else(|| Error::NotFound("focused composer.json".into()))?;
    let path = editor.path();
    if !is_composer_file(&path) {
        return Err(Error::NotFound("focused composer.json".into()));
    }
    Ok(path)
}

fn saved_manifest(ctx: &Invocation) -> Result<(String, String), Error> {
    let path = manifest_path(ctx)?;
    let editor = ctx
        .editor()
        .ok_or_else(|| Error::NotFound("focused composer.json".into()))?;
    let doc = editor.document()?;
    let project = host::project_of(&path).ok_or_else(|| Error::NotFound("project".into()))?;
    let bytes = project.read_bytes(&path)?;
    if source_text(&bytes)? != doc.text.strip_prefix('\u{feff}').unwrap_or(&doc.text) {
        return Err(Error::Invalid(
            "Save composer.json before running Composer".into(),
        ));
    }
    Ok((path, doc.text.trim_start_matches('\u{feff}').into()))
}

fn source_text(bytes: &[u8]) -> Result<&str, Error> {
    let source = std::str::from_utf8(bytes).map_err(|error| Error::Invalid(error.to_string()))?;
    Ok(source.strip_prefix('\u{feff}').unwrap_or(source))
}

fn parse_manifest(source: &str) -> Result<Value, Error> {
    serde_json::from_str(source)
        .map_err(|error| format!("composer.json is invalid: {error}").into())
}

fn relative_manifest<'a>(root: &str, path: &'a str) -> Result<&'a Path, Error> {
    Path::new(path)
        .strip_prefix(root)
        .map_err(|_| Error::NotFound("composer.json in this project".into()))
}

fn start_command(path: &str, args: &[&str]) -> Result<String, Error> {
    let directory = Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .ok_or_else(|| Error::NotFound("Composer working directory".into()))?;
    let args = std::iter::once(format!("--working-dir={directory}"))
        .chain(args.iter().map(|arg| (*arg).to_owned()))
        .collect::<Vec<_>>();
    host::start_run(COMMAND_CONFIG, &args, false)
}

fn is_exact_version(version: &str) -> bool {
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let mut parts = version.split('.');
    (&mut parts)
        .take(4)
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none()
}

fn script_id(path: &Path, script: &str) -> String {
    if path == Path::new("composer.json")
        && script.len() <= 48
        && !script.starts_with("hash-")
        && script
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    {
        return format!("composer-script-{script}");
    }
    let mut hash = DefaultHasher::new();
    (path, script).hash(&mut hash);
    format!("composer-script-hash-{:016x}", hash.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::mock::MockHost;

    #[test]
    fn package_update_targets_exact_version_and_original_manifest() {
        let host = MockHost::install().with_capabilities(&[
            "editor.read",
            "project.read",
            "process:composer",
        ]);
        let path = "/project/modules/test app/composer.json";
        let source = r#"{"require":{"vendor/package":"^1.0"}}"#;
        host.add_file(path, source);
        host.open_editor(path, "json", source, &[]);
        host.set_run_configurations(vec![PluginRunConfiguration {
            id: COMMAND_CONFIG.into(),
            program: "composer".into(),
            ..Default::default()
        }]);

        let mut runs = ComposerRuns::default();
        assert!(
            runs.update_package(&host.invocation(), "vendor/package", ">=1.2")
                .is_err()
        );
        assert!(host.configuration_runs().is_empty());
        host.answer_next_prompt(Some(&["yes"]));
        runs.update_package(&host.invocation(), "vendor/package", "v1.2.3")
            .unwrap();
        assert!(
            runs.update_package(&host.invocation(), "vendor/package", "v1.2.3")
                .is_err()
        );
        let recorded = host.configuration_runs();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1, COMMAND_CONFIG);
        assert_eq!(
            recorded[0].2,
            [
                "--working-dir=/project/modules/test app",
                "update",
                "--no-interaction",
                "--",
                "vendor/package:v1.2.3"
            ]
        );
        assert!(!recorded[0].3);
        assert!(host.terminals().is_empty());

        host.open_editor("/project/composer.json", "json", "{}", &[]);
        assert!(
            runs.exited(&RunExited {
                id: "unrelated".into(),
                status: Some(0),
                ..Default::default()
            })
            .is_none()
        );
        let event = RunExited {
            id: recorded[0].0.clone(),
            status: Some(0),
            killed: true,
            ..Default::default()
        };
        let outcome = runs.exited(&event).unwrap();
        assert_eq!(outcome.path, path);
        assert_eq!(outcome.package.as_deref(), Some("vendor/package"));
        assert!(!outcome.succeeded);
        assert!(runs.exited(&event).is_none());
    }

    #[test]
    fn nested_script_configuration_uses_module_directory_and_valid_id() {
        let host = MockHost::install().with_capabilities(&[
            "editor.read",
            "project.read",
            "process:composer",
        ]);
        let path = "/project/modules/test app/composer.json";
        let source = r#"{"scripts":{"QA:Test":"echo test"}}"#;
        host.add_file("/project/composer.json", source);
        host.add_file(path, source);
        host.open_editor(path, "json", source, &[]);
        let configurations = configurations("/project");
        let root_script = configurations
            .iter()
            .find(|config| config.name == "composer QA:Test")
            .unwrap();
        let nested = configurations
            .iter()
            .find(|config| config.cwd.as_deref() == Some("/project/modules/test app"))
            .unwrap();
        assert_ne!(nested.id, root_script.id);
        assert!(
            nested
                .id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase() || byte == b'-')
        );
        assert_eq!(nested.args, ["run-script", "--", "QA:Test"]);
        let nested_id = nested.id.clone();
        host.set_run_configurations(configurations);

        ComposerRuns::default()
            .command("run-script", &host.invocation(), Some("QA:Test"))
            .unwrap();
        assert_eq!(host.configuration_runs()[0].1, nested_id);
    }

    #[test]
    fn uses_saved_manifest_and_requires_confirmation_for_audit() {
        let host = MockHost::install().with_capabilities(&[
            "editor.read",
            "project.read",
            "process:composer",
        ]);
        let path = "/project/composer.json";
        host.add_file(path, "{}");
        host.open_editor(path, "json", "{\"name\":\"vendor/package\"}", &[]);
        host.set_run_configurations(vec![PluginRunConfiguration {
            id: COMMAND_CONFIG.into(),
            program: "composer".into(),
            ..Default::default()
        }]);

        let mut runs = ComposerRuns::default();
        assert!(matches!(
            runs.command("composer-validate", &host.invocation(), None),
            Err(Error::Invalid(_))
        ));
        host.open_editor(path, "json", "{}", &[]);
        host.answer_next_prompt(None);
        assert!(matches!(
            runs.command("composer-audit", &host.invocation(), None),
            Err(Error::Cancelled)
        ));
        assert!(host.configuration_runs().is_empty());
        host.answer_next_prompt(Some(&["yes"]));
        runs.command("composer-audit", &host.invocation(), None)
            .unwrap();
        assert_eq!(
            host.configuration_runs()[0].2,
            [
                "--working-dir=/project",
                "audit",
                "--locked",
                "--format=json",
                "--no-plugins",
                "--no-scripts"
            ]
        );
    }
}
