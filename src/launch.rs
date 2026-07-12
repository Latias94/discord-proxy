use crate::{
    discord::{self, DiscordInstall, is_process_running, terminate_process},
    hook,
};
use anyhow::{Context, Result, bail};
use std::{path::PathBuf, time::Duration};
use tokio::process::Child;

const LAUNCH_CHILD_TERMINATION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(crate) enum HookPolicy {
    Enabled { hook_dll: Option<PathBuf> },
    Disabled,
}

#[derive(Debug)]
pub(crate) struct LaunchRequest {
    pub install: DiscordInstall,
    pub proxy_url: String,
    pub direct: bool,
    pub kill_existing: bool,
    pub hook: HookPolicy,
}

pub(crate) async fn launch_discord(request: LaunchRequest) -> Result<Child> {
    let LaunchRequest {
        install,
        proxy_url,
        direct,
        kill_existing,
        hook: hook_policy,
    } = request;
    let use_hook = matches!(&hook_policy, HookPolicy::Enabled { .. });
    let launch_guard = hook::acquire_install_launch_guard(install.root())
        .await
        .context("failed to serialize Discord launch for this installation")?;

    if kill_existing {
        terminate_process(&install)
            .with_context(|| format!("failed to terminate {}", install.exe_name()))?;
    } else if is_process_running(&install)
        .with_context(|| format!("failed to inspect {} processes", install.exe_name()))?
    {
        bail!(
            "{} is already running; pass --kill-existing so proxy and hook state can be applied to a cold start",
            install.exe_name(),
        );
    }

    let desired_hook_state = match &hook_policy {
        HookPolicy::Enabled { hook_dll } => hook::HookDesiredState::Enabled {
            proxy_url: &proxy_url,
            hook_dll: hook_dll.as_deref(),
        },
        HookPolicy::Disabled => hook::HookDesiredState::Disabled,
    };
    let hook_report = hook::reconcile_hook(&install, desired_hook_state)
        .context("failed to reconcile Discord hook state")?;
    log_hook_reconciliation(&hook_report);

    let plan = discord::LaunchPlan::new(install.clone(), proxy_url, direct);
    let mut child = match plan.spawn() {
        Ok(child) => child,
        Err(error) if use_hook => {
            let mut rollback = LaunchRollback::default();
            rollback.record(
                RollbackStep::HookState,
                hook::reconcile_hook(&install, hook::HookDesiredState::Disabled).map(|_| ()),
            );
            return Err(rollback.attach(
                error.context("failed to start Discord"),
                "hook state was rolled back after Discord failed to start",
            ));
        }
        Err(error) => return Err(error).context("failed to start Discord"),
    };

    if use_hook {
        match hook::wait_for_hook_ready(&hook_report).await {
            Ok(ready) => tracing::info!(
                "hook ready in process {} with patch mask {:#010x}: {}",
                ready.process_id,
                ready.applied,
                ready.status_path.display()
            ),
            Err(error) => {
                let mut rollback = LaunchRollback::default();
                rollback.record(
                    RollbackStep::LaunchChild,
                    terminate_launch_child(&mut child).await,
                );
                rollback.record(RollbackStep::DiscordProcesses, terminate_process(&install));
                rollback.record(
                    RollbackStep::HookState,
                    hook::reconcile_hook(&install, hook::HookDesiredState::Disabled).map(|_| ()),
                );
                return Err(rollback.attach(
                    error,
                    "Discord was stopped and hook state was rolled back because the hook was not ready",
                ));
            }
        }
    }

    drop(launch_guard);
    tracing::info!("Discord launcher process started");
    Ok(child)
}

fn log_hook_reconciliation(report: &hook::HookReconcileReport) {
    if let Some(source_dll) = &report.source_dll {
        tracing::info!(
            "reconciled hook {} with run ID {}",
            source_dll.display(),
            report.run_id.as_deref().unwrap_or("<none>")
        );
    }
    for target in &report.targets {
        match target.action {
            hook::HookAction::ForeignDllPreserved => tracing::warn!(
                "preserved foreign version.dll in {} while disabling discord-proxy hook state",
                target.app_dir.display()
            ),
            action => tracing::info!("hook {action:?}: {}", target.app_dir.display()),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RollbackStep {
    LaunchChild,
    DiscordProcesses,
    HookState,
}

impl RollbackStep {
    fn description(self) -> &'static str {
        match self {
            Self::LaunchChild => "terminate and wait for the launch child",
            Self::DiscordProcesses => "terminate Discord processes",
            Self::HookState => "reconcile hook state to disabled",
        }
    }
}

#[derive(Debug)]
struct RollbackFailure {
    step: RollbackStep,
    error: anyhow::Error,
}

#[derive(Debug, Default)]
struct LaunchRollback {
    failures: Vec<RollbackFailure>,
}

impl LaunchRollback {
    fn record(&mut self, step: RollbackStep, result: Result<()>) {
        if let Err(error) = result {
            self.failures.push(RollbackFailure { step, error });
        }
    }

    fn attach(self, original: anyhow::Error, success_context: &str) -> anyhow::Error {
        if self.failures.is_empty() {
            return original.context(success_context.to_string());
        }

        let failures = self
            .failures
            .into_iter()
            .map(|failure| format!("{}: {:#}", failure.step.description(), failure.error))
            .collect::<Vec<_>>()
            .join("; ");
        original.context(format!(
            "{success_context}; rollback also encountered errors: {failures}"
        ))
    }
}

async fn terminate_launch_child(child: &mut Child) -> Result<()> {
    let mut diagnostics = Vec::new();
    match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(error) => diagnostics.push(format!("initial status check failed: {error}")),
    }

    if let Err(error) = child.start_kill() {
        diagnostics.push(format!("termination request failed: {error}"));
    }

    match tokio::time::timeout(LAUNCH_CHILD_TERMINATION_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) => {
            if !diagnostics.is_empty() {
                tracing::warn!(
                    "launch child exited with {status} after cleanup diagnostics: {}",
                    diagnostics.join("; ")
                );
            }
            Ok(())
        }
        Ok(Err(error)) => {
            diagnostics.push(format!("wait failed: {error}"));
            bail!("failed to reap launch child: {}", diagnostics.join("; "))
        }
        Err(_) => {
            let detail = if diagnostics.is_empty() {
                String::new()
            } else {
                format!("; {}", diagnostics.join("; "))
            };
            bail!(
                "timed out after {LAUNCH_CHILD_TERMINATION_TIMEOUT:?} waiting for launch child{detail}"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_preserves_the_original_failure_and_every_cleanup_failure() {
        let mut rollback = LaunchRollback::default();
        rollback.record(
            RollbackStep::LaunchChild,
            Err(anyhow::anyhow!("child wait failed")),
        );
        rollback.record(RollbackStep::DiscordProcesses, Ok(()));
        rollback.record(
            RollbackStep::HookState,
            Err(anyhow::anyhow!("disabled reconciliation failed")),
        );

        assert_eq!(
            rollback
                .failures
                .iter()
                .map(|failure| failure.step)
                .collect::<Vec<_>>(),
            vec![RollbackStep::LaunchChild, RollbackStep::HookState]
        );

        let error = rollback.attach(
            anyhow::anyhow!("hook readiness timed out"),
            "hook launch was rolled back",
        );
        let chain = format!("{error:#}");
        assert!(chain.contains("hook readiness timed out"), "{chain}");
        assert!(chain.contains("child wait failed"), "{chain}");
        assert!(chain.contains("disabled reconciliation failed"), "{chain}");
    }
}
