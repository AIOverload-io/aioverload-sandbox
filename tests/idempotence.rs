//! The idempotence proofs (ADR-0016, R2): real Postgres, real Docker, the
//! real ops layer both faces call.
//!
//! Every test boots its own Postgres container (bollard — the org's
//! precedent: testcontainers pins an older bollard), migrates the real
//! schema, and drives [`ops`] against real environments. The claims under
//! test:
//!
//! - double create makes ONE environment; same id with a different
//!   manifest or owner is an honest conflict; the replay survives an
//!   instance restart; create-after-destroy creates again;
//! - double exec/copy/destroy makes ONE effect; the replay returns the
//!   stored result verbatim — even after the environment changed since;
//! - two racing instances produce exactly one execution;
//! - a crashed creator is reconciled (adopted when it completed, recreated
//!   when it left nothing); a command lost mid-flight becomes a terminal
//!   failure that replays honestly and is never silently re-run;
//! - destroy of a gone environment is a `404`, whichever way it arrives.

use std::time::Duration;

use aioverload_sandbox::manifest::{Manifest, NetworkPolicy, ResourceLimits};
use aioverload_sandbox::ops::{self, OpOutcome, OpsError};
use aioverload_sandbox::orchestrator::Orchestrator;
use aioverload_sandbox::services::ServiceCatalog;
use aioverload_sandbox::store::Store;
use aioverload_sandbox::toolsets::ToolsetCatalog;
use futures::StreamExt;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The Postgres image the guard tests already use.
const POSTGRES_IMAGE: &str = "postgres:16-alpine";

/// One started stack: Postgres, the store, the orchestrator — and the
/// cleanup of everything the test creates.
struct Stack {
    /// The engine client.
    docker: bollard::Docker,
    /// The Postgres container name.
    pg: String,
    /// The store URL, for building "restarted" instances.
    store_url: String,
    /// The store under test.
    store: Store,
    /// The orchestrator under test.
    orchestrator: Orchestrator,
    /// Every environment id the test registered, for the cleanup.
    envs: Vec<Uuid>,
}

impl Stack {
    /// Boots Postgres and the stack on top of it.
    async fn boot() -> TestResult<Stack> {
        let docker = bollard::Docker::connect_with_defaults()?;
        let pg = format!(
            "sandbox-idem-pg-{}-{}",
            std::process::id(),
            Uuid::now_v7().simple()
        );
        pull_image(&docker, POSTGRES_IMAGE).await?;
        docker
            .create_container(
                Some(
                    bollard::query_parameters::CreateContainerOptionsBuilder::default()
                        .name(&pg)
                        .build(),
                ),
                bollard::models::ContainerCreateBody {
                    image: Some(POSTGRES_IMAGE.into()),
                    env: Some(vec!["POSTGRES_PASSWORD=postgres".into()]),
                    labels: Some(
                        [(
                            aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                            "false".to_string(),
                        )]
                        .into(),
                    ),
                    host_config: Some(bollard::models::HostConfig {
                        port_bindings: Some(
                            std::iter::once((
                                "5432/tcp".to_string(),
                                Some(vec![bollard::models::PortBinding {
                                    host_ip: Some("127.0.0.1".into()),
                                    host_port: None,
                                }]),
                            ))
                            .collect(),
                        ),
                        ..bollard::models::HostConfig::default()
                    }),
                    ..bollard::models::ContainerCreateBody::default()
                },
            )
            .await
            .map_err(|e| format!("creating the Postgres container failed: {e}"))?;
        docker.start_container(&pg, None).await?;
        let port = docker
            .inspect_container(&pg, None)
            .await?
            .network_settings
            .and_then(|settings| settings.ports)
            .and_then(|ports| ports.get("5432/tcp").cloned())
            .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
            .and_then(|binding| binding.host_port)
            .ok_or("the Postgres container has no published port")?;
        let root_url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");
        // Postgres answers TCP before it accepts connections: retry the
        // first real connection instead of sleeping a guessed delay
        let mut last = String::new();
        let mut root = None;
        for _ in 0..60 {
            match sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect(&root_url)
                .await
            {
                Ok(pool) => {
                    root = Some(pool);
                    break;
                }
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
        let root = root.ok_or(format!("Postgres never accepted a connection: {last}"))?;
        sqlx::query("CREATE DATABASE sandbox_idem")
            .execute(&root)
            .await?;
        root.close().await;
        let store_url = format!("postgres://postgres:postgres@127.0.0.1:{port}/sandbox_idem");
        let store = Store::connect_and_migrate(&store_url).await?;
        let orchestrator =
            Orchestrator::connect(ToolsetCatalog::builtins(), ServiceCatalog::builtins()).await?;
        Ok(Stack {
            docker,
            pg,
            store_url,
            store,
            orchestrator,
            envs: Vec::new(),
        })
    }

    /// A "restarted" instance: a fresh pool over the same database — what
    /// a crash followed by a reboot leaves.
    async fn restarted_store(&self) -> TestResult<Store> {
        Store::connect_and_migrate(&self.store_url).await
    }

    /// Registers an environment for the cleanup.
    fn track(&mut self, env_id: Uuid) {
        self.envs.push(env_id);
    }

    /// How many containers the engine holds for one environment.
    async fn containers_of(&self, env_id: Uuid) -> TestResult<usize> {
        let mut filters = std::collections::HashMap::new();
        filters.insert(
            "label",
            vec![aioverload_sandbox::isolation::LABEL_MANAGED.to_string()],
        );
        let containers = self
            .docker
            .list_containers(Some(
                bollard::query_parameters::ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await?;
        Ok(containers
            .iter()
            .filter(|summary| {
                summary
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get(aioverload_sandbox::isolation::LABEL_ENV))
                    == Some(&env_id.to_string())
            })
            .count())
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        // the launcher teardown pattern: a dedicated thread runs its own
        // runtime; removals are scoped to this stack's exact names and
        // environment labels
        let pg = self.pg.clone();
        let envs = std::mem::take(&mut self.envs);
        let done = std::thread::spawn(move || {
            let docker = match bollard::Docker::connect_with_defaults() {
                Ok(docker) => docker,
                Err(e) => {
                    eprintln!("reaching the engine for the idempotence cleanup failed: {e}");
                    return;
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                let _ = docker
                    .remove_container(
                        &pg,
                        Some(
                            bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                                .force(true)
                                .v(true)
                                .build(),
                        ),
                    )
                    .await;
                for env_id in envs {
                    let orchestrator = match Orchestrator::connect(
                        ToolsetCatalog::builtins(),
                        ServiceCatalog::builtins(),
                    )
                    .await
                    {
                        Ok(orchestrator) => orchestrator,
                        Err(_) => continue,
                    };
                    let _ = orchestrator.destroy_env(env_id).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the idempotence cleanup thread failed");
        }
    }
}

/// Pulls an image if the engine does not have it.
async fn pull_image(docker: &bollard::Docker, image: &str) -> TestResult<()> {
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image(image)
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling {image} failed: {e}"))?;
    }
    Ok(())
}

/// A minimal busybox manifest — small, cached, and `sh` is all the
/// assertions need.
fn manifest(name: &str) -> Manifest {
    Manifest {
        name: name.into(),
        owner: "idempotence-tests".into(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: vec![],
        limits: ResourceLimits {
            cpus: 1.0,
            memory_mb: 128,
            pids: 128,
        },
        network: NetworkPolicy::default(),
        bridge: None,
    }
}

/// Runs one idempotent exec and unwraps the outcome.
async fn exec_once(
    store: &Store,
    orchestrator: &Orchestrator,
    env_id: Uuid,
    command_id: Uuid,
    cmd: Vec<String>,
) -> Result<OpOutcome<aioverload_sandbox::exec::ExecOutcome>, OpsError> {
    ops::exec(store, orchestrator, env_id, command_id, cmd, None, None).await
}

/// Reads one workspace file through a plain (non-journaled) exec.
async fn read_file(
    orchestrator: &Orchestrator,
    env_id: Uuid,
    path: &str,
) -> TestResult<(i32, String)> {
    let container = orchestrator.primary_container(env_id).await?;
    let outcome = orchestrator
        .exec()
        .run_collect(&container, vec!["cat".into(), path.into()])
        .await?;
    Ok((
        outcome.exit_code,
        String::from_utf8_lossy(&outcome.stdout).into_owned(),
    ))
}

/// Double create: one environment, verbatim replay, honest conflicts,
/// replay across an instance restart, and create-after-destroy creating
/// again.
#[tokio::test]
async fn double_create_makes_one_environment() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    let base_manifest = manifest("idem-create");

    let first = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &base_manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(first.was_executed(), "the first create executes");
    let record = first.into_inner();
    assert_eq!(record.env_id, env_id, "the caller's id binds");

    // the redelivery: replayed verbatim, still one environment
    let replay = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &base_manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(!replay.was_executed(), "the redelivery replays");
    assert_eq!(
        replay.into_inner(),
        record,
        "the replayed record is byte-identical"
    );
    assert_eq!(
        stack.containers_of(env_id).await?,
        1,
        "one environment exists on the engine, whatever the redeliveries"
    );

    // an instance restart changes nothing: the record survives in Postgres
    let restarted = stack.restarted_store().await?;
    let after_restart = ops::create_env(
        &restarted,
        &stack.orchestrator,
        &base_manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(!after_restart.was_executed());
    assert_eq!(after_restart.into_inner(), record);

    // same id, different manifest: an honest conflict
    let mut other = manifest("idem-create");
    other.toolsets = vec!["node".into()];
    let conflict = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &other,
        creator,
        Some(env_id),
    )
    .await;
    assert!(
        matches!(conflict, Err(OpsError::Conflict(_))),
        "a different manifest conflicts: {conflict:?}"
    );

    // same id, different owner: an honest conflict too
    let foreign_owner = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &base_manifest,
        Uuid::now_v7(),
        Some(env_id),
    )
    .await;
    assert!(
        matches!(foreign_owner, Err(OpsError::Conflict(_))),
        "a different owner conflicts: {foreign_owner:?}"
    );

    // destroy, then create the same id again: get-or-create creates again
    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    let recreated = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &base_manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(
        recreated.was_executed(),
        "after a destroy the id is free: the create executes again"
    );
    assert_eq!(stack.containers_of(env_id).await?, 1);
    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Double exec: one effect, a verbatim replay (across an instance restart
/// too), and a conflict on the same id with a different command.
#[tokio::test]
async fn double_exec_runs_once_and_replays() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest("idem-exec"),
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;

    let command_id = Uuid::now_v7();
    let append = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo line >> /workspace/count.txt".to_string(),
    ];
    let first = exec_once(
        &stack.store,
        &stack.orchestrator,
        env_id,
        command_id,
        append.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(first.was_executed());
    assert_eq!(first.into_inner().exit_code, 0);

    // the redelivery replays: the effect happened once
    let replay = exec_once(
        &stack.store,
        &stack.orchestrator,
        env_id,
        command_id,
        append.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(!replay.was_executed(), "the redelivery replays");
    assert_eq!(replay.into_inner().exit_code, 0);
    let (_, content) = read_file(&stack.orchestrator, env_id, "/workspace/count.txt").await?;
    assert_eq!(content, "line\n", "the command ran exactly once");

    // a restart changes nothing: the journal is durable
    let restarted = stack.restarted_store().await?;
    let after_restart = exec_once(
        &restarted,
        &stack.orchestrator,
        env_id,
        command_id,
        append.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(!after_restart.was_executed());
    let (_, content) = read_file(&stack.orchestrator, env_id, "/workspace/count.txt").await?;
    assert_eq!(content, "line\n", "a restarted instance never re-runs");

    // same command id, different command: an honest conflict
    let conflict = exec_once(
        &stack.store,
        &stack.orchestrator,
        env_id,
        command_id,
        vec!["true".to_string()],
    )
    .await;
    assert!(
        matches!(conflict, Err(OpsError::Conflict(_))),
        "a different payload conflicts: {conflict:?}"
    );

    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Double copy, both directions: a replayed copy-in performs no second
/// execution (the journal never transitions again), and a replayed
/// copy-out returns what the caller originally read — even after the
/// environment changed the file.
#[tokio::test]
async fn double_copy_makes_one_effect() -> TestResult<()> {
    use aioverload_sandbox::exec::WorkspaceFile;
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest("idem-copy"),
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;

    // an agent-owned file: the agent can rewrite it between the two reads
    let write_v1 = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo v1 > /workspace/data.txt".to_string(),
    ];
    let written = ops::exec(
        &stack.store,
        &stack.orchestrator,
        env_id,
        Uuid::now_v7(),
        write_v1,
        None,
        None,
    )
    .await
    .map_err(|e| e.to_string())?;
    assert_eq!(
        written.into_inner().exit_code,
        0,
        "the agent writes its own file"
    );

    // copy-out: the replay returns the original read, not the current file
    let read_id = Uuid::now_v7();
    let first_read = ops::copy_out(
        &stack.store,
        &stack.orchestrator,
        env_id,
        read_id,
        vec!["data.txt".to_string()],
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(first_read.was_executed());
    let original = first_read.into_inner();
    assert!(String::from_utf8_lossy(&original[0].contents).contains("v1"));
    let write_v2 = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo v2 > /workspace/data.txt".to_string(),
    ];
    let rewritten = ops::exec(
        &stack.store,
        &stack.orchestrator,
        env_id,
        Uuid::now_v7(),
        write_v2,
        None,
        None,
    )
    .await
    .map_err(|e| e.to_string())?;
    assert_eq!(rewritten.into_inner().exit_code, 0);
    let (_, current) = read_file(&stack.orchestrator, env_id, "/workspace/data.txt").await?;
    assert!(current.contains("v2"), "the file changed since the read");
    let replayed_read = ops::copy_out(
        &stack.store,
        &stack.orchestrator,
        env_id,
        read_id,
        vec!["data.txt".to_string()],
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(!replayed_read.was_executed(), "the copy-out replays");
    assert_eq!(
        replayed_read.into_inner(),
        original,
        "the caller sees what its command saw, not the file of the moment"
    );

    // copy-in: the replay never re-executes — the journal row does not
    // transition again (the only uploading path is a Fresh begin, and the
    // begin arbiter is the one the exec test proves end to end)
    let copy_id = Uuid::now_v7();
    let files = vec![WorkspaceFile {
        path: "note.txt".into(),
        contents: b"original".to_vec(),
    }];
    let first = ops::copy_in(
        &stack.store,
        &stack.orchestrator,
        env_id,
        copy_id,
        files.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(first.was_executed());
    assert_eq!(first.into_inner(), 1);
    let journal = |store: &Store| {
        let store = store.clone();
        async move {
            sqlx::query("SELECT status, updated_at FROM commands WHERE command_id = $1")
                .bind(copy_id)
                .fetch_one(store.pool())
                .await
        }
    };
    let before: (String, chrono::DateTime<chrono::Utc>) = {
        let row = journal(&stack.store).await?;
        (
            sqlx::Row::get(&row, "status"),
            sqlx::Row::get(&row, "updated_at"),
        )
    };
    let replay = ops::copy_in(&stack.store, &stack.orchestrator, env_id, copy_id, files)
        .await
        .map_err(|e| e.to_string())?;
    assert!(!replay.was_executed(), "the copy-in replays");
    assert_eq!(replay.into_inner(), 1, "the stored count returns");
    let after: (String, chrono::DateTime<chrono::Utc>) = {
        let row = journal(&stack.store).await?;
        (
            sqlx::Row::get(&row, "status"),
            sqlx::Row::get(&row, "updated_at"),
        )
    };
    assert_eq!(
        before, after,
        "a replayed copy-in never touches the journal again — no second execution"
    );
    let (_, content) = read_file(&stack.orchestrator, env_id, "/workspace/note.txt").await?;
    assert_eq!(content, "original", "the uploaded file is there, once");

    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Double destroy: one effect, a replayed success, and `404` for a gone
/// environment — with a new command id or without one.
#[tokio::test]
async fn double_destroy_destroys_once_and_gone_is_404() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest("idem-destroy"),
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;

    let command_id = Uuid::now_v7();
    let first = ops::destroy(&stack.store, &stack.orchestrator, env_id, Some(command_id))
        .await
        .map_err(|e| e.to_string())?;
    assert!(first.was_executed(), "the first destroy executes");
    assert_eq!(
        stack.containers_of(env_id).await?,
        0,
        "the environment is gone"
    );

    // the redelivery replays the recorded success — not a 404
    let replay = ops::destroy(&stack.store, &stack.orchestrator, env_id, Some(command_id))
        .await
        .map_err(|e| e.to_string())?;
    assert!(!replay.was_executed(), "the redelivered destroy replays");

    // a new command id against the gone environment: 404, stably
    let gone = ops::destroy(
        &stack.store,
        &stack.orchestrator,
        env_id,
        Some(Uuid::now_v7()),
    )
    .await;
    assert!(
        matches!(gone, Err(OpsError::NotFound(_))),
        "already gone is a 404: {gone:?}"
    );
    // and without any command id: the same 404
    let plain_gone = ops::destroy(&stack.store, &stack.orchestrator, env_id, None).await;
    assert!(
        matches!(plain_gone, Err(OpsError::NotFound(_))),
        "the plain destroy says already gone too: {plain_gone:?}"
    );
    Ok(())
}

/// Two racing instances over one database: exactly one executes, the
/// other reports in-progress or replays — and the effect happens once.
#[tokio::test]
async fn two_racing_instances_execute_once() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest("idem-race"),
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;

    // two creates racing on fresh ids: one environment, one honest answer
    let race_env = Uuid::now_v7();
    stack.track(race_env);
    let race_manifest = manifest("idem-race-create");
    let (a, b) = tokio::join!(
        ops::create_env(
            &stack.store,
            &stack.orchestrator,
            &race_manifest,
            creator,
            Some(race_env)
        ),
        ops::create_env(
            &stack.store,
            &stack.orchestrator,
            &race_manifest,
            creator,
            Some(race_env)
        ),
    );
    let outcomes: Vec<_> = [a, b]
        .into_iter()
        .map(|outcome| outcome.map_err(|e| e.to_string()))
        .collect();
    let executed = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Ok(ok) if ok.was_executed()))
        .count();
    assert_eq!(
        executed, 1,
        "exactly one racing create executes: {outcomes:?}"
    );
    for outcome in &outcomes {
        match outcome {
            Ok(ok) => assert_eq!(ok.clone().into_inner().env_id, race_env),
            Err(e) => assert!(
                e.contains("being created by another instance") || e.contains("did not settle"),
                "the loser is an honest in-progress: {e}"
            ),
        }
    }
    assert_eq!(stack.containers_of(race_env).await?, 1);

    // two execs racing on one command id: one effect
    let command_id = Uuid::now_v7();
    let append = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo raced >> /workspace/race.txt".to_string(),
    ];
    let second_store = stack.restarted_store().await?;
    let (a, b) = tokio::join!(
        exec_once(
            &stack.store,
            &stack.orchestrator,
            env_id,
            command_id,
            append.clone()
        ),
        exec_once(
            &second_store,
            &stack.orchestrator,
            env_id,
            command_id,
            append.clone()
        ),
    );
    let mut executed = 0;
    let mut replayed_or_in_progress = 0;
    for outcome in [a, b] {
        match outcome {
            Ok(ok) if ok.was_executed() => executed += 1,
            Ok(_) => replayed_or_in_progress += 1,
            Err(OpsError::InProgress(_)) => replayed_or_in_progress += 1,
            Err(e) => panic!("a racing exec failed unexpectedly: {e:?}"),
        }
    }
    assert_eq!(executed, 1, "exactly one racing exec executes");
    assert_eq!(replayed_or_in_progress, 1);
    // settle the loser, then the stored result replays for everyone
    let settled = exec_once(
        &stack.store,
        &stack.orchestrator,
        env_id,
        command_id,
        append,
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(!settled.was_executed(), "the settled redelivery replays");
    let (_, content) = read_file(&stack.orchestrator, env_id, "/workspace/race.txt").await?;
    assert_eq!(content, "raced\n", "the effect happened exactly once");

    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    ops::destroy(&stack.store, &stack.orchestrator, race_env, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Crash and restart, both journals: a crashed creation is reconciled
/// against the engine (recreated when nothing exists, adopted when it
/// completed), and a command whose executor died mid-flight becomes a
/// terminal failure that replays honestly and never re-runs.
#[tokio::test]
async fn a_crash_reconciles_honestly() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();

    // a creation whose creator "crashed" before touching the engine
    let crashed_env = Uuid::now_v7();
    stack.track(crashed_env);
    let crashed_manifest = manifest("idem-crash-create");
    let manifest_json = serde_json::to_value(&crashed_manifest)?;
    let hash = ops::manifest_hash(&crashed_manifest);
    let began = stack
        .store
        .begin_create(crashed_env, creator, &manifest_json, &hash, Duration::ZERO)
        .await?;
    assert!(matches!(
        began,
        aioverload_sandbox::store::BeginCreate::Fresh
    ));
    // no engine work, no completion: the lease is already expired — the
    // redelivery reconciles and creates for real
    let reconciled = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &crashed_manifest,
        creator,
        Some(crashed_env),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(
        reconciled.was_executed(),
        "nothing existed on the engine: the takeover creates for real"
    );
    assert_eq!(stack.containers_of(crashed_env).await?, 1);

    // a creation whose creator "crashed" after the engine work completed
    let adopted_env = Uuid::now_v7();
    stack.track(adopted_env);
    let adopted_manifest = manifest("idem-crash-adopt");
    let began = stack
        .store
        .begin_create(
            adopted_env,
            creator,
            &serde_json::to_value(&adopted_manifest)?,
            &ops::manifest_hash(&adopted_manifest),
            Duration::ZERO,
        )
        .await?;
    assert!(matches!(
        began,
        aioverload_sandbox::store::BeginCreate::Fresh
    ));
    // the engine work completes, the completion write never happens
    let engine_record = stack
        .orchestrator
        .create_env_with_id(&adopted_manifest, creator, adopted_env)
        .await?;
    let adopted = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &adopted_manifest,
        creator,
        Some(adopted_env),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(
        !adopted.was_executed(),
        "the completed environment is adopted, not recreated"
    );
    assert_eq!(adopted.into_inner().env_id, engine_record.env_id);
    assert_eq!(
        stack.containers_of(adopted_env).await?,
        1,
        "adoption never doubles the environment"
    );

    // a command whose executor died mid-flight: reconciled to a terminal
    // failure, replayed honestly, never re-run
    let lost_command = Uuid::now_v7();
    let hash = "seeded-by-the-test";
    let began = stack
        .store
        .begin_command(lost_command, crashed_env, "exec", hash, Duration::ZERO)
        .await?;
    assert!(matches!(
        began,
        aioverload_sandbox::store::BeginCommand::Fresh
    ));
    // no completion: the lease is already expired — the redelivery must
    // not guess an outcome
    let reconciled = stack
        .store
        .begin_command(
            lost_command,
            crashed_env,
            "exec",
            hash,
            Duration::from_secs(60),
        )
        .await?;
    match reconciled {
        aioverload_sandbox::store::BeginCommand::ReplayFailure(error) => {
            assert!(
                error.contains("outcome is unknown"),
                "the reconciled failure is honest about the unknown outcome: {error}"
            );
        }
        other => panic!("an expired in-flight command reconciles terminally: {other:?}"),
    }
    // stable: every further redelivery replays the same terminal failure
    let again = stack
        .store
        .begin_command(
            lost_command,
            crashed_env,
            "exec",
            hash,
            Duration::from_secs(60),
        )
        .await?;
    assert!(
        matches!(
            again,
            aioverload_sandbox::store::BeginCommand::ReplayFailure(_)
        ),
        "a terminal failure is never re-run"
    );

    ops::destroy(&stack.store, &stack.orchestrator, crashed_env, None)
        .await
        .map_err(|e| e.to_string())?;
    ops::destroy(&stack.store, &stack.orchestrator, adopted_env, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// A transient engine error is not a disappearance: the get-or-create row
/// and the environment survive it untouched (no delete, no recreate),
/// while a genuine not-found still frees the id for a fresh creation.
#[tokio::test]
async fn a_transient_engine_error_never_frees_the_id() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    let manifest = manifest("idem-transient");
    let record = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?
    .into_inner();

    // an orchestrator whose engine is unreachable (nothing listens on
    // that port): every engine call fails with a connection error — a
    // transient failure, never a not-found
    let dead = Orchestrator::with_docker(
        bollard::Docker::connect_with_http("http://127.0.0.1:9", 5, bollard::API_DEFAULT_VERSION)
            .map_err(|e| format!("building the dead-engine client failed: {e}"))?,
        ToolsetCatalog::builtins(),
        ServiceCatalog::builtins(),
    );
    let verified = ops::create_env(&stack.store, &dead, &manifest, creator, Some(env_id)).await;
    match verified {
        Err(OpsError::Failed(message)) => assert!(
            message.contains("cannot be verified"),
            "a transient engine error is an honest retryable failure: {message}"
        ),
        other => panic!("a transient engine error must neither replay nor recreate: {other:?}"),
    }
    // nothing was freed and nothing recreated: against the real engine the
    // row still replays, and the environment is still there — once
    let replay = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(
        !replay.was_executed(),
        "the get-or-create row survived the transient engine error"
    );
    assert_eq!(replay.into_inner(), record, "the stored record is intact");
    assert_eq!(
        stack.containers_of(env_id).await?,
        1,
        "the environment was never recreated"
    );

    // a genuine not-found still follows the vanished path: destroy the
    // environment behind the store's back — the replay frees the id and
    // get-or-create creates again
    stack.orchestrator.destroy_env(env_id).await?;
    let recreated = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest,
        creator,
        Some(env_id),
    )
    .await
    .map_err(|e| e.to_string())?;
    assert!(
        recreated.was_executed(),
        "a genuine 404 frees the id: get-or-create creates again"
    );
    assert_eq!(stack.containers_of(env_id).await?, 1);
    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// A bridge-carrying manifest is persisted redacted (ADR-0019): the
/// get-or-create row never holds the secret values — only the variable
/// names — while the conflict hash still covers the full manifest, so
/// get-or-create identity is unaffected. The credentials in this fixture
/// are generated, test-only values — never real secrets.
#[tokio::test]
async fn a_bridge_manifest_is_stored_redacted() -> TestResult<()> {
    use aioverload_sandbox::manifest::BridgeSpec;
    use aioverload_sandbox::toolsets::PYTHON_UV;

    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    let mut manifest = manifest("bridge-stored");
    manifest.bridge = Some(BridgeSpec {
        image: PYTHON_UV.image.into(),
        command: vec![
            "python3".into(),
            "-m".into(),
            "http.server".into(),
            "9000".into(),
        ],
        env: std::collections::BTreeMap::from([
            (
                "NATS_URL".to_string(),
                "nats://bridge:test-only-fake@nats:4222".to_string(),
            ),
            ("API_KEY".to_string(), "test-only-fake-key".to_string()),
        ]),
    });

    let created = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest,
        creator,
        Some(env_id),
    )
    .await?;
    assert!(created.was_executed(), "the group is realized");
    assert_eq!(
        stack.containers_of(env_id).await?,
        2,
        "the toolset container and the bridge container"
    );

    // the stored manifest never holds the secret values
    let stored: Option<(serde_json::Value,)> =
        sqlx::query_as("SELECT manifest FROM environments WHERE env_id = $1")
            .bind(env_id)
            .fetch_optional(stack.store.pool())
            .await?;
    let stored = stored
        .map(|(manifest,)| manifest)
        .expect("the get-or-create row exists");
    let text = stored.to_string();
    assert!(
        text.contains("NATS_URL") && text.contains("API_KEY"),
        "the variable names survive for operators: {text}"
    );
    assert!(
        !text.contains("test-only-fake"),
        "no secret value is ever persisted: {text}"
    );
    assert!(
        text.contains(aioverload_sandbox::manifest::REDACTED),
        "the values are the redaction marker: {text}"
    );

    // the replay is unaffected: same id, same manifest answers the record
    let replay = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest,
        creator,
        Some(env_id),
    )
    .await?;
    assert!(
        !replay.was_executed(),
        "the same manifest replays the stored record"
    );

    // the conflict hash covers the full manifest: same id with a different
    // secret is an honest conflict, never a silent replay
    let mut different = manifest.clone();
    different
        .bridge
        .as_mut()
        .expect("the bridge spec")
        .env
        .insert("API_KEY".to_string(), "test-only-fake-key-2".to_string());
    let conflict = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &different,
        creator,
        Some(env_id),
    )
    .await;
    assert!(
        matches!(conflict, Err(OpsError::Conflict(_))),
        "a different secret under the same id conflicts: {conflict:?}"
    );
    Ok(())
}

/// The declarative per-toolset env (ADR-0020's follow-up) is non-secret
/// metadata: it persists unredacted in the get-or-create row, the conflict
/// hash covers it, and the planned container really carries the value —
/// proven here by a live `printenv` inside the created environment.
#[tokio::test]
async fn a_toolset_env_manifest_persists_plainly_and_reaches_the_container() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let creator = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    stack.track(env_id);
    let mut manifest = manifest("toolset-env-stored");
    manifest.toolset_env.insert(
        "shell".to_string(),
        std::collections::BTreeMap::from([("DEPLOYMENT_ID".to_string(), "dep-test".to_string())]),
    );

    let created = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &manifest,
        creator,
        Some(env_id),
    )
    .await?;
    assert!(created.was_executed(), "the environment is realized");

    // the value reaches the toolset container's environment
    let container = stack.orchestrator.primary_container(env_id).await?;
    let outcome = stack
        .orchestrator
        .exec()
        .run_collect(&container, vec!["printenv".into(), "DEPLOYMENT_ID".into()])
        .await?;
    assert_eq!(
        outcome.exit_code, 0,
        "printenv finds the variable: {outcome:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&outcome.stdout).trim(),
        "dep-test",
        "the container carries the manifest's value"
    );

    // the stored manifest keeps the value plainly — non-secret metadata is
    // never redacted
    let stored: Option<(serde_json::Value,)> =
        sqlx::query_as("SELECT manifest FROM environments WHERE env_id = $1")
            .bind(env_id)
            .fetch_optional(stack.store.pool())
            .await?;
    let text = stored
        .map(|(manifest,)| manifest.to_string())
        .expect("the get-or-create row exists");
    assert!(
        text.contains("dep-test"),
        "the value persists unredacted: {text}"
    );

    // the conflict hash covers the field: same id, different value conflicts
    let mut different = manifest.clone();
    different.toolset_env.insert(
        "shell".to_string(),
        std::collections::BTreeMap::from([("DEPLOYMENT_ID".to_string(), "dep-other".to_string())]),
    );
    let conflict = ops::create_env(
        &stack.store,
        &stack.orchestrator,
        &different,
        creator,
        Some(env_id),
    )
    .await;
    assert!(
        matches!(conflict, Err(OpsError::Conflict(_))),
        "a different toolset_env under the same id conflicts: {conflict:?}"
    );

    ops::destroy(&stack.store, &stack.orchestrator, env_id, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
