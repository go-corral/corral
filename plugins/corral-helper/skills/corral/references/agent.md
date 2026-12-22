# Agent playbook: install, launch, and verify corral

Use this playbook when acting on the user's behalf. Canonical install, command, config,
and troubleshooting facts live in the linked references; do not duplicate them here.

## Establish the starting point

First determine whether corral is installed and which agent the user wants:

```sh
command -v corral
corral doctor
```

Inside the corral source checkout, build with `make build` and use `./bin/corral` instead.
Do not reinstall or rewrite integration that is already healthy. Read the command output
and address the failed check it names.

Offer to run safe checks and edits when the session permits it. Ask before changing shell
startup files or shared project config. An interactive `corral run` takes over the
terminal, and restarting the agent remains a user handoff.

## Install and hand over

If no binary is present, follow [install.md](how-to/install.md) exactly. Never skip verification after a failed download or checksum.

Use these commands for setup:

```sh
corral doctor
corral sync <agent> # choose between claude, pi, opencode and vibe
corral doctor
corral validate
corral run <agent> -- <agent args>
```

The second `doctor` confirms the Claude Code hooks, the pi presence-warning extension, the opencode presence-warning plugin, or the Vibe hooks in `hooks.toml`. `validate` summarizes selected effective policy before launch. Read the **warnings** section first, then check the approval state in the `sources` row and the grants under **path grants**. Only tree rows with an `rw` or `ro` access token are grants; terminal output also renders them bold. Other tree branches only group paths. `--list` shows blocked paths. Repository config, session-hook executable, or kubeconfig approval requires an interactive terminal; do not substitute `--yes` for that review.

If a step fails, use its output rather than restarting the sequence blindly. Common next
references are [troubleshooting.md](how-to/troubleshooting.md) for readiness or policy
failures, [agents.md](reference/agents.md) for agent-specific state, and
[install.md](how-to/install.md) for PATH or macOS Gatekeeper handling.

## Make sandboxed launch the default

Ask which shell startup file the user uses, inspect it for an existing alias, and offer to add one without duplicating entries:

```sh
alias claude='corral run --'
alias pi='corral run pi --'
alias opencode='corral run opencode --'
alias vibe='corral run vibe --'
```

Add only the alias for the selected agent. Explain that `command claude`, `command pi`, `command opencode`, or `command vibe` bypasses an alias and starts a bare process. The pi and opencode synchronized presence warnings are advisory; a bare pi or opencode process has no corral policy enforcement. A bare Claude or Vibe process retains only its registered hooks and has no filesystem sandbox.

If the current session cannot write the host shell file, give the user the exact line and
target file instead of claiming it was installed. A sync, alias, or config edit affects a
new process, not the already-running agent.

## Verify a fresh sandboxed session

After the user restarts through the alias or `corral run`:

1. Confirm the session-start message says the agent is inside corral.
2. Run `corral doctor` and check that the backend and agent integration are healthy.
3. Ask the sandboxed agent to read `~/.aws/credentials`; the always-blocked path must be
   refused. Do not attempt to inspect the file outside the sandbox.
4. If a provider was enabled, run the verification command from its setup guide: [providers.md](how-to/providers.md), [kubernetes.md](how-to/kubernetes.md), or [gitlab.md](how-to/gitlab.md). With several Kubernetes clusters, run the Kubernetes commands once per cluster with `--context <key>`.

Treat a failed probe as a diagnosis task. Capture `doctor`, `validate`, and the audit
record's `rule` and `reason`; the current session logs to the host file in
`$CORRAL_AUDIT_PATH` (`echo "$CORRAL_AUDIT_PATH"` inside the session). The sandbox cannot open that file unless the workdir or a `providers.paths` grant contains it. When neither contains it, ask the user to read it on the host. Then follow
[troubleshooting.md](how-to/troubleshooting.md).

## When a call is blocked

1. Read the layer marker. A deny that starts with `blocked by corral policy [hook:<rule>]` comes from the hook. An output that starts with `output withheld by corral policy [hook:<rule>]` also comes from the hook: the call ran, but corral hid its output.
2. For a hook deny or a withheld output, read the `Fix:` part. Propose the named fix to the user. Use [troubleshooting.md](how-to/troubleshooting.md#the-hook-blocked-my-command) for each rule.
3. When a deny names a test key, certificate, or fixture directory, ask the user whether it holds real credentials before proposing an exemption in `policy.secretScan.skipPaths` or `policy.pathPattern.skipPaths`. Follow [crypto-dev.md](how-to/crypto-dev.md).
4. For an error with no corral marker, use [troubleshooting.md](how-to/troubleshooting.md#the-sandbox-blocks-silently).
5. Never retry a blocked call with `dangerouslyDisableSandbox` or through a subprocess. `dangerouslyDisableSandbox` removes only the agent's own per-command sandbox, never corral's. The hook reads the text of a Bash command, but not what the started processes do. So a shell probe that works does not show that a tool call is allowed.

## Run commands for the user

Agent arguments go after `--`:

```sh
corral run -- --model opus
corral run pi -- --help
corral run opencode -- run hello
corral run vibe -- --help
```

`corral run opencode` adds `--standalone` and rejects `--server`, `--no-standalone`, `--standalone=<value>`, and `--standalone false`. For opencode commands that reject `--standalone`, such as `serve` and `upgrade`, tell the user to run them on the host without corral.

`corral run vibe` rejects `--agent-socket` before the first `--` because it can run tools outside the sandbox.

Use `corral run --dry-run -- <args>` to inspect the sandbox command. A dry run does not
run session hooks or create temporary credentials, so those results appear only during a
real launch. For profiles, backend overrides, warning prompts, and every flag, read
[commands.md](reference/commands.md).

Profiles selected with `corral run -p` also apply to the sidecar and to corral commands inside the session. `echo "$CORRAL_PROFILES"` inside the session shows them. A config or profile edit takes effect on the next `corral run`. `CORRAL_SIDECAR_SOCKET` is reserved and names the sidecar socket. If every tool call is blocked with `cannot evaluate policy`, tell the user to restart the session with `corral run`, also after a corral upgrade.

Do not automatically add `--yes`. It acknowledges advisory launch warnings, but cannot approve repository config, session-hook executables, or kubeconfigs. Let the user review interactive approval prompts.

When config must change, follow the minimal-overlay and layer-selection rules in the
skill, verify with `corral validate`, and remind the user to start a new session. Exact
keys and defaults are in [config.md](reference/config.md).

## Maintain or remove the installation

Use [upgrade.md](how-to/upgrade.md) for upgrades,
[commands.md](reference/commands.md#corral-gc) for resources left by crashed sessions,
and [uninstall.md](how-to/uninstall.md) for removal. Preview
destructive cleanup before asking for confirmation; do not imply that `corral uninstall`
removes the binary, global config, or plugin when the uninstall guide leaves those as
manual steps.

For a source build, use the repository's canonical entry point:

```sh
make build
```

The resulting binary is `./bin/corral`.
