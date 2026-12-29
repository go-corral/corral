# Agent reference

corral supports Claude Code, pi, opencode, and Mistral Vibe. All four use the same sandbox, policy rules, providers, and config layers.

## Select an agent

| Method                                                            | Behavior                                                                        |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `agent: claude`, `agent: pi`, `agent: opencode`, or `agent: vibe` | Selects the default agent. The default is `claude`.                             |
| `corral run pi`, `corral run opencode`, or `corral run vibe`      | Overrides `agent` for one launch.                                               |
| `corral sync pi` or `corral sync opencode`                        | Installs the bare-agent warning; see [Bare-agent warning](#bare-agent-warning). |
| `corral sync vibe`                                                | Registers Vibe's policy hooks.                                                  |
| `corral doctor`                                                   | Reports readiness for every supported agent; it takes no agent argument.        |

Arguments for the agent go after `--`, for example `corral run pi -- --help`.

## Compare enforcement and state

|                          | Claude Code                                             | pi                                         | opencode                                              | Vibe                             |
| ------------------------ | ------------------------------------------------------- | ------------------------------------------ | ----------------------------------------------------- | -------------------------------- |
| In-session policy        | Hooks registered in `settings.json`                     | Read-only policy extension loaded by `run` | Read-only policy plugin loaded by `run`               | Hooks registered in `hooks.toml` |
| `corral sync`            | Merges corral's hook registrations into `settings.json` | Installs the bare-agent warning extension  | Installs the bare-agent warning plugin                | Registers four policy hooks      |
| Default config directory | `~/.claude`                                             | `~/.pi/agent`                              | `~/.config/opencode`                                  | `$VIBE_HOME` or `~/.vibe`        |
| Config relocation        | `CLAUDE_CONFIG_DIR`                                     | `PI_CODING_AGENT_DIR`                      | `OPENCODE_CONFIG_DIR`                                 | `VIBE_HOME`                      |
| Startup update behavior  | Depends on install method                               | `PI_OFFLINE=1` disables update checks      | `OPENCODE_DISABLE_AUTOUPDATE=1` disables update check | `VIBE_ENABLE_AUTO_UPDATE=false`  |

`corral run` warns when the selected agent's corral files are missing or stale. Run `corral sync` for the affected agent.

## Bare-agent warning

An agent launch that did not start through `corral run` is not sandboxed. `corral sync` installs a persistent warning for that case:

| Agent       | Installed by `corral sync`                                                                                        | Behavior in a bare session                                                                                                                                                                     |
| ----------- | ----------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude Code | `UserPromptSubmit` hook merged into `settings.json`                                                               | Warns once on the first prompt; resubmit the prompt to continue unsandboxed.                                                                                                                   |
| pi          | `corral-presence.ts` in pi's global extensions directory                                                          | Warns once when pi starts without corral.                                                                                                                                                      |
| opencode    | `corral-presence.js` in `<config directory>/plugins/`, by default `~/.config/opencode/plugins/corral-presence.js` | Replaces the first prompt of each session with a warning that names `corral run opencode`; the model relays the warning and the user resubmits the prompt. A subagent session gets no warning. |
| Vibe        | `pre_agent` hook registered in `hooks.toml`                                                                       | Blocks the first user prompt once and names `corral run vibe`; `CORRAL_PRESENCE_ACK=1` silences only the warning.                                                                              |

The prompt hook will not prevent using the session, it's just a warning.

## Outside the sandbox

corral cannot sandbox everything. These features stay outside the sandbox; run them outside corral:

- Claude Code's background updater and `claude update` cannot replace the read-only native-installer tree from inside the sandbox. Update Claude Code outside corral, or set `DISABLE_AUTOUPDATER=1` through `providers.env.set` to silence the updater notice. npm installations elsewhere are unaffected.
- Without `--standalone`, opencode sends its work to a shared background service that runs outside the sandbox, so `corral run opencode` adds `--standalone`. The commands `serve`, `service`, `mcp add`, `plugin add`, `plugin remove`, `upgrade`, `uninstall`, `pair`, `debug paths`, and `debug heap-dump` reject `--standalone` with opencode's usage error, so run them without corral.
- `corral run vibe` rejects `--agent-socket` before the first `--` in the combined configured and user arguments, because it can run tools outside the sandbox. Vibe's release dialog fails in the sandbox and ends the session: select `Continue with current version` and update Vibe outside the sandbox.
- corral does not cover `vibe-acp` or Vibe Desktop, and leaves Vibe's `[sandbox]` setting unchanged.

## Deny format

If a tool call is denied, the block message follows a fixxed format:

```text
blocked by corral policy [hook:<rule>]: <reason>. Fix: <fix text>
```

- `[hook:<rule>]` describes the layer and the rule that fired: `always-blocked`, `blocked-path`, `ai-ignore`, `bash`, `path-pattern`, or `secret-scan`.
- `Fix:` describes the setting that the agent proposes to the user.

Claude Code receives the text as `permissionDecisionReason` of the `PreToolUse` decision. The pi and opencode extensions show the stderr line as the block reason. The stderr line has the same text after the prefix `corral: `.

When corral cannot check a call, the message is `None. Corral could not check this call, so it blocked it. Tell the user the error.`

When a call ran but corral hid its output, the replacement output has this format:

```text
output withheld by corral policy [hook:<rule>]: <reason>. The call ran. Fix: <fix text>
```

For the fix of each rule, see [The hook blocked my command](../how-to/troubleshooting.md#the-hook-blocked-my-command) and [A tool output is withheld](../how-to/troubleshooting.md#a-tool-output-is-withheld).

## Claude Code

`corral sync` registers `PreToolUse`, `PostToolUse`, `SessionStart`, and `UserPromptSubmit` commands in Claude Code's `settings.json`. It preserves other settings and does nothing when corral's entries are already current. See [Bare-agent warning](#bare-agent-warning) for the missing-binary behavior.

corral binds the Claude config directory read-write so account and session state
persist. Policy prevents the agent from editing enforcement settings, registered
hook scripts, and other protected control files through tool calls.

Claude Code also uses these paths outside its config directory:

- `~/.claude.json` on Linux and macOS;
- `~/.claude.json.*` and `~/Library/Caches/claude-cli-nodejs` on macOS;
- `~/.local/share/claude` for native-installer binaries and resources.

corral grants these only for Claude Code. The native-installer tree is read-only, so the updater cannot replace it from inside the sandbox; see [Outside the sandbox](#outside-the-sandbox).

### Claude Code settings

| Config key                         | Default | Effect inside the sandbox                                                                                                                    |
| ---------------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `agents.claude.claudeaiConnectors` | `false` | Prevents loading claude.ai account connectors.                                                                                               |
| `agents.claude.telemetry`          | `false` | Disables operational telemetry.                                                                                                              |
| `agents.claude.errorReporting`     | `false` | Disables Sentry error reporting.                                                                                                             |
| `agents.claude.feedbackSurvey`     | `false` | Disables session-quality surveys.                                                                                                            |
| `agents.claude.attributionHeader`  | `true`  | Keeps Claude Code's system-prompt attribution block. Set `false` for a local model or gateway that should omit it.                           |
| `agents.claude.agentView`          | `false` | Disables [agent view](https://code.claude.com/docs/en/agent-view). Its background sessions cannot outlive the sandbox.                       |
| `agents.claude.args`               | `[]`    | Arguments passed to `claude` on every `corral run`, before the arguments after `--`. See [`agents.<agent>.args`](config.md#agentsagentargs). |

`corral validate` reports the connector, telemetry, error-reporting, survey, and
agent view settings, and the configured arguments. See
[`agents.claude`](config.md#agentsclaudeclaudeaiconnectors) for the environment
variables corral sets.

Claude Code's fullscreen TUI can replace the terminal screen containing corral's
startup banner. Unless `settings.json` contains `"tui": "default"`, corral warns
before launch. Run `/tui default` in Claude Code to keep the banner in scrollback,
or use `--yes` when you have reviewed the warning and do not need the pause.

## pi and opencode

pi and opencode have no built-in sandbox. For each `corral run pi` or `corral run opencode`, corral mounts a read-only policy extension (pi) or plugin (opencode) that exists only for that corral-launched session. It checks tool calls, tool results, and prompts, and sends each event to the sidecar.

### Arguments and environment

`agents.pi.args` and `agents.opencode.args` add arguments passed to the agent on every run. See [`agents.<agent>.args`](config.md#agentsagentargs).

corral sets `PI_OFFLINE=1` for pi and `OPENCODE_DISABLE_AUTOUPDATE=1` for opencode. pi's startup version and package checks can invoke git over SSH while `~/.ssh` remains masked. To enable the checks or updates deliberately, override the variable with `providers.env.set`:

```yaml
providers:
  env:
    set:
      - name: PI_OFFLINE
        value: ""
```

corral reserves `PI_CODING_AGENT_DIR`, `PI_CODING_AGENT_SESSION_DIR`, `OPENCODE_CONFIG_CONTENT`, and `OPENCODE_CONFIG_DIR`: `providers.env.set` cannot change them.

### pi

pi loads the policy extension `corral-policy.ts` through the `-e` flag.

corral requires pi 0.86.0 or later. The policy extension adds the sandbox note to pi's system prompt as a section. pi stores this section once per session.

By default, corral binds the `~/.pi` directory read-write. pi keeps most account,
session, extension, and tool state under `~/.pi/agent`, while some tooling writes
siblings under `~/.pi`. Policy protects the global extensions directories against
agent edits while leaving account and session state writable.

If `PI_CODING_AGENT_DIR` is set, corral binds that directory instead. It forwards
`PI_CODING_AGENT_DIR` and `PI_CODING_AGENT_SESSION_DIR` from the host and does not allow
`providers.env.set` to replace them. The sandbox therefore uses the locations selected
by the host process.

### opencode

corral supports opencode 2.x. A policy plugin is placed at `~/.cache/corral/opencode-policy/index.js` and activated it `OPENCODE_CONFIG_CONTENT`. If `OPENCODE_CONFIG_CONTENT` is aleady set, corral merges its plugin into that value. The value must be strict JSON without comments.

The plugin maps opencode's tools to the names that the policy rules use. For example, `shell` is checked as `Bash` and `read` as `Read`. A `patch` call is checked as one write per file in the patch.

#### opencode directories

| Path                                           | Grant                   | Content                                   |
| ---------------------------------------------- | ----------------------- | ----------------------------------------- |
| `$OPENCODE_CONFIG_DIR` or `~/.config/opencode` | read-write              | Config, plugins, and instructions         |
| `~/.local/share/opencode`                      | read-write              | Sessions database, credentials and logs   |
| `~/.opencode/bin`                              | read-only, when present | Binary and shim of the official installer |

corral does not bind `~/.local/state/opencode` and `~/.cache/opencode`. These directories could share state outside the sandbox, the private-home contains sandboxed versions.

The following files are protected, writes and edits in tool calls will be prohibited:

- In the config directory: `opencode.json`, `opencode.jsonc`, `cli.json`, `service.json`, and the `plugin` and `plugins` directories.
- In any project: the `.opencode` directory itself, the `plugin` and `plugins` directories and the `cli.json` and `service.json` files in it, and every file named `opencode.json` or `opencode.jsonc`. opencode loads plugins from these locations.

#### opencode server and arguments

Without `--standalone`, opencode sends its work to a shared background service outside the sandbox (see [Outside the sandbox](#outside-the-sandbox)). So `corral run opencode` adds `--standalone`, except when the command is `acp`. It rejects `--server` in `agents.opencode.args` and after `--`. It also rejects `--no-standalone`, `--standalone=<value>`, and `--standalone` followed by `false`, `no`, `off`, or `0` before the first `--`.

```text
corral run opencode -- run hello    ->  opencode run hello --standalone
corral run opencode -- acp          ->  opencode acp
```

opencode takes only root flags before a subcommand, so the list accepts only root flags such as `--print-logs` and `-c`. Set the model with `model` in `opencode.json`. `--model` is a flag of `run`.

## Vibe

corral supports Mistral Vibe 3.2.4 and later. Run `corral sync vibe` to turn on the policy checks. See [the command reference](commands.md#corral-sync) for registration, repair, and removal.

The hook maps `file_system.bash` and `process.start` to `Bash`, `file_system.read_file` to `Read`, `file_system.write_file` to `Write`, and `file_system.edit` and `file_system.search_replace` to `Edit`. MCP, connector, and plugin tools use the corresponding policy MCP names. A denied call returns a Vibe JSON object with `decision` set to `deny` and the policy reason in `reason`. The post-tool hook scans output except for the four file tools; their paths and content are checked before the call.

### Vibe directories

corral creates the config directory when absent and binds it read-write.

| Path                      | Grant                   | Content                                                   |
| ------------------------- | ----------------------- | --------------------------------------------------------- |
| `$VIBE_HOME` or `~/.vibe` | read-write              | Config, hooks, sessions, API keys, sign-in data, and logs |
| `~/.local/share/uv`       | read-only, when present | uv tool data                                              |
| `~/.local/bin`            | read-only, when present | User-installed tools                                      |

In every agent session, policy blocks writes and recursive deletes of `hooks.toml`, `config.toml`, `trusted_folders.toml`, `config.d/`, and `plugins/` in Vibe's home and in a project's `.vibe` directory. The `skills/`, `prompts/`, and `agents/` directories remain writable.

### Vibe environment and arguments

`corral run vibe` sets `VIBE_EXPERIMENTAL_SHARED_APP_SERVER=0`, `VIBE_ENABLE_AUTO_UPDATE=false`, and `VIBE_ENABLE_TELEMETRY=false` by default. See [Vibe configuration](config.md#agentsvibe) for telemetry, arguments, and the updater override. `corral run vibe` rejects `--agent-socket` before the first `--` in the combined configured and user arguments; see [Outside the sandbox](#outside-the-sandbox).

### Vibe sign-in

On Linux, a sandboxed Vibe does not see a sign-in that Vibe stored in the system keyring outside the sandbox. Sign in again inside the sandbox. Without a keyring, Vibe stores the sign-in in `$VIBE_HOME/oidc_tokens.json`, which later sessions can read.

As the alternative, set an API key: write `MISTRAL_API_KEY` to `$VIBE_HOME/.env`, or add the variable to [`providers.env.passthrough`](config.md#providersenv).

### Vibe limits

- Text that the agent sends to a running process is not checked as a shell command. The sandbox still limits the process.
- The output scan covers only what Vibe sends to the hook. For MCP tools, Vibe leaves out embedded resources, and for a failed call everything except the error message. A credential in these parts reaches the model.
- A `~name` path is denied, and so is a read or write path with whitespace around it. The agent can use an absolute path or `~/`.
- Vibe also loads `.vibe/hooks.toml` from a directory that you pass with `--add-dir` or `--workdir`. A hook there with the name of a corral hook replaces corral's hook, and corral does not warn about it.
