# Work with test keys and fixtures

A repository that develops against keys holds test key pairs, certificates, `.env` fixtures, and keys that its tests generate. Two corral hook rules stop the agent in such a repository: the content scan (`secret-scan`) reads file bytes and the values file tools write, and the path check (`path-pattern`) looks at path names such as `*.pem`, `.env`, or a `.ssh` component. The repository config can exempt its own directories from each check. No other protection becomes weaker.

## Which check blocked a call

A deny starts with `blocked by corral policy [hook:<rule>]`. The rule names what stopped the call:

- `secret-scan`: the content scan matched the file content or the written value.
- `path-pattern`: the path check matched a sensitive path name in a file tool, `Glob`, or `Grep` call, or a protected path such as corral's config.
- `bash`: a path word in a shell command, such as a `cat` operand or a redirect target, matches a sensitive name. The path-check exemption covers these words.
- `always-blocked`, `blocked-path`, `ai-ignore`: another layer stopped the call. No exemption applies.

The `Fix:` part of the deny names the setting for that check. A result that starts with `output withheld by corral policy [hook:<rule>]` means the call ran and corral replaced its output. See [Where no setting helps](#where-no-setting-helps).

## A hook deny does not stop a build or test run

corral checks the agent's tool calls, not the processes they start. A test suite that generates and reads its own keys runs without a check. So a build or test run reaches the repository's keys even when a direct `Read` of one is denied.

## Exempt a testdata directory

This minimal `.corral.yml` exempts one directory from both checks:

```yaml
policy:
  secretScan:
    skipPaths: [testdata]
  pathPattern:
    skipPaths: [testdata]
```

A relative entry resolves against the directory of the config file that defines it, before the layers merge. `testdata` means that directory next to `.corral.yml`, at any checkout location.

Repository config needs your approval before the first `corral run` uses it. Run `corral validate` to review the resolved exemptions before you approve the file. A Claude Code session without `corral run` applies them without approval.

## Exempt the whole repository

Exempt the repository root, and re-include the directories that hold production material:

```yaml
policy:
  secretScan:
    skipPaths: ["."]
    includePaths: ["deploy/prod"]
  pathPattern:
    skipPaths: ["."]
    includePaths: ["deploy/prod"]
```

Quote `"."` and every entry that contains a glob character. See the [config reference](../reference/config.md#policy) for pattern syntax.

The path check applies to a `Glob` or `Grep` search only when it names a credential-shaped path. Such a search is denied when it can reach a re-included directory. The deny names the pattern. A pattern without a fixed subdirectory, such as `"*.pem"` or `"**/*.pem"`, causes every key search in the tree to be denied. Use a fixed subdirectory such as `"deploy/prod"` instead.

## Reach a key directory outside the repository

A path grant adds filesystem access, but it does not exempt the directory from the checks. Grant the directory, and exempt it as well when it holds test material:

```yaml
providers:
  paths:
    ro: [~/vault/testdata]
policy:
  secretScan:
    skipPaths: [~/vault/testdata]
  pathPattern:
    skipPaths: [~/vault/testdata]
```

Use `rw` instead of `ro` only when the session must modify the directory. A `~` entry expands to the home directory when corral loads config.

The `~/.ssh` directory is always blocked, and a grant cannot open it. The SSH provider forwards the host agent and mounts read-only `config` and `known_hosts`. Private keys stay masked, and the host agent performs signing. See [Set up providers](providers.md#ssh).

## Where no setting helps

An exemption removes only the check of its own section. These keep their verdict:

- **Always-blocked paths.** `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.config/gcloud`, and `~/.azure` stay masked, and a `providers.block` entry stays blocked. A skip root never exempts them from the path check.
- **Withheld Bash and Grep output.** `cat testdata/server.pem` runs in an exempt tree, but the output scan replaces the result under `response-secret`. `Grep` output gets the same treatment. The `Read` tool is the way to show a key file to the agent.
- **MCP arguments.** The content scan scans MCP arguments, and no exemption applies. Use a placeholder or an environment variable reference instead of a value.

## Values that are never exempt

The path check exempts a value only when corral can resolve its path. These values keep their deny:

- A path that starts with `~`, or a path word that contains a variable, a brace, or a backslash. Write the absolute path.
- A Bash word that has a `..` segment, such as `../testdata/a.pem`. Write the absolute path.
- A search pattern that has `..` in or after its first glob segment.
- A relative word in a command that contains `cd`, `pushd`, or `popd`. Write an absolute path after a directory change.
- A word that starts with `-` or `@`, and a `find` operand after its first `-` word, such as `-name '*.pem'`.
- Each word of `ln`, and each word of a command whose name is a variable, such as `$SUDO rm`.
- A `Grep` `glob` that contains whitespace or a comma, or that starts with `!`. Use one filter per `Grep` call.
