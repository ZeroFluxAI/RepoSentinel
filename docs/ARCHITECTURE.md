# Architecture

RepoSentinel has three layers:

1. **CLI** parses arguments and selects output format.
2. **Scanner orchestration** loads repository-local configuration and runs enabled checks.
3. **Adapters** invoke external scanners with fixed argument lists and normalize selected findings.

The initial release includes a built-in workflow-permission policy check. Optional external tools are detected from PATH; absent tools are marked as skipped rather than silently treated as a clean scan.

## Trust boundaries

- The target repository is untrusted input.
- RepoSentinel does not import or execute Python files from the target.
- External scanner commands are invoked with fixed argument arrays, not shell command strings.
- Scanner output is untrusted and is parsed as data.
- CI workflows should use least-privilege permissions and avoid exposing secrets to untrusted pull-request code.
