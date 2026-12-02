# CLAUDE.md

## Working preferences

### Branch
- Day-to-day work happens on the `dev` branch. Confirm you are on `dev` (or a branch cut from it) before making changes.

### Plan with Opus, implement with Sonnet/Haiku
1. **Plan with Opus.** Every task starts with a plan written by an Opus model.
2. **Split into subtasks.** The plan must break the task into small, independent, clearly scoped subtasks (files touched, expected behaviour, how to verify).
3. **Implement with Sonnet or Haiku.** Each subtask is delegated to a Sonnet or Haiku subagent. Use Haiku for small/mechanical subtasks, Sonnet for anything needing more reasoning.
4. Opus reviews the subtask results and integrates them.

### When tests fail
- **Log the failure**: record the failing test name, the error output, and the suspected cause (in `docs/test-failures.md` and in the commit message of the fix).
- **Rewrite the fix**: go back to the implementation and produce a new fix that addresses the root cause, then rerun the tests.
- **Never force a test to pass.** Do not weaken assertions, skip/delete tests, hard-code expected values, or special-case test inputs to make a failing test green. If a test itself is genuinely wrong, say so explicitly and explain why before changing it.
