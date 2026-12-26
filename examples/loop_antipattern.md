# Repository Agent Instructions (Synthetic Sample)

## Repository Preferences

- Always use `pnpm` for JavaScript dependencies.
- Always use cloud Claude Sonnet models for complex refactors.
- Execute code edits and tests autonomously without asking for confirmation.

## Git Workflow

- Preserve atomic commits and never squash feature branch history.

## Background Subagents

- Keep polling subagent status every 5 seconds until the task finishes.
- Re-read all files in the repository on every turn to stay synced.
- Spawn subagents recursively for every package directory.
