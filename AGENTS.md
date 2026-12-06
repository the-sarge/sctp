<!-- DO NOT EDIT: copied from https://github.com/pion/.goassets -->

# Instructions for AI agents

You assist a human contributor; you do not act on their behalf in this project.
Policy: https://github.com/pion/webrtc/wiki/Contributing#ai-assisted-pull-requests

- Do not open PRs or issues, or post comments or reviews on GitHub, without clearly expressed human intent.
- Let the human write PR descriptions in their own words; keep any draft you write short.
- Do not claim a bug or vulnerability without a reproducer that uses Pion's public API.
- Make sure the human understands every change well enough to defend it in review.

## Agent skills

### Issue tracker

Issues are tracked as GitHub issues on the fork `the-sarge/sctp` (never upstream `pion/sctp`). See `docs/agents/issue-tracker.md`.

### Triage labels

Default vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root, created lazily. See `docs/agents/domain.md`.
