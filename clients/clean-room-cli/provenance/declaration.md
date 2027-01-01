# Who wrote this client

- **Author:** Claude Sonnet 5.6 (`claude-sonnet-5-6`) running as Claude Code in its own container, in fourteen rounds of one conversation.
- **Saw:** `contract/` (the files of `contracts/gateway/v1/` at the commits in `inputs-round1.json` and `inputs-round2.json`; rounds three to five used the round-two files, round six the files at the commit in `inputs-round6.json`, round seven those at the commit in `inputs-round7.json`, and rounds eight to fourteen those at the commit in `inputs-round8.json`), the fourteen briefs, and Python's documentation from its own training. No repository code, tickets, decision records or project memory.
- **Container:** its own home folder and work folder; all capabilities dropped; an internal network whose only way out was a proxy allowing `api.anthropic.com` and `platform.claude.com`. The model login was mounted read-only.
- **Files:** every file outside `provenance/` is the author's, unchanged. `output.sha256` lists them as delivered; `questions.md` is also the author's and was moved here.
- **Independence:** technically separate from the Gateway's authors. It is the same model family as the agents that wrote much of the Gateway. The owner chose a sealed-off Claude on 2026-12-28. Not an organisationally independent evaluation.
- **Reviewers:** not yet reviewed.
