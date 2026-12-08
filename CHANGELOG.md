# Changelog

## 0.1.0

- Initial release.
- Bridges `rex __internal session-start --agent pi` into Pi via structured `systemPromptOptions.sections.rex`.
- Distinguishes agent-managed vs user-renamed Rex sessions with automatic lock on external manual rename.
- Supports user-language session labels (Chinese & English).
- Adds live-session garbage collection for closed Rex sessions on `session_start`.
- Adds `/rex-status`, `/rex-name`, `/rex-lock`, and `/rex-unlock` commands.
