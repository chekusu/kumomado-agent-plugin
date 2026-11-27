# Connecting Kumomado

MCP endpoint: `https://api.kumomado.com/mcp`. Sign-in is OAuth with the person's Kumomado account.

| Host | How |
| --- | --- |
| Claude Code | `/plugin marketplace add <this repository>`, then install `kumomado`. Or `claude mcp add --transport http kumomado https://api.kumomado.com/mcp`. |
| Codex | `codex plugin marketplace add <this repository>`, `codex plugin add kumomado@kumomado`. |
| Cursor | Install from the marketplace, or copy `plugins/kumomado` to `~/.cursor/plugins/local/`. |
| Grok Bot | Connect apps, or give it `https://api.kumomado.com/agent/install.md`: it runs the bridge on its computer. |
| Grok (chat) | grok.com/connectors, custom connector, URL above. |
| Muse | Settings, Connectors, add a custom connector with the URL above. If its sign-in does not work, give Muse the install guide above: it runs the bridge on its computer. |

A directory listing is a separate step for each host: `sandbank-plugin muse-doc` prints the tool table Muse's review asks for.
