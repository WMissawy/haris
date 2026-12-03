# How Haris compares

These are honest notes, written on 2026-12-03 from each project's public page. Tools change quickly, so check their docs before you rely on this table, and please open an issue if anything here is wrong.

## Snyk Agent Scan

<https://github.com/snyk/agent-scan> (Apache-2.0)

| | Snyk Agent Scan | Haris |
|---|---|---|
| Scans agent skills and MCP servers across many agents | Yes, with a wider agent list (including Kiro, Amp, Amazon Q, OpenCode) | Yes (see README) |
| Account needed | Yes, a Snyk API token | No |
| Where the analysis runs | Sends agent details, MCP configs, tool names and descriptions, and skill content to Snyk for analysis (secrets are redacted first, per its README) | Entirely on your machine, with no network |
| Starts the things it scans | May start stdio MCP servers or connect to remote MCP URLs to read their tools | Never; it reads config and files only |
| Detects change over time and requires approval | Not described on its page (it mentions a `--storage-file` for scan state) | Core feature: fingerprints, lockfile, a per-item diff and `approve` |
| Scheduled checks | Background mode through MDM and a Snyk Evo instance (enterprise) | `schedule install` on macOS, local notification |
| Depth of analysis | Remote analysis for prompt injection and vulnerabilities | Local pattern signals; shallower |

**Use Snyk** if you want deeper analysis and your policy allows sending skill content to a vendor.
**Use Haris** if nothing may leave the machine, you want no account, or your main worry is a trusted skill or server changing under you after an update. You can also run both.

## Platform features

Agent platforms add their own protections over time, such as permission prompts, sandboxing and auto modes that block destructive commands. Those protect what an agent *does*. Haris tracks what is *installed* and whether it changed. The two complement each other.
