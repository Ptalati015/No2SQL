# Changelog

All notable changes to No2SQL are listed here, newest first.

## 1.2.1 — 2027-01

Fixes from the 1.2.0 checks: MySQL scripts with text keys, and a permission check for the sign-in data folder on Windows.

### Added
- Links to a business key (`chairTeacherId` to `Teachers.teacherId`) are inferred when the names and the values agree (#79).
- The generated script starts with notes on anything it left out or changed (#79).

### Changed
- Text key columns are `VARCHAR ... COLLATE utf8mb4_bin`, so keys that differ only by case or accent stay different, as in MongoDB (#79).
- A relationship to an `_id` that is a number is inferred only for a field named after the collection (`statusId` for `Statuses`), because small numbers matched every numbered collection. This changes what `compare_id_fields_to_ids` lists for databases with numbered ids; add other links with `generate_sql_schema_advanced` (#79).
- A data folder you made by hand directly under `C:\` inherits read access for Users, so built-in sign-in now refuses it. Run the `icacls` line in the message, or use the default `~/.no2sql` (#82).

### Fixed
- `generate_sql_schema` wrote a script MySQL refused (error 1170) when an `_id` or a reference held text. Key columns are now `VARCHAR` (#79).
- `generate_sql_schema_advanced` ignored `toField` (#79).

### Security
- On Windows, the built-in sign-in now checks the owner and permissions of `NO2SQL_DATA_DIR` and its files, `.lock` included; before, it checked nothing there. It refuses to start when Everyone, Users, Authenticated Users or INTERACTIVE can read or change them, because anyone who can read or write the signing key can mint tokens. It warns about any other account than you, SYSTEM and Administrators, and when the folder's owner is not you. Each message gives the `icacls` line that fixes it. `No2SQL oauth …` commands run the same check on every OS (#82).
- On Unix, a signing key file or data folder that other users can write is now refused, as one they can read already was (#82).
- Self-contained builds still bundle .NET 10.0.16, which has no open advisory at release. The next .NET servicing update is due on 2027-01-12.

## 1.2.0 — 2026-12

Remote mode: host No2SQL yourself and use it from ChatGPT, claude.ai and the OpenAI Responses API. Stdio stays the default and is unchanged.

### Added
- Opt-in HTTP mode (`--http` or `NO2SQL_TRANSPORT=http`): stateless Streamable HTTP at `/mcp` and `GET /healthz`, listening on `127.0.0.1:8787` by default (`NO2SQL_HTTP_URLS`). It refuses to start on an address other machines can reach without sign-in, unless `--allow-anonymous` is passed (#59).
- Sign-in for HTTP mode: a static bearer token (`NO2SQL_HTTP_TOKEN`) or an external OAuth identity provider (`NO2SQL_OAUTH_AUTHORITY`, `NO2SQL_PUBLIC_URL`, `NO2SQL_OAUTH_SCOPE`, default `mcp:tools`), with protected resource metadata for MCP clients (#62).
- Built-in sign-in (`NO2SQL_OAUTH_BUILTIN=true`): a small OAuth server for a single owner, so ChatGPT and claude.ai can connect without an identity provider. New settings `NO2SQL_OWNER_PASSWORD`, `NO2SQL_DATA_DIR` and `NO2SQL_OAUTH_ACCESS_TOKEN_MINUTES`; new commands `No2SQL oauth list`, `revoke`, `revoke-all` and `rotate-keys` (#70).
- HTTP hardening: Host and Origin checks, trusted proxies, rate and concurrency limits, body size and request timeouts, security headers and optional HSTS, all set with `NO2SQL_HTTP_*` variables. A missing or wrong `Content-Type` gets 415 (#64).
- `NO2SQL_MONGO_FILE` reads the connection string from a file, such as a Docker or Kubernetes secret. It wins over `NO2SQL_MONGO`, and a read times out after 5 s (exit 2), so process substitution works but a pipe with no writer is refused. Secrets are masked in every log line, and each tool call writes one audit line (#63).
- Container image `ghcr.io/ptalati015/no2sql` for linux-x64 and linux-arm64: non-root, read-only root filesystem, attested. Unlike the zips and dnx packages it is framework-dependent, on the chiseled `aspnet` base, with the runtime gated at 10.0.16 or later. A Compose example with Caddy for TLS is in `deploy/compose/` (#67). `server.json` lists the image as an OCI package (#68).
- Remote-mode guide (`docs/remote-mode.md`) with setup for ChatGPT, claude.ai, the Responses API and Claude Code over HTTP. Both READMEs now point to it instead of listing these clients as not supported (#71).
- CI gates: the bundled .NET runtime must be at a patch level with no known advisory, and only CI-built packages are published (#60). The smoke test covers `server/discover` (#56), and a new HTTP smoke test checks the token, both kinds of sign-in and snappy, zlib and zstd compression (#74).

### Changed
- Console log entries are now single-line, including stdio stderr. The stdio protocol on stdout is unchanged (#63).
- A refused database now says why: not in `NO2SQL_ALLOWED_DATABASES`, or a blocked system database (#69). The MongoDB setup messages name `NO2SQL_MONGO_FILE` as well as `NO2SQL_MONGO` (#72).
- ModelContextProtocol SDK 1.2.0 → 2.4.0 (#55). MongoDB.Driver and MongoDB.Bson 3.8.0 → 3.14.1 (#65).
- The executables are about a third bigger (linux-x64 83 → 111 MB), because they now bundle ASP.NET Core for HTTP mode.

### Fixed
- A connection string whose `compressors=` list starts with `zlib` made every MongoDB tool fail in 1.0.1 to 1.1.2. Fixed by the driver update (#65).

### Known issues
- ChatGPT's default client registration (a client metadata document) is refused, because it does not declare a public client. Choose "Advanced OAuth settings → Registration method = DCR" in ChatGPT before connecting; see the remote-mode guide (#76). The refusal log line names the method the document declares (#78).

### Security
- MongoDB.Driver and MongoDB.Bson updated 3.8.0 to 3.14.1, which includes the driver's fixes for CVE-2026-81527 to 81530, 88025, 88026, 114643 to 114654, 126839, 126982 and 129936 to 129938. These are not yet listed in the NuGet audit feed (#65).
- Self-contained builds (zips and dnx packages) bundle .NET 10.0.16. Runtime 10.0.15, which 1.1.2 ships, is listed with 17 advisories fixed in 10.0.16: one critical (CVE-2026-135352, remote code execution in MsQuic, Windows only; No2SQL never uses QUIC), ten high, among them CVE-2026-128145 (unauthenticated denial of service through crafted JSON) and CVE-2026-133293 (Windows-only remote code execution in a socket API No2SQL does not call), and six moderate or low, mostly denial of service in ASP.NET Core and System.Text.Json. A machine-wide .NET update does not patch a self-contained app: 1.1.2 users should upgrade. `Microsoft.Bcl.Cryptography` is pinned to 10.0.16 (GHSA-jhxf-6qff-p2jg), and a `global.json` refuses preview SDKs (#77).
- SharpCompress pinned to 0.48.1, which fixes GHSA-6c8g-7p36-r338 (#61).
- Secrets pasted by a client into a database, collection or tool name are now masked in the audit line and the error log even when the value is cut or escaped (#73).
- Before you turn on built-in sign-in, read the "Security note" in its section of the remote-mode guide: anyone who can read the data directory can mint tokens, the owner password is the only credential, `No2SQL oauth revoke-all` signs everyone out, and `NO2SQL_PUBLIC_URL` must be the exact public origin. Set `NO2SQL_OWNER_PASSWORD` if you want a password you control; a generated one is shown once and only its hash is kept.

## 1.1.2 — 2026-11

Backlog fixes: No2SQL behaves well when misconfigured, and AI clients can tell when a tool failed.

### Security
- Fixed a credential leak: in every release before 1.1.2, a `NO2SQL_MONGO` value the MongoDB driver could not recognise as a connection string at all (for example, missing the `://` after the scheme) was written to stderr in full, password included. If you ever saw a connection-string error from No2SQL 1.1.1 or earlier, treat your MCP client's server log as containing that credential, delete the log, and rotate the password (#50).

### Changed
- **Behaviour change:** tool failures are now reported as MCP tool errors (`isError: true`) instead of normal results, so AI clients can tell a call failed. The message text is unchanged: an error id and a short reason (#52).
- `list_databases` hides `admin`, `config` and `local` when `NO2SQL_BLOCK_SYSTEM_DATABASES` is true (the default), even if they appear in `NO2SQL_ALLOWED_DATABASES`. It now lists only databases the other tools accept (#48).
- The server starts and `test_connectivity` works without `NO2SQL_MONGO`. Tools that need MongoDB return one clear message naming `NO2SQL_MONGO` instead of failing at startup (#50).
- **Behaviour change:** `NO2SQL_MONGO` is the only configuration source. The `ConnectionStrings:MongoDb` fallback is removed, so the undocumented `ConnectionStrings__MongoDb` environment variable and `--ConnectionStrings:MongoDb=` argument are no longer read (#50).

### Added
- CI gate: `server.json` is validated against its `$schema`, its `io.github.` name must match the GitHub owner's casing, and both READMEs must carry the exact `mcp-name` marker. The smoke test checks that a malformed connection string never leaks its password and that failing tools return `isError: true` (#49, #51, #52). Its Python dependencies are pinned by hash (#53).

## 1.1.1 — 2026-11

Fixes the MCP Registry listing. No change to the server or its tools.

### Changed
- Server name is now `io.github.Ptalati015/no2sql` in `server.json` and in the README `mcp-name` marker. The MCP Registry matches the `io.github.<GitHub login>` namespace case-sensitively, so the lowercase name from 1.1.0 could not be published.
- `server.json` uses the 2025-12-11 schema; 2025-10-17 is deprecated by the registry publisher.

## 1.1.0 — 2026-11

Easy setup in every AI tool that runs local MCP servers.

### Added
- Run No2SQL with one command on .NET 10: `dnx No2SQL@1.1.0 --yes`. The NuGet package is now an `McpServer` tool package with self-contained RID packages (#43).
- Per-platform downloads on GitHub Releases for win-x64, win-arm64, linux-x64, linux-arm64, osx-x64 and osx-arm64, with `SHA256SUMS.txt`. No .NET needed (#42).
- MCP tool annotations (title, read-only, non-destructive, idempotent, closed-world) and clearer tool and parameter descriptions (#41).
- `server.json` marks `NO2SQL_MONGO` as required and secret and documents the guardrail variables (#39).
- README rewritten with both install paths and copy-paste setup for Claude Desktop, Claude Code, VS Code, Cursor, Windsurf, OpenAI Codex CLI and the OpenAI Agents SDK, plus the MCP Registry `mcp-name` marker (#44).
- CI smoke test: starts the server over stdio, checks the handshake, all 10 tools and their annotations, and that no environment values leak (#40).

### Changed
- `initialize` reports the package version in `serverInfo` instead of `1.0.0.0` (#43).
- `No2SQL.nuspec` removed; the csproj is the single packaging source (#43).

### Not yet supported
- ChatGPT, claude.ai web and mobile, and the hosted Claude and OpenAI APIs need a remote (HTTP) mode, planned for a later release.
