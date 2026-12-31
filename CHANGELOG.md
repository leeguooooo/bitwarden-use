# 0.13.0

- `run --stdin` hands the values to the command as one JSON object on its standard input and sets no environment variables, which other programs of the same user can read. Not tried on Windows. The README now says plainly that without `reveal_folders` no reveal asks for Touch ID.
- `run --stdin` 把值以一段 JSON 写到命令的标准输入，不设环境变量（同一用户的其他程序能读到环境变量）。Windows 上没试过。README 写明：没设 `reveal_folders` 时，取用密码不要触控 ID。
- Windows support: the CLI and the agent run natively on Windows 10 and 11, with a built-in password dialog, Windows Hello in place of Touch ID and for `unlock --keychain-store`, locking with the screen, and the SSH agent on a named pipe. Install with `install.ps1`; `upgrade` works the same way. **This release has no Windows download yet**, only Apple silicon; on Windows build it from source. This repository's CI did not run on Windows; the contributor tested it on Windows 11. Files are in `%USERPROFILE%\.bitwarden-use`.
- Unlock the memory of a secret before freeing it, not after: another secret could be placed there in between and lose its protection from being swapped to disk.
- 支持 Windows 10 和 11：命令行工具和后台程序原生运行，自带主密码输入框，用 Windows Hello 代替 Touch ID，也用于 `unlock --keychain-store`；锁屏时清除密钥，SSH agent 使用命名管道。用 `install.ps1` 安装，`upgrade` 照常可用。**这个版本还没有 Windows 的下载包**，只有 Apple 芯片的，Windows 上要自己从源码构建。本仓库的 CI 没有在 Windows 上跑过，贡献者在 Windows 11 上试过。文件都在 `%USERPROFILE%\.bitwarden-use`。
- 先解除内存锁定再释放机密所占内存；顺序相反时，其间分配到同一位置的另一份机密可能失去防换出保护。

# 0.12.9

- Reject duplicate checksums and failed SHA-256 commands before extracting the CLI and agent, even if the command printed a matching digest.
- 安装器遇到重复摘要或 SHA-256 校验命令失败时停止，保留原有命令行工具和后台程序。

# 0.12.8

- Update HKDF to 0.13 using the same SHA-256 implementation as PBKDF2. Update Base64 and the public suffix list.
- 升级 HKDF 至 0.13，使用与 PBKDF2 兼容的 SHA-256 实现。同步更新 Base64 和公共后缀列表。

# 0.12.7

- `USE_NO_AUTOUPDATE` now also stops the daily new-version check, like in every other `*-use` tool. `bitwarden-use upgrade` still works. Releases carry the archive under the shared name `bitwarden-use-darwin-arm64.tar.gz` next to the old one, and one `SHA256SUMS`. Update axum, regex and arrayvec.
- 设置 `USE_NO_AUTOUPDATE` 后也不再每天检查新版，和其他 `*-use` 工具一致，`bitwarden-use upgrade` 照常可用。安装包多一份统一命名的 `bitwarden-use-darwin-arm64.tar.gz`，旧名字保留，并附 `SHA256SUMS`。更新 axum、regex、arrayvec。

# 0.12.6

- The update check (`upgrade --check` and the daily new-version notice) now authenticates to the GitHub API with `GH_TOKEN` or, failing that, `GITHUB_TOKEN`. A token rejected with HTTP 401 or 403 is dropped and the request retried once anonymously.
- 检查新版（`upgrade --check` 和每天的新版提示）访问 GitHub API 时带上 `GH_TOKEN`，没有再用 `GITHUB_TOKEN`；令牌被拒（HTTP 401 或 403）时去掉令牌匿名重试一次。

# 0.12.5

- Update PBKDF2 to 0.13 with compatible HMAC and SHA-256 implementations. Update clipboard, JSON and build dependencies.
- 升级 PBKDF2 至 0.13，并适配配套的 HMAC 和 SHA-256 实现。同步更新剪贴板、JSON 和构建依赖。

# 0.12.4

- Update ssh-agent-lib to 0.6 for the built-in SSH agent. Keys are still listed as plain public keys, and sign requests that name a certificate are still refused. Update tempfile, psl and arrayvec. No command or behaviour changes.
- 内置 SSH agent 升级到 ssh-agent-lib 0.6：仍只列出普通公钥，指定证书的签名请求照旧拒绝。同时更新 tempfile、psl、arrayvec。命令和行为没有变化。

# 0.12.3

- Fix full cipher creation and updates on Vaultwarden 1.37.4 by including the current access token's user subject as `encryptedFor`. Preserve item metadata and attachment request bodies; reject unusable token subjects without exposing token contents.
- Update Argon2 and Tokio Stream, and add independent Argon2id reference vectors for encryption keys, MAC keys and login hashes. Fix a Linux race in the upgrade test harness.
- 修复 Vaultwarden 1.37.4 创建、更新条目时缺少 `encryptedFor` 导致的 HTTP 422；保留条目元数据和附件请求格式，令牌异常时不泄露其内容。
- 更新 Argon2、Tokio Stream，补充密钥兼容向量测试，并修复 Linux 升级测试的并发竞态。

# 0.12.2

- Reject multiline piped input and private-key blocks in `add` before unlocking or making a vault request. Accept a single terminal LF or CRLF for ordinary passwords, keep interactive password-plus-notes editing unchanged, and point callers to native SSH-key or secure-note JSON items.

# 0.12.1

- Find profile-use 0.4+ in registered plugin installations as well as standalone skill directories. Skip older copies without the sync helper and report the required version explicitly.

# 0.12.0

- Move personal profile sync policy into profile-use. Keep `bwu profile sync` as a compatibility alias to the installed skill; vault primitives and authorization remain here.

- Keep card numbers and security codes out of native card notes; retain all source data in the dedicated secure-note backup and the native masked card fields.

- Add native SSH-key JSON writes (type 5), with required private/public/fingerprint fields. Advertise SSH-capable protocol compatibility so Vaultwarden includes SSH keys in sync while keeping the actual CLI version in User-Agent.

- Reject silent in-place type changes; `item put --id --convert` creates a replacement with a new UUID and retains the original. Respect explicit server cipher types even if inactive payloads remain.

- Save the encrypted vault cache atomically with mode 0600 so background sync cannot expose a truncated JSON file to concurrent readers.

- Add native secure-note, card and identity JSON writes with `item put`, masked previews, explicit UUID updates and optimistic concurrency checks. Fix the creation API sending login type for every item.
- Add end-to-end encrypted attachment upload/download, masked listings, authenticated binary format validation, private output permissions and audited reveals. Notes and attachment keys on reprompt-protected items retain the master-password check.
- Add `profile sync`: preserve complete profile JSON, map identity/cards to native items, upload original documents, verify downloaded hashes, reject unrelated same-name items, and avoid duplicate writes/uploads on later syncs. Requires Python 3.9+; does not install a background schedule.

# 0.11.0

- Add `folder list` (including empty folders, optional JSON) and `folder create`, with idempotent creation, dry-run and confirmation.
- Add `move UUID... --to NAME_OR_UUID` / `--clear` to organize existing entries in batches without decrypting secrets. Previews show folder changes, warn about reveal-policy destinations, reject ambiguous folders and stale membership, and preserve passwords, passkeys and attachments. Batch failures report partial progress and sync status.

# 0.10.0

- `import <file.csv>`: add the logins from an Apple Passwords / Safari, Google Password Manager / Chrome or 1Password CSV export, recognized from the header row. Name, username, password, website, notes and the `otpauth://` setup are kept; logins already in the vault with the same name and username are skipped, so running it again only adds what is missing. Lists the names it will add (never passwords) and asks first; `--dry-run`, `--yes` and `--folder` work as for `add`.
- Fix: `sync` (and every command behind it) hung when the notifications server accepted the connection but never finished the websocket handshake, e.g. NodeWarden reached directly while only a proxy works. `sync` now replies once the vault is saved; notifications connect in the background with a 10 s timeout, through `http_proxy` / `https_proxy` / `NO_PROXY` and the client certificate like every other request, and send the access token as an `Authorization` header as well (NodeWarden ignores the query parameter).
- Fix: on NodeWarden, logins created with `bwu add --uri` broke every later sync with ``duplicate field `Uris` ``. Logins are now written in camelCase like the official clients, and logins already stored with both spellings sync again.

# 0.9.2

- `get`: emit one hint on stderr when nonempty values are masked, pointing to `--reveal` and `bwu run --env VAR=ITEM -- <command>`. Stdout and exit codes are unchanged. Help and agent documentation now explain the literal `[redacted]` default.

# 0.9.1

- Fix: the agent crashed (SIGBUS in Security.framework) whenever it stored the master password in the macOS login keychain, so `unlock --keychain-store` never worked and the agent vanished (`failed to parse message from agent: EOF`). The agent used to fork without exec to go to the background, which is not safe for Apple frameworks; it now re-executes itself with `--no-daemonize` in a new session and acknowledges startup over a pipe ("already running" is still exit code 23).
- Simpler unlock on macOS: `unlock_with_keychain` is on by default. `bwu unlock` reads the login keychain first (Touch ID if `require_touch_id` is set) and, after a typed unlock, remembers the master password there — no more `--keychain` / `--keychain-store` to remember. Existing configs keep their explicit setting (`bwu config set unlock_with_keychain true` to opt in).
- No terminal, no problem: with the default `pinentry` and no TTY (agents, scripts, AI tools) the master password is asked with a native macOS dialog instead of failing with "Inappropriate ioctl for device".
- Messages say `bwu …` instead of the inherited `rbw …`, and the password prompt says "Unlock your Bitwarden vault (bitwarden-use)" instead of naming the internal `rbw` profile.

# 0.9.0

- `run --env VAR=ITEM#passkeys`: the item's passkeys as JSON in the shape of Chrome's `WebAuthn.addCredential` (credentialId, rpId, PKCS#8 privateKey, userHandle, signCount, isResidentCredential; binary fields in standard base64). chrome-use 1.5.157+ loads them into a virtual authenticator for `auth login --bwu`, so a site's passkey sign-in or passkey/security-key second factor is answered by Chrome itself. Same confirmation and audit as any `run` field (`field: "passkeys"`).
- `login --domain` reports how many passkeys the matched item has (`passkeys`, a count; never the keys).
- `fido2 get <credentialId>` finds the passkey again: it compared the still-encrypted stored id, so lookup by credential id never matched.

# 0.8.3

- macOS release binaries are signed with a Developer ID (Team ID `6ZPXG4KVVS`) instead of 0.8.1's self-signed certificate. 0.8.1's note was wrong: a fixed self-signed signature keeps the Keychain ACL entry valid, but the Keychain's partition list identifies binaries without a Team ID by their per-build cdhash, so every upgrade still asked again. With a Team ID it does not. Allow the agent once after installing 0.8.3 ("Always Allow"); later upgrades keep unattended unlocks working.

# 0.8.2

- Docs: the README and the skill say that `chrome-use auth login --bwu` needs chrome-use 1.5.155 or newer (earlier versions could submit an empty two-factor form first).

# 0.8.1

- macOS release binaries are signed with a fixed self-signed certificate (identifiers `com.leeguooooo.bitwarden-use` and `com.leeguooooo.bitwarden-use-agent`), instead of an ad-hoc signature that changed with every build. The Keychain matches an "Always Allow" against that signature, so the permission now survives upgrades: allow the agent once, and unattended Keychain unlocks (`require_touch_id false`) keep working after `upgrade` or the plugin's automatic one.

# 0.8.0

- `require_touch_id` (config, default `true`): `bwu config set require_touch_id false` trusts this computer for unattended automation. Keychain unlocks and reveals outside `reveal_folders` no longer ask for Touch ID, including after the vault locked itself on idle or screen lock. Every reveal is still in the audit log, with `auth: "trusted-device"`.

# 0.7.1

- `run`: a `#totp` value is generated after the confirmation prompt, not before it. A slow Touch ID answer could hand the command a code from the previous 30-second window, which sites reject.

# 0.7.0

Ideas borrowed from [rofi-rbw](https://github.com/fdw/rofi-rbw), aimed at logging in to websites with chrome-use.

- `login --domain <url> --list`: every login matching the site, masked, most recently used first. Candidates (here and in the ambiguity error) carry `folder`, `uses` and `last_used`, counted from the reveal audit log; no extra cache file. Never reveals or asks for Touch ID.
- `_autotype` custom field (rofi-rbw's syntax): login steps such as `username:enter:delay:password:enter`. `login --domain` returns the parsed steps as `autotype` (names only, unmasked), or null. An invalid sequence is an error naming the item.
- `run`: one confirmation per item, naming all of its injected fields, instead of one per `--env`. Each field still gets its own audit line. Values are resolved before the prompt, so a missing field fails without asking.
- Clipboard: `--clipboard` copies are marked `org.nspasteboard.ConcealedType` on macOS, so clipboard history apps (Pastyx, Maccy, Raycast) skip them, and the agent clears them after `clipboard_clear_after` seconds (new config key, default 30, 0 = never) unless something else was copied since.

# 0.6.2

- Claude Code plugin: the CLI now follows the plugin. A SessionStart hook (`hooks/sync-cli.sh`, declared in the leeguooooo/plugins marketplace entry) installs the plugin's version when the installed CLI is older — `upgrade --tag`, or `install.sh` for 0.4.x, which has no `upgrade`. Logs to `~/.cache/bitwarden-use/auto-upgrade.log`; a failed version is retried at most hourly; off with `BITWARDEN_USE_NO_AUTO_UPGRADE` / `USE_NO_AUTO_UPGRADE`.

# 0.6.1

- Revoked refresh token (#6): the token endpoint's OAuth error (`{"error":"invalid_grant"}`) is reported as "the server rejected the saved login … run `bwu login --force`" instead of `failed to parse JSON: missing field access_token`.
- On `invalid_grant` the stored access/refresh tokens are dropped and the encrypted vault cache is kept, so the next `bwu login` prompts for the master password. Reads keep working from the offline cache meanwhile (with a notice on stderr); writes prompt for the login.
- `bwu login --force`: sign in again even when a saved login exists.
- `bwu purge` says that it deletes the offline cache and points to `login --force`.

# 0.6.0

- `upgrade`: skill copies are refreshed only with `--skills` (listed otherwise); `--tag vX.Y.Z` pins a version (downgrade allowed); refuses without changing anything when the binary came from cargo, Homebrew, a source build or a directory `install.sh` did not lay out (exit 1); checks the installed `--version` afterwards; reports whether an agent is running (pidfile only) and that it keeps the old version until `stop-agent`. `--json` adds `install_channel`, `agent` and `target`.

# 0.5.0

- `upgrade` (`--check`, `--json`): install the latest GitHub release through `install.sh` and refresh installed copies of the skill (Claude Code plugin, git checkout, copied folder). Exit 2 when the check or download fails.
- Once-a-day stderr notice when a newer release exists (cache `~/.cache/bitwarden-use/update-check.json`, 2 s timeout; off with `CI`, `BITWARDEN_USE_NO_UPDATE_CHECK` or `USE_NO_UPDATE_CHECK`). Neither touches the vault or the agent.

# 0.4.0

- `run --env VAR=ITEM[#FIELD] -- command…`: inject secrets into a command's environment instead of printing them. ITEM is a name, URI, UUID or `bw:<uuid>`; FIELD defaults to the password (`username`, `notes`, `totp`, `custom:<name>`). Same Touch ID and audit rules as `--reveal` (audit `cmd: "run"`); the command replaces the process, so its exit code is returned.

# 0.3.0

- Touch ID (login password fallback) before reading the master password from the Keychain.
- `unlock_with_keychain`: ordinary unlocks use the Touch ID-gated Keychain entry, falling back to pinentry.
- `reveal_folders`: reveals of items outside these folders need Touch ID; empty keeps the old behaviour.
- Audit log of every reveal (`get --reveal`, `code`, `login --domain --reveal`, `fido2 get --reveal`) in `~/Library/Logs/bitwarden-use/reveal.log` — time, command, item, field, folder, caller chain, authorization; never the value.
- `fido2 get` masks the private key unless `--reveal`.
- Agent drops keys when the screen locks (`lock_on_screen_lock`, default on, macOS).

Breaking changes: `fido2 get` needs `--reveal` to print the private key.

# 0.2.0

- Add URI replacement/addition/removal with matching modes and exact custom-field updates.
- Require explicit empty-value permission and show masked previews before writes.
- Preserve untouched server metadata, passkeys, attachments and item encryption keys; reject stale updates.
- Mask get/JSON output by default; add --reveal, --json and standalone recovery-code extraction.
- Add unique domain credential selection with exact name/user disambiguation and Public Suffix List matching.
- Add verified macOS login Keychain enrollment and explicit Keychain unlock.
- Require installer checksums, preserve running executable inodes and publish complete four-platform releases.

Breaking changes: get requires --reveal for plaintext; writes require confirmation/--yes; custom-field reads require exact names.

# Changelog

## [1.15.0] - 2025-12-31

## Added

* Added support for `rbw get --field=private_key` for ssh key entries (#291).
* Added support for `rbw list --field=type` (Antoine Carnec, #283).
* `rbw list --raw` and `rbw search --raw` now also include entry uris (#279).

## Changed

* `rbw search` no longer searches hidden fields (#303).
* `ptrace` and core dumps are now also disabled on macos (Antoine Carnec,
  #300).
* Adjusted metadata to allow installation via `cargo binstall` (GideonBear, #275).
* More accurate shell completion for the `--field` option (Tin Lai, #287).

## Fixed

* `rbw list` and `rbw search` no longer trigger master password reprompt on
  entries with hidden fields (#303).
* `rbw unlocked` now ensures that the agent it is talking to is the correct
  version, even though it doesn't launch a new one (#276).
* A few improvements around pinentry protocol error parsing, to make logs
  more readable.

## [1.14.1] - 2025-09-01

## Added

* Basic shell completion for powershell, elvish, nushell, and fig (#271,
  jasonxue)

## Fixed

* TOTP entries with weak keys are supported again (#272, Maksim Karelov)
* Master password reprompt is no longer triggered for unrelated entries.
  (#268)
* Master password reprompt is always triggered even if no sync has happened.
* `rbw get` with a URL query can now return entries with multiple different
  URLs configured.

## [1.14.0] - 2025-08-24

## Added

* Steam Guard TOTP secrets are now supported. (#250, nikp123)
* SSH Key vault entries are now supported. (#252, Peter Kaplan)
* Master Password Reprompt is now supported.
* `rbw list` and `rbw search` now have a `--raw` option similar to `rbw get`.
* Shell completion now allows autocompleting of entry names, usernames, and
  folders. (#245, Patrick Lenihan)
* Added functionality to allow `rbw` to also act as an SSH agent by setting
  `SSH_AUTH_SOCK` appropriately. (#262, Peter Kaplan)

## Changed

* The `--clipboard` option now has a short alias of `-c`. (#258, Kedap)
* Sped up `rbw list` and `rbw search` by only decrypting fields that will
  actually be displayed.
* `rbw search` now displays results in the same format as `rbw list`, for
  consistency and easier parsing.

## Fixed

* We now automatically remove spaces from TOTP secrets, to handle different
  formatting or copy/pasting issues. (#247, foudil)
* If we create a new directory (for cache, sockets, etc), we now always
  ensure that its permissions are set correctly.
* `git-credential-rbw` now supports git's `credential.useHttpPath`. (#244,
   FoxAmes)
* `identity_url`, `ui_url`, and `notifications_url` are now set properly when
  configuring the `base_url` to be `https://api.bitwarden.eu`.
* `rbw search` now also searches configured URIs in entries.
* All subcommands which select a single entry are now consistent in how they
  allow the entry to be specified.
* Fixed some inconsistencies in how entries are selected when they have the
  same name but some entries have no username specified.
* Always write a pidfile for the agent even if it is not being daemonized, to
  allow running the agent manually during debugging.
* `rbw get` and `rbw search` now correctly return entries whose names are
  UUIDs.
* Email 2FA on the official Bitwarden server should now work again.

## [1.13.2] - 2025-01-06

## Fixed

* Try another clipboard backend to try to fix cross platform issues. (Mag
  Mell, #226)
* `rbw unlocked` no longer starts the agent if it isn't running. (#223)
* The cardholder_name field is now correctly populated for card entries.
  (#204)
* Fix ip address url matching when using the domain match type. (#211)
* Make the behavior of matching urls with no paths when using the exact match
  type more consistent. (#211)

## [1.13.1] - 2024-12-27

### Fixed

* Moved clipboard support to a (default-enabled) feature, since not all
  platforms support it (disabling this feature should allow Android builds to
  work again).

## [1.13.0] - 2024-12-26

### Fixed

* Fix preventing the password type selectors in `rbw generate` from being
  used together. (antecrescent, #198)
* Fix `--clipboard` on Wayland (Maksim Karelov, #192)
* Fix parsing vaults with entries that have non-null field types (Tin Lai, #212)
* Fix lock timeout being reset when checking version (aeber, #216)
* Update API request headers to pass new stricter validation on the official bitwarden.com server (Davide Laezza, #219)
* Make it possible to start the rbw agent process from a graphical session and then access it over SSH (Wim de With, #221)

## [1.12.1] - 2024-07-28

### Fixed

* Fix decrypting folder names of entries with individual item encryption keys.

## [1.12.0] - 2024-07-28

*NOTE: If you were affected by issue #163 (getting messages like `failed to
decrypt encrypted secret: invalid mac` when doing any operations on your
vault), you will need to `rbw sync` after upgrading in order to update your
local vault with the necessary new data.*

### Fixed

* Support decrypting entries encrypted with invididual item encryption keys,
  which are now generated by default from the official Bitwarden clients.
  (#163)
* Correctly handle lowercased and padded base32 TOTP secrets. (owl, #189)
* Make locking agent memory to RAM optional, since it appears to not always
  be available. (#143)

## [1.11.1] - 2024-06-26

### Fixed

* Updated the prelogin API endpoint to use the identity API instead of the
  base API, to correspond with upcoming changes to the official Bitwarden
  server (see https://github.com/bitwarden/server/pull/4206)

## [1.11.0] - 2024-06-20

### Added

* Support SSO login. (dezeroku, #174)
* Added `rbw search`, which finds and displays the name of entries matching a
  given search term.
* Added `--ignorecase` as an option to several subcommands. (Maximilian
  Götsch, #164)
* The JSON output given by `--raw` now also includes the field type.

### Fixed

* Fixed the client id used when logging in, which was causing problems with
  the official Bitwarden server. (Merlin Marek, #186)
* Reworked `rbw-pinentry-keyring` to support passwords with spaces and 2fa
  codes. (Henk van Maanen, #178)
* Try less hard to parse input as a url (so that using `rbw get` on an entry
  name containing a `:` works as expected).

## [1.10.2] - 2024-05-20

### Fixed

* Fix logging into the official Bitwarden server due to changes on their end
  (Gabriel Górski, #175)

## [1.10.1] - 2024-05-08

### Added

* `rbw code` supports TOTP codes which use a SHA256 or SHA512 hash (Jonas, #172)

### Fixed

* Fix `rbw code` searching by UUID (Robert Günzler, #169)

## [1.10.0] - 2024-04-20

### Added

* `rbw get` now supports searching by URL as well (proxict, #132)
* `rbw code` now supports `--clipboard`, and has an alias of `rbw totp` (#127)

### Changed

* Set a user agent for all API calls, not just logging in (#165)

### Fixed

* Also create runtime directories when running with `--no-daemonize` (Wim de With, #155)
* Fix builds on NetBSD (#105)
* Fix logging in when the configured email address differs in case from the email address used when registering (#158)
* Fix editing passwords inadvertently clearing custom field values (#142)

## [1.9.0] - 2024-01-01

### Added

* Secure notes can now be edited (Tin Lai, #137)
* Piping passwords to `rbw edit` is now possible (Tin Lai, #138)

### Fixed

* More consistent behavior from `rbw get --field`, and fix some panics (Jörg Thalheim, #131)
* Fix handling of pinentry EOF (Jörg Thalheim, #140)
* Pass a user agent header to fix logging into the official bitwarden server (Maksim Karelov, #151)
* Support the official bitwarden.eu server (Edvin Åkerfeldt, #152)

## [1.8.3] - 2023-07-20

### Fixed

* Fixed running on linux without an X11 context available. (Benjamin Jacobs,
  #126)

## [1.8.2] - 2023-07-19

### Fixed

* Fixed several issues with notification-based background syncing, it should
  be much more reliable now.

## [1.8.1] - 2023-07-18

### Fixed

* `rbw config set notifications_url` now actually works

## [1.8.0] - 2023-07-18

### Added

* `rbw get --clipboard` to copy the result to the clipboard instead of
  displaying it on stdout. (eatradish, #120)
* Background syncing now additionally happens when the server notifies the
  agent of password updates, instead of needing to wait for the 
  `sync_interval` timer. (Bernd Schoolman, #115)
* New helper script `rbw-pinentry-keyring` which can be used as an alternate
  pinentry program (via `rbw config set pinentry rbw-pinentry-keyring`) to
  automatically read the master password from the system keyring. Currently
  only supports the Gnome keyring via `secret-tool`. (Kai Frische, #122)
* Yubikeys in OTP mode are now supported for logging into a Bitwarden server.
  (troyready, #123)

### Fixed

* Better error reporting when `rbw login` or `rbw register` fail.

## [1.7.1] - 2023-03-27

### Fixed

* argon2 actually works now (#113, Bernd Schoolmann)

## [1.7.0] - 2023-03-25

### Added

* `rbw` now automatically syncs the database from the server at a specified
  interval while it is running. This defaults to once an hour, but is
  configurable via the `sync_interval` option
* Email 2FA is now supported (#111, René 'Necoro' Neumann)
* argon2 KDF is now supported (#109, Bernd Schoolmann)

### Fixed

* `rbw --version` now works again

## [1.6.0] - 2023-03-09

### Added

* `rbw get` now supports a `--raw` option to display the entire contents of
  the entry in JSON format (#97, classabbyamp)

## [1.5.0] - 2023-02-18

### Added

* Support for authenticating to self-hosted Bitwarden servers using client
  certificates (#92, Filipe Pina)
* Support multiple independent profiles via the `RBW_PROFILE` environment
  variable (#93, Skia)
* Add `rbw get --field` (#95, Jericho Keyne)

### Fixed

* Don't panic when not all stdout is read (#82, witcher)
* Fixed duplicated alias names in help output (#46)

## [1.4.3] - 2022-02-10

### Fixed

* Restored packaged scripts to the crate bundle, since they are used by some
  downstream packages (no functional changes) (#81)

## [1.4.2] - 2022-02-10

### Changed

* Device id is now stored in a separate file in the local data directory
  instead of as part of the config (#74)

### Fixed

* Fix api renaming in official bitwarden server (#80)

## [1.4.1] - 2021-10-28

### Added

* `bin/git-credential-rbw` to be used as a
  [git credential helper](https://git-scm.com/docs/gitcredentials#_custom_helpers)
  (#41, xPMo)

### Changed

* Also disable swap and viminfo files when using `EDITOR=nvim` (#70, Dophin2009)

### Fixed

* Properly handle a couple folder name edge cases in `bin/rbw-fzf` (#66,
  mattalexx)
* Support passing command line arguments via `EDITOR`/`VISUAL` (#61, xPMo)

## [1.4.0] - 2021-10-27

### Fixed

* Add `rbw register` to allow `rbw` to work with the official Bitwarden server
  again - see the README for details (#71)

## [1.3.0] - 2021-07-05

### Changed

* Use the system's native TLS certificate store when making HTTP requests.

### Fixed

* Correctly handle TOTP secret strings that copy with spaces (#56, TamasBarta, niki-on-github)

## [1.2.0] - 2021-04-18

### Added

* Shell completion for bash, zsh, and fish (#18)

### Changed

* Prebuilt binaries are now statically linked using musl, to prevent glibc
  version issues once and for all (#47)
* Standardize on RustCrypto in preference to ring or openssl

### Fixed

* `rbw generate` can now choose the same character more than once (#54, rjc)
* Improved handling of password history for entries with no password (#51/#53,
  simias)
* Fix configuring base_url with a trailing slash when using a self-hosted
  version of the official bitwarden server (#49, phylor)

## [1.1.2] - 2021-03-06

### Fixed

* Send warnings about failure to disable PTRACE_ATTACH to the agent logs rather
  than stderr

## [1.1.1] - 2021-03-05

### Fixed

* Fix non-Linux platforms (#44, rjc)

## [1.1.0] - 2021-03-02

### Added

* You can now `rbw config set pinentry pinentry-curses` to change the pinentry
  program used by `rbw` (#39, djmattyg007)

### Changed

* On Linux, the `rbw-agent` process can no longer be attached to by debuggers,
  and no longer produces core dumps (#42, oranenj)
* Suggest rotating the user's encryption key if we see an old cipherstring type
  (#40, rjc)
* Prefer the value of `$VISUAL` when trying to find an editor to run, before
  falling back to `$EDITOR` (#43, rjc)

## [1.0.0] - 2021-02-21

### Added

* Clarified the maintenance policy for this project in the README

### Fixed

* Stop hardcoding /tmp when using the fallback runtime directory (#37, pschmitt)
* Fix `rbw edit` clearing the match detection setting for websites associated
  with the edited password (#34, AdmiralNemo)
  * Note that you will need to `rbw sync` after upgrading and before running
    `rbw edit` in order to correctly update the local database.

## [0.5.2] - 2020-12-02

### Fixed

* `rbw` should once again be usable on systems with glibc-2.28 (such as Debian
  stable).

## [0.5.1] - 2020-12-02

### Fixed

* `rbw code` now always displays the correct number of digits. (#25, Tyilo)
* TOTP secrets can now also be supplied as `otpauth` urls.
* Logging into bitwarden.com with 2fa enabled now works again.

## [0.5.0] - 2020-10-12

### Added

* Add support for cipherstring type 6 (fixes some vaults using an older format
  for organizations data). (Jake Swenson)
* `rbw get --full` now displays URIs, TOTP secrets, and custom fields.
* Add `rbw code` for generating TOTP codes based on secrets stored in
  Bitwarden.
* Add `rbw unlocked` which will exit with success if the agent is unlocked and
  failure if the agent is locked.

### Fixed

* Don't display deleted items (#22, GnunuX)

## [0.4.6] - 2020-07-11

### Fixed

* Login passwords containing a `%` now work properly (albakham).

## [0.4.5] - 2020-07-11

### Fixed

* The pinentry window now no longer times out.

## [0.4.4] - 2020-06-23

### Fixed

* Fix regression in `rbw get` when not specifying a folder.

## [0.4.3] - 2020-06-23

### Added

* `rbw get` now accepts a `--folder` option to pick the folder to search in.

### Changed

* `rbw get --full` now also includes the username. (Jarkko Oranen)

### Fixed

* `rbw` should now be usable on systems with glibc-2.28 (such as Debian
  stable). (incredible-machine)

## [0.4.2] - 2020-05-30

### Fixed

* `rbw` now no longer requires the `XDG_RUNTIME_DIR` environment variable to be
  set.

## [0.4.1] - 2020-05-28

### Fixed

* More improved error messages.

## [0.4.0] - 2020-05-28

### Added

* Authenticator-based two-step login is now supported.

### Fixed

* Correctly handle password retries when entering an invalid password on the
  official Bitwarden server.
* Fix hang when giving an empty string to pinentry.
* The error message from the server is now shown when logging in fails.

## [0.3.5] - 2020-05-25

### Fixed

* Terminal-based pinentry methods should now work correctly (Glandos).
* Further error message improvements.

## [0.3.4] - 2020-05-24

### Fixed

* Handle edge case where a URI entry is set for a cipher but that entry has a
  null URI string (Adrien CLERC).

## [0.3.3] - 2020-05-23

### Fixed

* Set the correct default lock timeout when first creating the config file.
* Add a more useful error when `rbw` is run without being configured first.
* Don't throw an error when attempting to configure the base url before
  configuring the email.
* More improvements to error output.

## [0.3.2] - 2020-05-23

### Fixed

* Improve warning and error output a bit.

## [0.3.1] - 2020-05-23

### Fixed

* Fix option parsing for `rbw list --fields` and `rbw <add|generate> --uri`
  which was inadvertently broken in the previous release.

## [0.3.0] - 2020-05-22

### Fixed

* Better error message if the agent fails to start after daemonizing.
* Always automatically upgrade rbw-agent on new releases.
* Changing configuration now automatically drops in-memory keys (this should
  avoid errors when switching between different servers or accounts).
* Disallow setting `lock_timeout` to `0`, since this will cause the agent to
  immediately drop the decrypted keys before they can be used for decryption,
  even within a single run of the `rbw` client.

## [0.2.2] - 2020-05-17

### Fixed

* Fix syncing from the official Bitwarden server (thanks the_fdw).

### Added

* Added a couple example scripts to the repository for searching using fzf and
  rofi. Contributions and improvements welcome!

## [0.2.1] - 2020-05-03

### Fixed

* Properly maintain folder and URIs when editing an entry.

## [0.2.0] - 2020-05-03

### Added

* Multi-server support - you can now switch between multiple different
  bitwarden servers with `rbw config set base_url` without needing to
  redownload the password database each time.
* `rbw config unset` to reset configuration items back to the default
* `rbw list` and `rbw get` now support card, identity, and secure note entry
  types

### Fixed

* `rbw` is now able to decrypt secrets from organizations you are a member of.
* `rbw stop-agent` now waits for the agent to exit before returning.

### Changed

* Move to the `ring` crate for a bunch of the cryptographic functionality.
* The agent protocol is now versioned, to allow for seamless updates.

## [0.1.1] - 2020-05-01

### Fixed

* Some packaging changes.

## [0.1.0] - 2020-04-20

### Added

* Initial release
