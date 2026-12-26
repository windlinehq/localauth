# localauth

Username and password sign-in for [Windline](https://github.com/windlinehq/core). This Bun plugin provides `auth@1`. A Core user can have one local login alongside other providers. The plugin has no public registration, web server or default passwords.

## Get started

Use a version of Core that includes the user CLI and provider-specific token revocation (commit `b3291cc` or later). Install and run these commands as the operator of the same Windline home as your server.

```sh
windline plugin install https://github.com/windlinehq/localauth
windline user create demo-user
windline plugin localauth setup
```

Skip `user create` for an existing account. If the runtime was running before installation, restart it to load the new plugin. In a terminal, setup asks before preparing the issuer. You can then select an existing Core user, review the username and issuer permission, and enter the password twice at hidden prompts. You can also finish after preparing the issuer and run `windline plugin localauth user attach <id> [username]` later.

Usernames are case-sensitive, 1–64 ASCII letters, digits or `._@-`, starting with a letter or digit. Passwords default to a minimum of 15 Unicode code points and always have a maximum of 1024 UTF-8 bytes. Spaces are preserved.

In scripts with redirected input or output, `setup` prepares the issuer without prompting. For automation, append `--password-stdin` to attach or passwd and redirect a single line from a protected secret source. The username defaults to the Core ID when using this option.

```sh
windline plugin localauth passwd asher --password-stdin < /run/secrets/asher
```

## Password length

Set `minPasswordLength` under `[localauth]` in the home's `config.toml`, or use the CLI. This operator-managed policy is not exposed as an editable client config field. This example sets a 12-code-point minimum.

```sh
windline config set localauth minPasswordLength 12
windline config validate
```

Choose a whole number from 1 to 1024. Lowering the minimum allows weaker passwords. A committed live config change applies to the next `user attach` or `passwd` command. Existing passwords keep working after a change. Run `windline config unset localauth minPasswordLength` to restore the default.

## Manage access

| Command | Effect |
| --- | --- |
| `windline plugin localauth passwd asher` | Replace the password and invalidate current local tokens and their delegations. |
| `windline user revoke asher localauth` | End local sessions while keeping the password and attachment. |
| `windline plugin localauth user detach asher` | Remove the password, local attachment and issuer grant. Core revokes the local tokens. |

These operations preserve the Core user and other providers. To rename a local login, detach and attach again. Detach before deleting a Core user. If the user was already deleted, the same CLI detach command cleans up the orphaned local credential. Core and localauth have separate databases. Back them up together and check both after an interrupted enrollment or removal.

## Trust and permissions

Setup creates the dedicated `localauth-issuer` user and binds `plugin:localauth`. It refuses to take over an existing account by name. The service and `root` cannot use local sign-in. Enrollment grants the service the specific Core mint permission for the target user. The operator's CLI token is used only during administration.

Core requires the issuer to hold the target's effective permissions, including group grants. Enrollment reports missing permissions and rolls back the local credential. Review any additional rights explicitly in Core. Changes to a user's permissions after enrollment can also prevent sign-in. Avoid giving the service blanket access.

Credentials live in `$WINDLINE_HOME/data/localauth/credentials.sqlite` (default home `~/.windline`). The plugin uses Argon2id and random external IDs. Keep the data directory and backups private. Only install trusted plugins on the host.

## Connect a UI

A consumer declares `"require": ["auth@1"]` or uses `want` for optional sign-in. The UI server calls the scope and owns the browser session.

Call `describe()` for the local account form. It contains a required `username` text field and a required `password` secret field. Both have password-manager hints. Existing clients can still read the top-level `fields` list.

```ts
import { getAuthForm, isAuthFormPayload } from "@windline/sdk";
import type { AuthProviderInfo, BeginLoginResult, CompleteLoginResult } from "@windline/sdk";

const auth = context.scopes.as(attemptId);
const info = await auth.call("auth@1", "localauth", "describe") as AuthProviderInfo;
const challenge = await auth.call("auth@1", "localauth", "beginLogin") as BeginLoginResult;
const form = getAuthForm(info, challenge);

// Render the form and collect a string for each field ID.
if (!form || !isAuthFormPayload(form, payload)) throw new Error("Invalid sign-in form.");
const result = await auth.call("auth@1", "localauth", "completeLogin", {
  challengeId: challenge.challengeId, payload,
}) as CompleteLoginResult;
```

Localauth completes in one step. For multiple providers, handle `result.status === "continue"` before using a login token. See the [Core sign-in guide](https://github.com/windlinehq/core/blob/main/docs/AUTH.md) for the full contract.

Generate a fresh opaque `attemptId` on the server and bind it to the requesting browser. Challenges are bound to the caller, expire after five minutes and are consumed once. Use HTTPS, keep the returned Core token on the server and verify it when authorizing requests. Never log the credentials or login result.

Failed attempts return a generic error. The provider limits failures to five per username per 15-minute window, with two simultaneous checks per username and eight overall. The counters and outstanding challenges are bounded, process-local and reset on restart. Apply request limits at the UI server too.

`AuthVerify` hooks can veto a verified login before issuance. The end hook receives only token ID, user ID and expiry on success. `AuthFail` omits the submitted username and password. Scope methods `attachUser` and `detachUser` require an authorized actor. Only the CLI provisions passwords. A scope detach by an actor without permission editing rights leaves the issuer grant for an administrator to remove.

## Development

Check out Core next to this repo at `../core`. The published `@windline/sdk` 0.6.0 package is a development-only dependency; runtime installation needs only Bun and the Core host. Integration tests load the sibling Core checkout, so build its local SDK first.

```sh
(cd ../core && bun install && bun run build:sdk)
bun install --ignore-scripts
bun run typecheck
bun test
```

The integration tests run Core and its CLI against isolated temporary homes, including a second provider and a policy hook.
