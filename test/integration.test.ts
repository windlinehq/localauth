import { expect, test } from "bun:test";
import { cp, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createPluginCliHost, ensureHome, startCore } from "@windline/core";
import { getAuthForm, isAuthFormPayload } from "@windline/sdk";
import type { AuthProviderInfo, BeginLoginResult, CompleteLoginResult, PluginContext } from "@windline/sdk";

const cli = resolve(import.meta.dir, "../../core/bin/windline.ts");
const first = "a temporary password 123";
const second = "a different passphrase 456";

async function fixture() {
  const home = await mkdtemp(join(tmpdir(), "windline-localauth-"));
  await ensureHome(home);
  const plugin = join(home, "plugins", "localauth");
  for (const name of ["src", "windline.json"]) {
    await cp(resolve(import.meta.dir, "..", name), join(plugin, name), { recursive: true });
  }
  // A fresh plugin install has no node_modules. Exercise the real CLI in separate processes.
  function run(args: string[], input = "", success = true) {
    const result = Bun.spawnSync([process.execPath, cli, ...args], {
      cwd: home, env: { ...process.env, WINDLINE_HOME: home }, stdin: Buffer.from(input),
    });
    const text = result.stdout.toString() + result.stderr.toString();
    expect(text).not.toContain(first);
    expect(text).not.toContain(second);
    expect(result.exitCode === 0, text).toBe(success);
    return text;
  }
  const local = (args: string[], input?: string, success?: boolean) =>
    run(["plugin", "localauth", ...args], input, success);
  return { home, run, local, async [Symbol.asyncDispose]() { await rm(home, { recursive: true, force: true }); } };
}

async function addPlugin(home: string, name: string, provides: boolean) {
  const dir = join(home, "plugins", name);
  const path = join(dir, "index.ts");
  await Bun.write(join(dir, "windline.json"), JSON.stringify({
    name, entry: "index.ts", [provides ? "provides" : "require"]: ["auth@1"],
  }));
  await Bun.write(path, `
    export let context;
    export default {
      init(c) { context = c; },
      ${provides ? 'scopes: { "auth@1": { describe() {} } },' : ""}
    };
  `);
  return async () => (await import(pathToFileURL(path).href)).context as PluginContext;
}

test("password policy remains operator-only and is marked for live updates", async () => {
  const manifest = JSON.parse(await readFile(resolve(import.meta.dir, "../windline.json"), "utf8"));
  expect(manifest.config.properties.minPasswordLength["x-windline"]).toEqual({ live: true });
});

test("terminal setup confirms issuer creation and enrolls only the selected existing user", async () => {
  await using f = await fixture();
  const core = await startCore({ home: f.home });
  try {
    const p = core.permissions;
    p.createUser("alex");
    const output: string[] = [];
    const confirmations: boolean[] = [];
    let accept = false;
    const cli = createPluginCliHost({
      interactive: true,
      io: { out: line => output.push(line), err: line => output.push(line) },
      prompts: {
        async select(_message, choices) {
          expect(choices.map(({ value }) => String(value))).toEqual(["skip", "user:alex"]);
          return choices[1]!.value;
        },
        async text(_message, options) { expect(options?.defaultValue).toBe("alex"); return "alex"; },
        async password() { return "fixture-password-only"; },
        async confirm(_message, initialValue) {
          expect(initialValue).toBe(false);
          confirmations.push(accept);
          return accept;
        },
        async multiselect() { throw new Error("Unexpected prompt"); },
      },
    });
    expect(await core.runPlugin("localauth", ["setup", "--json"], cli)).toBe(2);
    expect(confirmations).toEqual([]);
    expect(await core.runPlugin("localauth", ["setup"], cli)).toBe(0);
    expect(p.getUser("localauth-issuer")).toBeNull();
    accept = true;
    expect(await core.runPlugin("localauth", ["setup"], cli)).toBe(0);
    expect(confirmations).toEqual([false, true, true]);
    expect(p.resolvePrincipal("plugin:localauth")).toBe("localauth-issuer");
    expect(p.listAuthAttachments("alex")).toHaveLength(1);
    expect(p.getUserPermissions("localauth-issuer").allow).toEqual([
      p.mintTokenNode("alex"), p.mintTokenNode("localauth-issuer"),
    ]);
    expect(output.join("\n")).not.toContain("fixture-password-only");
  } finally {
    await core.stop();
  }
});

test("configured minimum applies to enrollment and resets while existing passwords keep working", async () => {
  await using f = await fixture();
  const key = "minPasswordLength";
  expect(f.local(["--help"])).toContain("at least 15 characters");
  f.run(["config", "set", "localauth", key, "8"]);
  f.run(["config", "validate"]);
  expect(f.local(["--help"])).toContain("at least 8 characters");
  f.local(["setup"]);
  f.run(["user", "create", "alice"]);
  const attach = ["user", "attach", "alice", "--password-stdin"];
  const reset = ["passwd", "alice", "--password-stdin"];
  const password = "🙂".repeat(8);
  expect(f.local(attach, "🙂".repeat(7), false)).toContain("at least 8 characters");
  f.local(attach, password);
  expect(f.local(reset, "short", false)).toContain("at least 8 characters");
  f.run(["config", "unset", "localauth", key]);
  expect(f.local(reset, password, false)).toContain("at least 15 characters");

  const client = await addPlugin(f.home, "test-ui", false);
  const core = await startCore({ home: f.home });
  try {
    const { scopes } = await client();
    const { challengeId } = await scopes.call("auth@1", "localauth", "beginLogin") as BeginLoginResult;
    const result = await scopes.call("auth@1", "localauth", "completeLogin", {
      challengeId, payload: { username: "alice", password },
    });
    expect(result).toMatchObject({ userId: "alice" });
  } finally {
    await core.stop();
  }
}, 20000);

test("Core validates the minimum password length before loading localauth", async () => {
  await using f = await fixture();
  for (const value of ["0", "1.5", '"8"', "1025"]) {
    await Bun.write(join(f.home, "config.toml"), `[localauth]\nminPasswordLength = ${value}\n`);
    expect(f.run(["config", "validate"], "", false)).toContain("minPasswordLength");
  }
  const core = await startCore({ home: f.home });
  try {
    expect(core.rejected.map(plugin => plugin.name)).toContain("localauth");
  } finally {
    await core.stop();
  }
});

test("CLI enrollment, concurrent server login, password rotation and detach isolate other providers", async () => {
  await using f = await fixture();
  f.run(["user", "create", "asher"]);
  const attach = ["user", "attach", "asher", "Alice", "--password-stdin"];
  expect(f.local(attach, first, false)).toContain("setup");
  f.local(["setup"]);
  f.local(["setup"]);
  f.local(["user", "attach", "root", "--password-stdin"], first, false);
  f.local(["user", "attach", "missing", "--password-stdin"], first, false);
  f.local(attach, "short\n", false);
  f.local(attach, first + "\nextra", false);
  f.local(attach, first + "\r\n");
  f.local(attach, second, false);
  const client = await addPlugin(f.home, "test-ui", false);
  const oidc = await addPlugin(f.home, "oidc", true);
  const policyPath = join(f.home, "plugins", "policy", "index.ts");
  await Bun.write(join(f.home, "plugins", "policy", "windline.json"), JSON.stringify({
    name: "policy", entry: "index.ts", hooks: ["auth@1:AuthVerify", "auth@1:AuthFail"],
  }));
  await Bun.write(policyPath, `
    export const events = [];
    export const policy = { block: true };
    export default { init() {}, hooks: {
      "auth@1:AuthVerify": {
        check() { if (policy.block) return { cancel: true, reason: "private policy reason" }; },
        end(event) { events.push(event); }
      },
      "auth@1:AuthFail": { end(event) { events.push(event); } }
    }};
  `);
  const core = await startCore({ home: f.home });
  try {
    expect(core.rejected).toEqual([]);
    const { permissions: p, tokens } = core;
    const { scopes } = await client();
    const call = (method: string, input?: unknown) => scopes.call("auth@1", "localauth", method, input);
    const info = await call("describe") as AuthProviderInfo;
    expect(info).toMatchObject({ id: "localauth", flow: "credentials" });
    async function login(password: string) {
      const challenge = await call("beginLogin") as BeginLoginResult;
      const form = getAuthForm(info, challenge)!;
      const payload = Object.fromEntries(form.fields.map(field =>
        [field.id, field.type === "secret" ? password : "Alice"]));
      expect(isAuthFormPayload(form, payload)).toBe(true);
      const result = await call("completeLogin", { challengeId: challenge.challengeId, payload }) as CompleteLoginResult;
      if (result.status === "continue") throw new Error("Unexpected second step.");
      return result;
    }
    const issuer = "localauth-issuer";
    expect(p.resolvePrincipal("plugin:localauth")).toBe(issuer);
    expect(p.check({ userId: issuer, permission: "*" }).allowed).toBe(false);
    expect(p.getUserPermissions(issuer).allow).toContain(p.mintTokenNode("asher"));
    const { events, policy } = await import(pathToFileURL(policyPath).href);
    await expect(login(first)).rejects.toThrow("Login failed.");
    expect(events[0].cancelled).toBe(true);
    expect(events[0].result).toBeUndefined();
    policy.block = false;
    const before = await login(first);
    expect(events.at(-1).result.tokenId).toBe(before.tokenId);
    for (const secret of [before.token, first, "$argon2", "Alice"]) expect(JSON.stringify(events)).not.toContain(secret);
    expect(before.userId).toBe("asher");
    expect(before.provider).toBe("localauth");
    expect(p.resolveAuthAttachment("localauth", before.externalId)).toBe("asher");
    expect(tokens.verify(before.token).userId).toBe("asher");
    const { delegation } = tokens.signDelegation({ token: before.token, plugin: "test-ui" });
    expect(tokens.verifyDelegation(delegation, { expectedPlugin: "test-ui" }).userId).toBe("asher");
    p.attachAuth("asher", "oidc", "foreign");
    const other = (await oidc()).tokens.mint({
      userId: "asher", externalId: "foreign", actor: { token: core.getRootCliToken() },
    });
    await expect(call("detachUser", { userId: "asher" })).rejects.toThrow();
    await expect(call("detachUser", { userId: "asher", actor: { token: before.token } })).rejects.toThrow();
    f.local(["passwd", "asher", "--password-stdin"], second);
    expect(() => tokens.verify(before.token)).toThrow();
    expect(() => tokens.verifyDelegation(delegation, { expectedPlugin: "test-ui" })).toThrow();
    expect(tokens.verify(other.token).userId).toBe("asher");
    await expect(login(first)).rejects.toThrow();
    const after = await login(second);
    expect(after.externalId).toBe(before.externalId);
    f.local(["user", "detach", "asher"]);
    expect(() => tokens.verify(after.token)).toThrow();
    expect(tokens.verify(other.token).userId).toBe("asher");
    expect(p.listAuthAttachments("asher").map(a => a.provider)).toEqual(["oidc"]);
    expect(p.getUserPermissions(issuer).allow).not.toContain(p.mintTokenNode("asher"));
    await expect(login(second)).rejects.toThrow();
    f.local(attach, first);
    const fresh = await login(first);
    expect(fresh.externalId).not.toBe(after.externalId);
    await call("detachUser", {
      userId: "asher", externalId: fresh.externalId, actor: { token: core.getRootCliToken() },
    });
    expect(() => tokens.verify(fresh.token)).toThrow();
    expect(p.getUserPermissions(issuer).allow).not.toContain(p.mintTokenNode("asher"));
    expect(tokens.verify(other.token).userId).toBe("asher");
  } finally {
    await core.stop();
  }
}, 30000);

test("setup refuses to adopt an unrelated issuer and never auto-grants extra permissions", async () => {
  await using f = await fixture();
  const core = await startCore({ home: f.home });
  try {
    const p = core.permissions;
    const issuer = "localauth-issuer";
    p.createUser(issuer);
    expect(f.local(["setup"], "", false)).toContain("already in use");
    expect(p.resolvePrincipal("plugin:localauth")).toBeNull();
    p.deleteUser(issuer);
    f.local(["setup"]);
    p.createUser("alice");
    p.createGroup("editors");
    p.grantGroupPermission("editors", "editor.write");
    p.addUserToGroup("alice", "editors");
    const attach = ["user", "attach", "alice", "--password-stdin"];
    expect(f.local(attach, first, false)).toContain("editor.write");
    expect(p.listAuthAttachments("alice")).toEqual([]);
    expect(p.getUserPermissions(issuer).allow).toEqual([p.mintTokenNode(issuer)]);
    p.grantUserPermission(issuer, "editor.write");
    f.local(attach, first);
    expect(p.listAuthAttachments("alice")).toHaveLength(1);
    p.createUser("bob");
    expect(f.local(["user", "attach", "bob", "alice", "--password-stdin"], second, false)).toContain("in use");
    p.deleteUser("alice");
    f.local(["user", "detach", "alice"]);
    f.local(["user", "attach", "bob", "alice", "--password-stdin"], second);
    expect(p.listAuthAttachments("bob")).toHaveLength(1);
  } finally {
    await core.stop();
  }
}, 20000);
