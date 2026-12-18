import { describe, expect, test } from "bun:test";
import type { PluginContext } from "@windline/sdk";
import type { Credentials, Credential } from "../src/credentials";
import { authEventSchemas, createLogin } from "../src/login";

const goodCredential: Credential = {
  username: "alice",
  userId: "user-alice",
  externalId: "alice",
  passwordHash: "test-hash",
};

interface MockOptions {
  verify?: (username: string, password: string) => Promise<Credential | null>;
  isCurrent?: (record: Credential) => boolean;
  attachment?: string | null;
  beforeRun?: () => void;
}

function harness(options: MockOptions = {}) {
  const events: Array<{ name: string; data: unknown; result?: unknown }> = [];
  const mints: unknown[] = [];
  const logs: string[] = [];
  const permissions = {
    resolveAuthAttachment: (_provider: string, _externalId: string) => options.attachment ?? "user-alice",
  };
  const context = {
    name: "localauth",
    permissions,
    tokens: {
      mint: (input: unknown) => {
        mints.push(input);
        return {
          token: "private-login-token",
          tokenId: "token-id",
          userId: "user-alice",
          createdAt: Date.now(),
          expiresAt: Date.now() + 60_000,
        };
      },
    },
    emit: async (_scope: string, event: string, data: unknown, run?: (envelope: unknown) => unknown) => {
      const entry: { name: string; data: unknown; result?: unknown } = { name: event, data };
      events.push(entry);
      if (event === "AuthVerify") options.beforeRun?.();
      const result = run ? await run({}) : undefined;
      entry.result = result;
      return { cancelled: false, cancels: [], result, errors: [] };
    },
    log: (message: string) => logs.push(message),
  } as unknown as PluginContext;
  const credentials = {
    transaction: <T>(run: () => T) => run(),
    verify: options.verify ?? (async () => goodCredential),
    isCurrent: options.isCurrent ?? (() => true),
  } as Credentials;
  const login = createLogin(context, credentials);
  return { context, credentials, login, events, mints, logs };
}

async function start(login: ReturnType<typeof createLogin>, caller = "plugin:login-ui") {
  return login.beginLogin({ caller });
}

describe("localauth login provider", () => {
  test("describes username and password fields and declares redacted event schemas", async () => {
    const { login } = harness();
    await expect(login.describe({ caller: "plugin:ui" })).resolves.toEqual({
      id: "localauth",
      label: "Local account",
      flow: "credentials",
      form: {
        fields: [
          { id: "username", type: "text", label: "Username", autocomplete: "username", required: true },
          { id: "password", type: "secret", label: "Password", autocomplete: "current-password", required: true },
        ],
        submitLabel: "Sign in",
      },
      fields: [
        { name: "username", label: "Username" },
        { name: "password", label: "Password", secret: true },
      ],
    });
    expect(Object.keys(authEventSchemas)).toEqual(["auth@1:AuthVerify", "auth@1:AuthFail"]);
  });

  test("rejects undeclared fields without passing them to hooks or minting", async () => {
    const { login, events, mints } = harness();
    const { challengeId } = await start(login);
    await expect(login.completeLogin({ caller: "plugin:login-ui" }, {
      challengeId, payload: { username: "alice", password: "correct horse", code: "private-code" },
    })).rejects.toThrow("Login failed.");
    expect(mints).toHaveLength(0);
    expect(JSON.stringify(events)).not.toContain("private-code");
  });

  test("mints only for the attached identity after hooks and exposes token only to direct caller", async () => {
    const { login, events, mints, logs } = harness();
    const challenge = await start(login);
    const result = await login.completeLogin({ caller: "plugin:login-ui" }, {
      challengeId: challenge.challengeId,
      payload: { username: "alice", password: "correct horse" },
    });

    expect(result).toMatchObject({
      token: "private-login-token",
      tokenId: "token-id",
      userId: "user-alice",
      provider: "localauth",
      externalId: "alice",
    });
    expect(mints).toEqual([{ userId: "user-alice", externalId: "alice" }]);
    const verifyEvent = events.find(({ name }) => name === "AuthVerify");
    expect(verifyEvent?.data).toEqual({
      userId: "user-alice",
      provider: "localauth",
      externalId: "alice",
      caller: "plugin:login-ui",
    });
    expect(verifyEvent?.result).toEqual({ tokenId: "token-id", userId: "user-alice", expiresAt: expect.any(Number) });
    expect(JSON.stringify(events)).not.toContain("private-login-token");
    expect(JSON.stringify(events)).not.toContain("correct horse");
    expect(logs).toEqual([]);
  });

  test("rejects caller mismatch and consumes the challenge", async () => {
    const { login, events, mints } = harness();
    const challenge = await start(login);
    const input = { challengeId: challenge.challengeId, payload: { username: "alice", password: "secret" } };
    await expect(login.completeLogin({ caller: "plugin:attacker" }, input)).rejects.toThrow("Login failed.");
    await expect(login.completeLogin({ caller: "plugin:login-ui" }, input)).rejects.toThrow("Login failed.");
    expect(mints).toHaveLength(0);
    expect(events.filter(({ name }) => name === "AuthFail")).toHaveLength(2);
    expect(JSON.stringify(events)).not.toContain("alice");
    expect(JSON.stringify(events)).not.toContain("secret");
  });

  test("rechecks credential currency after verify hooks and before mint", async () => {
    let current = true;
    const { login, mints } = harness({
      isCurrent: () => current,
      beforeRun: () => { current = false; },
    });
    const challenge = await start(login);
    await expect(login.completeLogin({ caller: "plugin:login-ui" }, {
      challengeId: challenge.challengeId,
      payload: { username: "alice", password: "correct horse" },
    })).rejects.toThrow("Login failed.");
    expect(mints).toHaveLength(0);
  });

  test("rejects a credential whose Core attachment does not match", async () => {
    const { login, mints, events } = harness({ attachment: "different-user" });
    const challenge = await start(login);
    await expect(login.completeLogin({ caller: "plugin:login-ui" }, {
      challengeId: challenge.challengeId,
      payload: { username: "alice", password: "correct horse" },
    })).rejects.toThrow("Login failed.");
    expect(mints).toHaveLength(0);
    expect(events[0]?.name).toBe("AuthFail");
  });

  test("throttles repeated failures without revealing which credential failed", async () => {
    let verificationCount = 0;
    const { login, events, mints } = harness({
      verify: async () => { verificationCount++; return null; },
    });
    for (let attempt = 0; attempt < 6; attempt++) {
      const challenge = await start(login);
      await expect(login.completeLogin({ caller: "plugin:login-ui" }, {
        challengeId: challenge.challengeId,
        payload: { username: "alice", password: `attempt-${attempt}` },
      })).rejects.toThrow("Login failed.");
    }
    expect(verificationCount).toBe(5);
    expect(mints).toHaveLength(0);
    expect(events.filter(({ name }) => name === "AuthFail")).toHaveLength(6);
    expect(JSON.stringify(events)).not.toContain("alice");
    expect(JSON.stringify(events)).not.toContain("attempt-");
  });

  test("rejects unknown challenges", async () => {
    const { login, mints } = harness();
    const challenge = await start(login);
    expect(challenge.expiresAt).toBeGreaterThan(Date.now());
    await expect(login.completeLogin({ caller: "plugin:login-ui" }, {
      challengeId: "not-a-real-challenge",
      payload: { username: "alice", password: "secret" },
    })).rejects.toThrow("Login failed.");
    expect(mints).toHaveLength(0);
  });

  test("caps concurrent password checks globally", async () => {
    let verificationCount = 0;
    let release!: (record: Credential) => void;
    const gate = new Promise<Credential>(resolve => { release = resolve; });
    const { login } = harness({
      verify: async username => {
        verificationCount++;
        return gate.then(record => ({ ...record, username }));
      },
    });

    const pending = [];
    for (let index = 0; index < 8; index++) {
      const challenge = await start(login, `plugin:login-${index}`);
      pending.push(login.completeLogin({ caller: `plugin:login-${index}` }, {
        challengeId: challenge.challengeId,
        payload: { username: `alice-${index}`, password: "correct horse" },
      }));
    }
    while (verificationCount < 8) await new Promise(resolve => setTimeout(resolve, 0));

    const overflowChallenge = await start(login, "plugin:overflow");
    await expect(login.completeLogin({ caller: "plugin:overflow" }, {
      challengeId: overflowChallenge.challengeId,
      payload: { username: "overflow", password: "correct horse" },
    })).rejects.toThrow("Login failed.");
    expect(verificationCount).toBe(8);

    release(goodCredential);
    await Promise.all(pending);
  });
});

test("logs internal verification failures without revealing credentials or changing the public error", async () => {
  const { login, logs, context } = harness({ verify: async () => { throw new Error("private database details"); } });
  for (let attempt = 0; attempt < 2; attempt++) {
    const { challengeId } = await start(login);
    await expect(login.completeLogin({ caller: "plugin:login-ui" }, {
      challengeId, payload: { username: "alice", password: "correct horse" },
    })).rejects.toThrow("Login failed.");
    context.log = () => { throw new Error("broken sink"); };
  }
  expect(logs).toEqual(["Credential or account attachment verification failed."]);
});
