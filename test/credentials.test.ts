import { afterEach, describe, expect, it } from "bun:test";
import { readFile, mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Credentials, type Credential } from "../src/credentials";

const temporaryDirectories: string[] = [];
const stores: Credentials[] = [];

async function createStore(minPasswordLength?: number): Promise<{ dataDir: string; store: Credentials }> {
  const dataDir = await mkdtemp(join(tmpdir(), "localauth-credentials-"));
  temporaryDirectories.push(dataDir);
  const store = new Credentials(dataDir, minPasswordLength);
  stores.push(store);
  return { dataDir, store };
}

afterEach(async () => {
  for (const store of stores.splice(0)) store.close();
  for (const dataDir of temporaryDirectories.splice(0)) await rm(dataDir, { recursive: true, force: true });
});

describe("Credentials", () => {
  it("keeps passwords nonempty and byte-limited at both policy boundaries", async () => {
    const { store: shortest } = await createStore(1);
    await expect(shortest.prepare("user", "alice", "")).rejects.toThrow("at least 1 character ");
    await expect(shortest.prepare("user", "alice", "🙂")).resolves.toMatchObject({ username: "alice" });
    const { store: longest } = await createStore(1024);
    await expect(longest.prepare("user", "bob", "a".repeat(1024))).resolves.toMatchObject({ username: "bob" });
    await expect(longest.prepare("user", "bob", "a".repeat(1023) + "é")).rejects.toThrow("1024 UTF-8 bytes");
  });

  it("validates username and password policy and generates independent opaque IDs", async () => {
    const { store } = await createStore();
    const password = "123456789012345";

    await expect(store.prepare("user-1", "_invalid", password)).rejects.toThrow();
    await expect(store.prepare("user-1", "éclair", password)).rejects.toThrow();
    await expect(store.prepare("user-1", "a".repeat(65), password)).rejects.toThrow();
    await expect(store.prepare("user-1", "valid.name-@1", "12345678901234")).rejects.toThrow();

    const first = await store.prepare("user-1", "alice", password);
    const second = await store.prepare("user-2", "bob", password);
    expect(first.externalId).not.toBe(second.externalId);
    expect(first.externalId).not.toBe("alice");
    expect(first.passwordHash).toMatch(/^\$argon2id\$/);
    expect(first.passwordHash).not.toContain(password);

    await expect(store.prepare("user-3", "emoji-user", "🙂".repeat(15))).resolves.toMatchObject({ username: "emoji-user" });
    await expect(store.prepare("user-4", "bytes-user", "🙂".repeat(256))).resolves.toMatchObject({ username: "bytes-user" });
    await expect(store.prepare("user-5", "too-many-bytes", `🙂${"a".repeat(1022)}`)).rejects.toThrow();
  });

  it("stores only hashes with private file modes and verifies exact passwords", async () => {
    const { dataDir, store } = await createStore();
    const password = "a long password with spaces";
    const record = await store.prepare("core-user-1", "Alice", password);
    store.insert(record);

    expect(store.getByUser("core-user-1")).toEqual(record);
    expect(store.getByUsername("Alice")).toEqual(record);
    expect(store.getByUsername("alice")).toBeNull();
    expect(await store.verify("Alice", password)).toEqual(record);
    expect(await store.verify("Alice", `${password} `)).toBeNull();
    expect(await store.verify("Missing", password)).toBeNull();

    const databaseBytes = await readFile(join(dataDir, "credentials.sqlite"));
    expect(databaseBytes.includes(Buffer.from(password))).toBe(false);
    expect((await stat(dataDir)).mode & 0o777).toBe(0o700);
    expect((await stat(join(dataDir, "credentials.sqlite"))).mode & 0o777).toBe(0o600);
  });

  it("enforces uniqueness and optimistic replacement/removal across connections", async () => {
    const { dataDir, store: firstStore } = await createStore();
    const secondStore = new Credentials(dataDir);
    stores.push(secondStore);

    const first = await firstStore.prepare("core-user-1", "alice", "a long password for alice");
    firstStore.insert(first);
    expect(secondStore.getByUsername("alice")).toEqual(first);

    const duplicateUsername = await secondStore.prepare("core-user-2", "alice", "a different long password");
    expect(() => secondStore.insert(duplicateUsername)).toThrow();
    const duplicateUser = await secondStore.prepare("core-user-1", "another-name", "a different long password");
    expect(() => secondStore.insert(duplicateUser)).toThrow();

    const preparedReset = await secondStore.prepare("core-user-1", "alice", "a reset password for alice");
    const next: Credential = { ...preparedReset, externalId: first.externalId };
    secondStore.replace(first, next);
    expect(secondStore.isCurrent(first)).toBe(false);
    expect(firstStore.getByUser("core-user-1")).toEqual(next);
    expect(() => firstStore.replace(first, next)).toThrow(/changed/);

    secondStore.remove(next);
    expect(firstStore.isCurrent(next)).toBe(false);
    expect(firstStore.getByUsername("alice")).toBeNull();
    expect(() => firstStore.remove(next)).toThrow(/changed/);
  });

  it("does not allow replacement to change credential identity", async () => {
    const { store } = await createStore();
    const previous = await store.prepare("core-user-1", "alice", "a long password for alice");
    store.insert(previous);
    const prepared = await store.prepare("core-user-2", "alice2", "a reset password for alice");

    expect(() => store.replace(previous, prepared)).toThrow(/identity/);
    expect(store.isCurrent(previous)).toBe(true);
  });
});

it("reports an unreadable hash while returning the same result as a wrong password", async () => {
  const { store } = await createStore();
  const record = await store.prepare("user", "alice", "a valid example password");
  store.insert(record);
  let failures = 0;
  const report = () => { failures++; };
  expect(await store.verify("alice", "wrong", report)).toBeNull();
  expect(failures).toBe(0);
  store.replace(record, { ...record, passwordHash: "$argon2id$v=19$m=1,t=1,p=1$invalid$invalid" });
  expect(await store.verify("alice", "wrong", report)).toBeNull();
  expect(failures).toBe(1);
});
