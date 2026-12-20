import { expect, test } from "bun:test";
import { createPluginCliHost } from "@windline/core";
import type { CliPrompts, PluginContext, PluginRunInvocation } from "@windline/sdk";
import type { Accounts } from "../src/accounts";
import { runCli } from "../src/cli";

test("localauth interactive menu, user pickers, password prompts, and detach confirmation", async () => {
  const out: string[] = [];
  const err: string[] = [];
  const io = { out: (line: string) => out.push(line), err: (line: string) => err.push(line) };
  const calls: string[] = [];
  const answers: (string | boolean)[] = [
    "user", "attach", "alice", "Alice", "long-enough-secret-pass", "long-enough-secret-pass",
    "alice", false,
    "alice", true,
  ];
  const prompts: CliPrompts = {
    async select(_message, options) {
      const next = String(answers.shift());
      expect(options.map((o) => String(o.value))).toContain(next);
      return next as never;
    },
    async multiselect() { return []; },
    async text() { return String(answers.shift()); },
    async password() { return String(answers.shift()); },
    async confirm() { return answers.shift() === true; },
  };
  const cli = createPluginCliHost({ interactive: true, io, prompts });
  const context = {
    name: "localauth",
    permissions: {
      listUsers: () => [
        { id: "root", displayName: null, createdAt: 1 },
        { id: "localauth-issuer", displayName: null, createdAt: 1 },
        { id: "alice", displayName: null, createdAt: 1 },
      ],
      listAuthAttachments: (userId: string) =>
        userId === "alice" ? [{ userId: "alice", provider: "localauth", externalId: "ext1", createdAt: 1 }] : [],
    },
  } as unknown as PluginContext;
  const accounts = {
    setup() { calls.push("setup"); },
    checkEnrollment(userId: string) { calls.push(`check:${userId}`); },
    async enroll(userId: string, username: string) { calls.push(`enroll:${userId}:${username}`); },
    removeLocal(userId: string) { calls.push(`detach:${userId}`); },
    current(userId: string) { calls.push(`current:${userId}`); },
    async reset(userId: string) { calls.push(`reset:${userId}`); },
  } as unknown as Accounts;
  const invoke = (args: string[]): PluginRunInvocation => ({
    args, userId: "root", token: "tok", context, cli,
  });

  expect(await runCli(accounts, invoke(["--help"]), 15)).toBe(0);
  expect(out[0]).toContain("Windline Local Auth  windline plugin localauth <command> [options]");
  expect(out[0]).toContain("at least 15 characters");

  expect(await runCli(accounts, invoke([]), 15)).toBe(0);
  expect(await runCli(accounts, invoke(["user", "detach"]), 15)).toBe(0);
  expect(await runCli(accounts, invoke(["user", "detach"]), 15)).toBe(0);
  expect(calls).toEqual(["check:alice", "enroll:alice:Alice", "detach:alice"]);
  expect(answers).toHaveLength(0);
});
