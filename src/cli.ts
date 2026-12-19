import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import type { PluginRunInvocation } from "@windline/sdk";
import type { Accounts } from "./accounts";
import { MAX_PASSWORD_BYTES } from "./credentials";
import { passwordRequirement } from "./password-policy";

const usage = `Usage
  windline plugin localauth setup
  windline plugin localauth user attach <user-id> [username] [--password-stdin]
  windline plugin localauth user detach <user-id>
  windline plugin localauth passwd <user-id> [--password-stdin]

Create the user with windline user create first.`;

async function prompt(label: string, secret = false): Promise<string> {
  const input = process.stdin;
  if (!input.isTTY) throw new Error("A terminal is required. For automation use --password-stdin.");
  const silent = new Writable({ write(_chunk, _encoding, done) { done(); } });
  const reader = createInterface({ input, output: secret ? silent : process.stderr, terminal: true, historySize: 0 });
  try {
    if (secret) process.stderr.write(label);
    return await new Promise<string>((resolve, reject) => {
      const stop = () => reject(new Error("Cancelled."));
      reader.once("SIGINT", stop);
      reader.once("close", stop);
      reader.question(secret ? "" : label, resolve);
    });
  } finally {
    reader.close();
    if (secret) process.stderr.write("\n");
  }
}

async function readPassword(piped: boolean, requirement: string) {
  if (piped) {
    if (process.stdin.isTTY) throw new Error("--password-stdin requires redirected input.");
    const chunks: Buffer[] = [];
    let bytes = 0;
    for await (const chunk of process.stdin) {
      bytes += chunk.length;
      if (bytes > MAX_PASSWORD_BYTES + 2) throw new Error("Password input is too long.");
      chunks.push(chunk);
    }
    const password = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks)).replace(/\r?\n$/, "");
    if (/[\r\n]/.test(password)) throw new Error("Expected one line of password input.");
    return password;
  }
  const password = await prompt(`${requirement}\nNew password: `, true);
  if (password !== await prompt("Confirm password: ", true)) throw new Error("Passwords do not match.");
  return password;
}

export async function runCli(accounts: Accounts, { args, token }: PluginRunInvocation, minPasswordLength: number): Promise<number> {
  const requirement = passwordRequirement(minPasswordLength);
  const help = `${usage}\n${requirement}`;
  const actor = { token };
  const piped = args.at(-1) === "--password-stdin";
  const parts = piped ? args.slice(0, -1) : args;
  const [command, action, userId, username] = parts;
  if (args.length === 0 || (command === "--help" && args.length === 1)) {
    console.log(help);
  } else if (command === "setup" && args.length === 1) {
    accounts.setup(actor);
    console.log("Local sign-in is ready.");
  } else if (command === "user" && action === "attach" && [3, 4].includes(parts.length)) {
    accounts.checkEnrollment(userId);
    const name = username ?? (piped ? userId : (await prompt(`Username [${userId}]: `)) || userId);
    await accounts.enroll(userId, name, await readPassword(piped, requirement), actor, minPasswordLength);
    console.log(`Linked local username ${JSON.stringify(name)} to ${JSON.stringify(userId)}.`);
  } else if (command === "user" && action === "detach" && args.length === 3 && !piped) {
    accounts.removeLocal(userId, actor);
    console.log(`Removed local sign-in for ${JSON.stringify(userId)}.`);
  } else if (command === "passwd" && parts.length === 2) {
    accounts.current(action);
    await accounts.reset(action, await readPassword(piped, requirement), minPasswordLength);
    console.log("Password changed. Existing local logins have been revoked.");
  } else {
    console.error(help);
    return 2;
  }
  return 0;
}
