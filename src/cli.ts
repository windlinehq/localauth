import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import type { AdminActor, CliDocSpec, PluginCliHost, PluginContext, PluginRunInvocation } from "@windline/sdk";
import type { Accounts } from "./accounts";
import { MAX_PASSWORD_BYTES } from "./credentials";
import { passwordRequirement } from "./password-policy";

const usage = `Usage
  windline plugin localauth setup
  windline plugin localauth user attach <user-id> [username] [--password-stdin]
  windline plugin localauth user detach <user-id>
  windline plugin localauth passwd <user-id> [--password-stdin]

Create the user with windline user create first.`;

export function localAuthCliDoc(requirement: string): CliDocSpec {
  return {
    title: "Windline Local Auth",
    command: "windline plugin localauth",
    summary: requirement,
    sections: [
      {
        title: "Setup",
        commands: [
          { name: "setup", hint: "Prepare the local sign-in issuer and optionally link an existing Core user", tip: "In scripts, setup prepares the issuer. Use user attach --password-stdin to enroll separately." },
        ],
      },
      {
        title: "Accounts",
        commands: [
          {
            name: "user",
            hint: "Link or remove local sign-in for a Core user",
            actions: [
              { name: "attach", hint: "Create local credentials for an existing Core user", args: "<user-id> [username] [--password-stdin]" },
              { name: "detach", hint: "Remove local sign-in and revoke active logins", args: "<user-id>" },
            ],
            tip: "Create the Core user with windline user create <id> first.",
          },
          { name: "passwd", hint: "Reset a user's local password and revoke active logins", args: "<user-id> [--password-stdin]" },
        ],
      },
    ],
  };
}

function out(cli: PluginCliHost | undefined, line: string): void {
  if (cli) cli.io.out(line);
  else console.log(line);
}

function err(cli: PluginCliHost | undefined, line: string): void {
  if (cli) cli.io.err(line);
  else console.error(line);
}

async function promptReadline(label: string, secret = false): Promise<string> {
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

async function readPassword(piped: boolean, requirement: string, cli?: PluginCliHost): Promise<string> {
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
    if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) throw new Error("Password input is too long.");
    if (/[\r\n]/.test(password)) throw new Error("Expected one line of password input.");
    return password;
  }
  if (cli?.interactive) {
    const password = await cli.prompts.password(`New password (${requirement})`);
    const confirm = await cli.prompts.password("Confirm password");
    if (password !== confirm) throw new Error("Passwords do not match.");
    return password;
  }
  const password = await promptReadline(`${requirement}\nNew password: `, true);
  if (password !== await promptReadline("Confirm password: ", true)) throw new Error("Passwords do not match.");
  return password;
}

async function setup(
  accounts: Accounts, context: PluginContext, actor: AdminActor, cli: PluginCliHost,
  requirement: string, minPasswordLength: number,
): Promise<number> {
  const needsSetup = accounts.needsSetup();
  cli.io.out(cli.keyValues([["Local sign-in issuer", needsSetup ? "Create localauth-issuer" : "Ready"], ["Password policy", requirement]]));
  if (needsSetup) {
    if (!(await cli.prompts.confirm("Create and attach the local sign-in issuer?", false))) return 0;
    accounts.setup(actor);
    cli.io.out("Local sign-in is ready.");
  }

  const users = context.permissions.listUsers()
    .map(({ id }) => id)
    .filter((id) => id !== "root" && id !== "localauth-issuer" &&
      !context.permissions.listAuthAttachments(id).some(({ provider }) => provider === context.name));
  if (!users.length) {
    cli.io.out("To enroll another account, run windline user create <id> and then windline plugin localauth user attach <id>.");
    return 0;
  }
  const selected = await cli.prompts.select("Set up sign-in for an existing Core user", [
    { value: "skip", label: "Finish without linking a user" },
    ...users.map((id) => ({ value: `user:${id}`, label: cli.terminalLine(id) })),
  ], true);
  if (selected === "skip") {
    cli.io.out("Run windline plugin localauth user attach <id> to link a user later.");
    return 0;
  }

  const id = selected.slice("user:".length);
  accounts.checkEnrollment(id);
  const username = await cli.prompts.text("Username", { initialValue: id, defaultValue: id });
  cli.io.out(cli.keyValues([["Core user", cli.terminalLine(id)], ["Local username", cli.terminalLine(username)],
    ["Issuer permission", cli.terminalLine(context.permissions.mintTokenNode(id))]]));
  if (!(await cli.prompts.confirm("Link this local sign-in?", false))) return 0;
  await accounts.enroll(id, username, await readPassword(false, requirement, cli), actor, minPasswordLength);
  cli.io.out(`Linked local username ${cli.terminalLine(JSON.stringify(username))} to ${cli.terminalLine(JSON.stringify(id))}.`);
  cli.io.out("Choose Local sign-in in your Windline client and use the new username and password.");
  return 0;
}

export async function runCli(
  accounts: Accounts,
  { args: inputArgs, token, context, cli }: PluginRunInvocation,
  minPasswordLength: number,
): Promise<number> {
  const requirement = passwordRequirement(minPasswordLength);
  const help = `${usage}\n${requirement}`;
  const doc = localAuthCliDoc(requirement);
  const actor = { token };

  const topic = cli
    ? cli.parseHelpTopic(inputArgs, doc)
    : inputArgs[0] === "help"
      ? inputArgs.slice(1)
      : inputArgs.length === 1 && (inputArgs[0] === "--help" || inputArgs[0] === "-h")
        ? []
        : undefined;

  if (topic) {
    if (!topic.length && !cli?.interactive) {
      out(cli, help);
      return 0;
    }
    if (cli) {
      const rendered = cli.renderHelp(doc, topic);
      if (rendered) {
        out(cli, rendered);
        return 0;
      }
      err(cli, cli.ui.pc.red("Unknown help topic. Try windline plugin localauth --help."));
      return 2;
    }
    out(cli, help);
    return 0;
  }

  let args = [...inputArgs];
  let guided = false;
  try {
    if (cli?.interactive) {
      if (args.length === 0 || (args.length === 1 && args[0] === "user")) {
        const picked = await cli.browseMenu(doc, args[0]);
        if (!picked) return 0;
        args = picked;
        guided = true;
      }
    } else if (args.length === 0) {
      out(cli, help);
      return 0;
    }

    const piped = args.at(-1) === "--password-stdin";
    let parts = piped ? args.slice(0, -1) : args;

    // Complete missing user-id/username interactively on a TTY, preserving exact argv execution.
    if (cli?.interactive && !piped) {
      const eligibleUsers = () => context.permissions.listUsers()
        .map((user) => user.id)
        .filter((id) => id !== "root" && id !== "localauth-issuer");
      const attachedUsers = () => context.permissions.listUsers()
        .map((user) => user.id)
        .filter((id) => context.permissions.listAuthAttachments(id).some((item) => item.provider === context.name));

      if (parts[0] === "user" && parts[1] === "attach" && parts.length === 2) {
        const users = eligibleUsers();
        if (!users.length) {
          throw new Error("No eligible Core users found. Create one with windline user create <id> first.");
        }
        const chosen = await cli.prompts.select("Core user", users.map((id) => ({ value: id })), true);
        parts = ["user", "attach", chosen];
        guided = true;
      } else if (parts[0] === "user" && parts[1] === "detach" && parts.length === 2) {
        const users = attachedUsers();
        if (!users.length) throw new Error("No users have local sign-in attached.");
        const chosen = await cli.prompts.select("Core user to detach", users.map((id) => ({ value: id })), true);
        parts = ["user", "detach", chosen];
        guided = true;
      } else if (parts[0] === "passwd" && parts.length === 1) {
        const users = attachedUsers();
        if (!users.length) throw new Error("No users have local sign-in attached.");
        const chosen = await cli.prompts.select("Core user", users.map((id) => ({ value: id })), true);
        parts = ["passwd", chosen];
        guided = true;
      }
    }

    const [command, action, userId, username] = parts;
    if (command === "setup" && parts.length === 1 && !piped) {
      if (cli?.interactive) return await setup(accounts, context, actor, cli, requirement, minPasswordLength);
      accounts.setup(actor);
      const line = "Local sign-in is ready.";
      out(cli, cli?.ui.color ? cli.ui.pc.green(line) : line);
      return 0;
    }
    if (command === "user" && action === "attach" && [3, 4].includes(parts.length) && userId) {
      accounts.checkEnrollment(userId);
      const name = username ?? (piped
        ? userId
        : cli?.interactive
          ? (await cli.prompts.text("Username", { initialValue: userId, defaultValue: userId })) || userId
          : (await promptReadline(`Username [${userId}]: `)) || userId);
      await accounts.enroll(userId, name, await readPassword(piped, requirement, cli), actor, minPasswordLength);
      const line = `Linked local username ${JSON.stringify(name)} to ${JSON.stringify(userId)}.`;
      out(cli, cli?.ui.color ? cli.ui.pc.green(cli.terminalLine(line)) : line);
      return 0;
    }
    if (command === "user" && action === "detach" && parts.length === 3 && !piped && userId) {
      if (guided && cli?.interactive) {
        const confirmed = await cli.prompts.confirm(`Remove local sign-in for "${userId}" and revoke active logins?`);
        if (!confirmed) return 0;
      }
      accounts.removeLocal(userId, actor);
      const line = `Removed local sign-in for ${JSON.stringify(userId)}.`;
      out(cli, cli?.ui.color ? cli.ui.pc.green(cli.terminalLine(line)) : line);
      return 0;
    }
    if (command === "passwd" && parts.length === 2 && action) {
      accounts.current(action);
      await accounts.reset(action, await readPassword(piped, requirement, cli), minPasswordLength);
      const line = "Password changed. Existing local logins have been revoked.";
      out(cli, cli?.ui.color ? cli.ui.pc.green(line) : line);
      return 0;
    }

    if (cli?.interactive) {
      const hintTopic = command === "user" ? ["user"] : command === "passwd" ? ["passwd"] : [];
      return cli.printUsageError("Check the arguments for this command.", doc, hintTopic);
    }
    err(cli, help);
    return 2;
  } catch (error) {
    if (cli?.isCancelled(error)) return cli.printError(error);
    throw error;
  }
}
