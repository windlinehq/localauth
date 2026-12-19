import type { AuthScopeProvider, ConfigRecord, PluginContext, PluginDefinition } from "@windline/sdk";
import { Accounts } from "./accounts";
import { runCli } from "./cli";
import { Credentials } from "./credentials";
import { authEventSchemas, createLogin } from "./login";
import { resolveMinimumPasswordLength } from "./password-policy";

function open(context: PluginContext) {
  if (typeof context.tokens.revokeProviderTokens !== "function") {
    throw new Error("Update Windline Core to a version with provider-specific token revocation.");
  }
  const credentials = new Credentials(context.dataDir);
  const accounts = new Accounts(context, credentials);
  const login = createLogin(context, credentials);
  return { credentials, accounts, login };
}

let active: ReturnType<typeof open> | undefined;
function runtime() {
  if (!active) throw new Error("Local sign-in is unavailable.");
  return active;
}

const auth: AuthScopeProvider = {
  describe: call => runtime().login.describe(call),
  beginLogin: (call, input) => runtime().login.beginLogin(call, input),
  completeLogin: (call, input) => runtime().login.completeLogin(call, input),
  async attachUser(_call, input) { runtime().accounts.attach(input); },
  async detachUser(_call, input) { runtime().accounts.detach(input); },
};

export default {
  scopes: { "auth@1": auth },
  eventSchemas: authEventSchemas,
  editableFields: { "auth@1:AuthVerify": [], "auth@1:AuthFail": [] },
  config: {
    validate(values: ConfigRecord) {
      resolveMinimumPasswordLength(values.minPasswordLength);
    },
  },
  init(context) { active = open(context); },
  unload() { active?.credentials.close(); active = undefined; },
  run(invocation) {
    const { accounts } = runtime();
    const minimum = resolveMinimumPasswordLength(invocation.context.config.get().minPasswordLength);
    return runCli(accounts, invocation, minimum);
  },
} satisfies PluginDefinition;
