import type { AdminActor, AttachUserInput, DetachUserInput, PluginContext } from "@windline/sdk";
import type { Credentials } from "./credentials";

const issuer = "localauth-issuer";

export class Accounts {
  constructor(private readonly context: PluginContext, private readonly credentials: Credentials) {}

  private get principal() { return `plugin:${this.context.name}`; }

  needsSetup(): boolean {
    const p = this.context.permissions;
    const current = p.resolvePrincipal(this.principal);
    if (current === issuer) return false;
    if (current || p.getUser(issuer)) throw new Error("The localauth principal or issuer account is already in use.");
    return true;
  }

  // This is a one-time, explicit CLI operation. Never adopt an existing account by name.
  setup(actor: AdminActor): void {
    if (!this.needsSetup()) return;
    const p = this.context.permissions;
    p.createUser(issuer, { displayName: "Local sign-in service", actor });
    p.attachPrincipal(this.principal, issuer, actor);
  }

  private requireUser(userId: string) {
    if (userId === "root" || userId === issuer) throw new Error("This account cannot use local sign-in.");
    if (!this.context.permissions.getUser(userId)) throw new Error("Create the Core user first with windline user create <id>.");
  }

  private localIds(userId: string): string[] {
    return this.context.permissions.listAuthAttachments(userId)
      .filter(link => link.provider === this.context.name).map(link => link.externalId);
  }

  checkEnrollment(userId: string): void {
    this.requireUser(userId);
    const p = this.context.permissions;
    if (p.resolvePrincipal(this.principal) !== issuer) throw new Error("Run windline plugin localauth setup first.");
    if (this.localIds(userId).length || this.credentials.getByUser(userId)) {
      throw new Error("Local sign-in already exists. Use passwd to change its password or user detach to remove it.");
    }
  }

  async enroll(userId: string, username: string, password: string, actor: AdminActor, minPasswordLength?: number): Promise<void> {
    this.checkEnrollment(userId);
    if (this.credentials.getByUsername(username)) throw new Error("That local username is already in use.");
    const next = await this.credentials.prepare(userId, username, password, minPasswordLength);
    this.credentials.transaction(() => {
      this.checkEnrollment(userId);
      this.credentials.insert(next);
      this.link(userId, next.externalId, actor);
    });
  }

  private link(userId: string, externalId: string, actor: AdminActor): void {
    const p = this.context.permissions;
    // Only grant the service the exact mint node. Never copy account permissions or grant '*'.
    const node = p.mintTokenNode(userId);
    const granted = p.getUserPermissions(issuer).allow.includes(node);
    try {
      if (!granted) p.grantUserPermission(issuer, node, actor);
      // Core requires the service to hold the account's effective grants at mint time.
      // Report missing rights here instead of accepting an unusable login.
      const lists = [p.getUserPermissions(userId), ...p.getUserGroups(userId).map(id => p.getGroupPermissions(id))];
      const denied = lists.flatMap(list => list.deny);
      const needed = lists.flatMap(list => list.allow).filter(permission => !denied.some(rule =>
        rule === "*" || rule === permission || (rule.endsWith(".*") && permission.startsWith(rule.slice(0, -1)))));
      for (const permission of new Set([node, ...needed])) {
        if (!p.check({ principal: this.principal, permission }).allowed) {
          throw new Error(`Cannot issue tokens for this account. ${issuer} lacks ${JSON.stringify(permission)}.`);
        }
      }
      this.attach({ userId, externalId, actor });
    } catch (err) {
      if (!granted) p.revokeUserPermission(issuer, node, actor);
      throw err;
    }
  }

  // auth@1 links an existing local identity. Passwords are provisioned only through the CLI.
  attach({ userId, externalId, actor }: AttachUserInput): void {
    if (!actor) throw new Error("An authorized actor is required.");
    this.requireUser(userId);
    const credential = this.credentials.getByUser(userId);
    if (!credential || credential.externalId !== externalId) throw new Error("No matching local identity.");
    this.context.permissions.attachAuth(userId, this.context.name, externalId, actor);
  }

  detach({ userId, externalId, actor }: DetachUserInput): void {
    if (!actor) throw new Error("An authorized actor is required.");
    this.credentials.transaction(() => {
      this.unlink(userId, actor, externalId);
      // Core authorizes identity management and permission editing separately.
      // An actor with only users.manage can still cut off access immediately.
      if (!this.localIds(userId).length) {
        try {
          this.removeGrant(userId, actor);
        } catch {
          this.context.log("Local sign-in removed. An administrator must clean up the issuer's mint permission.");
        }
      }
    });
  }

  private unlink(userId: string, actor: AdminActor, externalId?: string): void {
    const p = this.context.permissions;
    const record = this.credentials.getByUser(userId);
    const ids = this.localIds(userId).filter(id => externalId === undefined || externalId === id);
    if (!ids.length) throw new Error("No matching local sign-in.");
    for (const id of ids) {
      // Core checks the actor and revokes this identity's live tokens atomically.
      if (!p.detachAuth(this.context.name, id, actor)) throw new Error("The local identity changed. Try again.");
      if (record?.externalId === id) this.credentials.remove(record);
    }
  }

  removeLocal(userId: string, actor: AdminActor): void {
    this.credentials.transaction(() => this.removeEnrollment(userId, actor));
  }

  private removeEnrollment(userId: string, actor: AdminActor): void {
    const p = this.context.permissions;
    if (this.localIds(userId).length) {
      this.unlink(userId, actor);
    } else {
      // The CLI can clean up an orphan left by deleting the Core account first.
      const record = this.credentials.getByUser(userId);
      if (!record) throw new Error("No matching local sign-in.");
      if (p.resolveAuthAttachment(this.context.name, record.externalId) !== null) {
        throw new Error("This identity belongs to a different Core account.");
      }
      this.credentials.remove(record);
    }
    this.removeGrant(userId, actor);
  }

  private removeGrant(userId: string, actor: AdminActor): void {
    const p = this.context.permissions;
    if (p.resolvePrincipal(this.principal) === issuer && userId !== issuer) {
      p.revokeUserPermission(issuer, p.mintTokenNode(userId), actor);
    }
  }

  current(userId: string) {
    this.requireUser(userId);
    const record = this.credentials.getByUser(userId);
    if (!record || !this.localIds(userId).includes(record.externalId)) throw new Error("No matching local sign-in.");
    return record;
  }

  async reset(userId: string, password: string, minPasswordLength?: number): Promise<void> {
    const previous = this.current(userId);
    const prepared = await this.credentials.prepare(userId, previous.username, password, minPasswordLength);
    const next = { ...prepared, externalId: previous.externalId };
    this.credentials.transaction(() => {
      this.current(userId);
      this.credentials.replace(previous, next);
      this.context.tokens.revokeProviderTokens({ userId, provider: this.context.name, externalId: previous.externalId });
    });
  }
}
