import { Buffer } from "node:buffer";
import { closeSync, chmodSync, lstatSync, mkdirSync, openSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { Database, type Statement } from "bun:sqlite";
import { DEFAULT_MIN_PASSWORD_LENGTH, MAX_PASSWORD_BYTES, passwordRequirement, resolveMinimumPasswordLength } from "./password-policy";

export { MAX_PASSWORD_BYTES } from "./password-policy";

export interface Credential {
  userId: string;
  username: string;
  externalId: string;
  passwordHash: string;
}

const USERNAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/;
const ARGON2ID_HASH_PATTERN = /^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[^$]+\$[^$]+$/;
const COLUMNS = "user_id, username, external_id, password_hash";

function validateUserId(userId: string): void {
  if (typeof userId !== "string" || userId.length === 0 || userId.includes("\0")) {
    throw new TypeError("Invalid user ID");
  }
}

function validateUsername(username: string): void {
  if (typeof username !== "string" || !USERNAME_PATTERN.test(username)) {
    throw new TypeError("Use 1–64 letters (A–Z or a–z), digits, dots, underscores, @ or hyphens. Start with a letter or digit.");
  }
}

function isPasswordInput(password: unknown): password is string {
  return typeof password === "string" && password.length > 0 && Buffer.byteLength(password, "utf8") <= MAX_PASSWORD_BYTES;
}

function validateRecord(record: Credential): void {
  if (record === null || typeof record !== "object") throw new TypeError("Invalid credential");
  validateUserId(record.userId);
  validateUsername(record.username);
  if (typeof record.externalId !== "string" || record.externalId.length === 0 || record.externalId.includes("\0")) {
    throw new TypeError("Invalid external ID");
  }
  if (typeof record.passwordHash !== "string" || !ARGON2ID_HASH_PATTERN.test(record.passwordHash)) {
    throw new TypeError("Invalid password hash");
  }
}

function fromRow(row: Record<string, unknown> | null): Credential | null {
  if (!row) return null;
  return {
    userId: row.user_id as string,
    username: row.username as string,
    externalId: row.external_id as string,
    passwordHash: row.password_hash as string,
  };
}

function recordsEqual(left: Credential, right: Credential): boolean {
  return left.userId === right.userId
    && left.username === right.username
    && left.externalId === right.externalId
    && left.passwordHash === right.passwordHash;
}

function ensurePrivateDatabaseFile(path: string): void {
  try {
    const fd = openSync(path, "wx", 0o600);
    closeSync(fd);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }

  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error("Credential database path must be a regular file");
  }
  chmodSync(path, 0o600);
}

function credentialsMatchSql(): string {
  return "user_id = ? AND username = ? COLLATE BINARY AND external_id = ? AND password_hash = ?";
}

function credentialParams(record: Credential): [string, string, string, string] {
  return [record.userId, record.username, record.externalId, record.passwordHash];
}

function getDummyHash(): Promise<string> {
  // This hash is deliberately ephemeral; it is only used to spend password-check work
  // when a username is absent or an input is invalid.
  if (!dummyHashPromise) {
    const dummyPassword = randomBytes(32).toString("base64url");
    dummyHashPromise = Bun.password.hash(dummyPassword, { algorithm: "argon2id" });
    dummyHashPromise.catch(() => { dummyHashPromise = undefined; });
  }
  return dummyHashPromise;
}

let dummyHashPromise: Promise<string> | undefined;

/**
 * A local, persistent credential store. Every lookup goes to SQLite so other
 * processes' committed changes are observed without a process-local cache.
 */
export class Credentials {
  private readonly db: Database;
  private readonly minPasswordLength: number;
  private readonly selectByUserStmt: Statement;
  private readonly selectByUsernameStmt: Statement;
  private readonly insertStmt: Statement;
  private readonly replaceStmt: Statement;
  private readonly removeStmt: Statement;
  private closed = false;

  constructor(dataDir: string, minPasswordLength: unknown = DEFAULT_MIN_PASSWORD_LENGTH) {
    this.minPasswordLength = resolveMinimumPasswordLength(minPasswordLength);
    if (typeof dataDir !== "string" || dataDir.length === 0) throw new TypeError("Invalid data directory");
    const directory = resolve(dataDir);
    if (directory === resolve("/")) throw new TypeError("Invalid data directory");
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    chmodSync(directory, 0o700);

    const databasePath = join(directory, "credentials.sqlite");
    ensurePrivateDatabaseFile(databasePath);
    const db = new Database(databasePath, { create: true });
    try {
      db.exec("PRAGMA busy_timeout = 5000;");
      db.exec("PRAGMA journal_mode = DELETE;");
      db.exec("PRAGMA secure_delete = ON;");
      db.exec(`
        CREATE TABLE IF NOT EXISTS credentials (
          user_id TEXT PRIMARY KEY NOT NULL,
          username TEXT NOT NULL COLLATE BINARY UNIQUE,
          external_id TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL
        ) WITHOUT ROWID;
      `);
      chmodSync(databasePath, 0o600);
      this.selectByUserStmt = db.query(`SELECT ${COLUMNS} FROM credentials WHERE user_id = ?`);
      this.selectByUsernameStmt = db.query(`SELECT ${COLUMNS} FROM credentials WHERE username = ? COLLATE BINARY`);
      this.insertStmt = db.query(`INSERT INTO credentials (${COLUMNS}) VALUES (?, ?, ?, ?)`);
      this.replaceStmt = db.query(`
        UPDATE credentials SET username = ?, password_hash = ?
        WHERE ${credentialsMatchSql()}
      `);
      this.removeStmt = db.query(`DELETE FROM credentials WHERE ${credentialsMatchSql()}`);
    } catch (error) {
      db.close();
      throw error;
    }
    this.db = db;
  }

  warmDummyHash(): void {
    void getDummyHash().catch(() => {});
  }

  // Serialize the final credential check and Core operation with CLI writers in other processes.
  // Keep the callback synchronous. Password hashing and approval hooks run outside this lock.
  transaction<T>(operation: () => T): T {
    return this.db.transaction(operation).immediate();
  }

  close(): void {
    if (this.closed) return;
    this.db.close();
    this.closed = true;
  }

  getByUser(userId: string): Credential | null {
    validateUserId(userId);
    return fromRow(this.selectByUserStmt.get(userId) as Record<string, unknown> | null);
  }

  getByUsername(username: string): Credential | null {
    validateUsername(username);
    return fromRow(this.selectByUsernameStmt.get(username) as Record<string, unknown> | null);
  }

  async verify(username: string, password: string, onError?: () => void): Promise<Credential | null> {
    // Raising the minimum must not lock out users with an existing password.
    if (!USERNAME_PATTERN.test(typeof username === "string" ? username : "") || !isPasswordInput(password)) {
      await this.verifyDummy("invalid credential input", onError);
      return null;
    }

    const record = this.getByUsername(username);
    if (!record) {
      await this.verifyDummy(password, onError);
      return null;
    }

    try {
      const valid = await Bun.password.verify(password, record.passwordHash);
      return valid && this.isCurrent(record) ? record : null;
    } catch {
      onError?.();
      return null;
    }
  }

  get passwordRequirement(): string {
    return passwordRequirement(this.minPasswordLength);
  }

  async prepare(userId: string, username: string, password: string, minPasswordLength = this.minPasswordLength): Promise<Credential> {
    validateUserId(userId);
    validateUsername(username);
    const minimum = resolveMinimumPasswordLength(minPasswordLength);
    if (!isPasswordInput(password) || Array.from(password).length < minimum) {
      throw new TypeError(passwordRequirement(minimum));
    }
    const passwordHash = await Bun.password.hash(password, { algorithm: "argon2id" });
    return {
      userId,
      username,
      externalId: randomBytes(32).toString("base64url"),
      passwordHash,
    };
  }

  insert(record: Credential): void {
    validateRecord(record);
    this.insertStmt.run(...credentialParams(record));
  }

  replace(previous: Credential, next: Credential): void {
    validateRecord(previous);
    validateRecord(next);
    if (previous.userId !== next.userId || previous.externalId !== next.externalId) {
      throw new TypeError("Credential identity cannot change during replacement");
    }

    const result = this.replaceStmt.run(next.username, next.passwordHash, ...credentialParams(previous));
    if (result.changes !== 1) throw new Error("Credential changed before replacement");
  }

  remove(record: Credential): void {
    validateRecord(record);
    const result = this.removeStmt.run(...credentialParams(record));
    if (result.changes !== 1) throw new Error("Credential changed before removal");
  }

  isCurrent(record: Credential): boolean {
    validateRecord(record);
    const current = this.selectByUserStmt.get(record.userId) as Record<string, unknown> | null;
    const stored = fromRow(current);
    return stored !== null && recordsEqual(record, stored);
  }

  private async verifyDummy(password: string, onError?: () => void): Promise<void> {
    try {
      await Bun.password.verify(password, await getDummyHash());
    } catch {
      onError?.();
    }
  }
}
