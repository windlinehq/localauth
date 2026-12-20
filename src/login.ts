import type {
  AuthForm,
  AuthScopeProvider,
  CallInfo,
  JsonSchema,
  PluginContext,
  MintedToken,
} from "@windline/sdk";
import type { Credentials, Credential } from "./credentials";

const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAX_CHALLENGES = 2_048;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const MAX_TRACKED_IDENTITIES = 2_048;
const MAX_ATTEMPTS_PER_WINDOW = 5;
const MAX_CONCURRENT_PER_IDENTITY = 2;
const MAX_CONCURRENT_VERIFICATIONS = 8;
const MAX_USERNAME_LENGTH = 256;
const MAX_PASSWORD_LENGTH = 4_096;

const LOGIN_FAILURE = "Login failed.";
const LOGIN_FAILURE_REASON = "login_failed";

interface Challenge {
  caller: string;
  expiresAt: number;
}

interface AttemptBucket {
  windowStartedAt: number;
  failures: number;
  inFlight: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function eventFailureSchema(): JsonSchema {
  return {
    type: "object",
    properties: {
      provider: { type: "string" },
      reason: { type: "string" },
      caller: { type: "string" },
    },
    required: ["provider", "reason", "caller"],
    additionalProperties: false,
  };
}

function eventVerifySchema(): JsonSchema {
  return {
    type: "object",
    properties: {
      userId: { type: "string" },
      provider: { type: "string" },
      externalId: { type: "string" },
      provisioned: { type: "boolean" },
      caller: { type: "string" },
    },
    required: ["userId", "provider", "externalId", "caller"],
    additionalProperties: false,
  };
}

/** Event schemas exported for the plugin definition's eventSchemas field. */
export const authEventSchemas = Object.freeze({
  "auth@1:AuthVerify": Object.freeze(eventVerifySchema()),
  "auth@1:AuthFail": Object.freeze(eventFailureSchema()),
} as const);

function validCredential(record: Credential): boolean {
  return (
    typeof record.username === "string" &&
    typeof record.userId === "string" &&
    typeof record.externalId === "string" &&
    typeof record.passwordHash === "string" &&
    record.username.length > 0 &&
    record.userId.length > 0 &&
    record.externalId.length > 0 &&
    record.passwordHash.length > 0
  );
}

export function createLogin(
  context: PluginContext,
  credentials: Credentials,
): Pick<AuthScopeProvider, "describe" | "beginLogin" | "completeLogin"> {
  const challenges = new Map<string, Challenge>();
  const attempts = new Map<string, AttemptBucket>();
  let activeVerifications = 0;
  let dummyHashWarmed = false;
  let challengesMonotonic = true;
  let lastChallengeExpiresAt = -Infinity;
  let attemptsMonotonic = true;
  let lastAttemptWindowStart = -Infinity;

  function warn(message: string): void {
    try { context.log(message); } catch { /* Preserve the generic login response. */ }
  }

  function pruneChallenges(now: number): void {
    for (const [id, challenge] of challenges) {
      if (challenge.expiresAt <= now) {
        challenges.delete(id);
      } else if (challengesMonotonic) {
        break;
      }
    }
    if (challenges.size === 0) {
      challengesMonotonic = true;
      lastChallengeExpiresAt = -Infinity;
    }
  }

  function pruneAttempts(now: number): void {
    for (const [identity, bucket] of attempts) {
      if (now - bucket.windowStartedAt >= RATE_WINDOW_MS) {
        if (bucket.inFlight === 0) attempts.delete(identity);
      } else if (attemptsMonotonic) {
        break;
      }
    }
    if (attempts.size === 0) {
      attemptsMonotonic = true;
      lastAttemptWindowStart = -Infinity;
    }
  }

  async function emitFailure(caller: string): Promise<void> {
    try {
      await context.emit("auth@1", "AuthFail", {
        provider: context.name,
        reason: LOGIN_FAILURE_REASON,
        caller,
      }, undefined, { schema: authEventSchemas["auth@1:AuthFail"], editableFields: [] });
    } catch {
      warn("AuthFail event delivery failed.");
    }
  }

  async function fail(caller: string): Promise<never> {
    await emitFailure(caller);
    throw new Error(LOGIN_FAILURE);
  }

  function reserveAttempt(username: string, now: number): AttemptBucket | null {
    pruneAttempts(now);
    if (activeVerifications >= MAX_CONCURRENT_VERIFICATIONS) return null;
    // Usernames are case-sensitive. Failed attempts for Alice must not lock out alice.
    let bucket = attempts.get(username);
    if (!bucket) {
      if (attempts.size >= MAX_TRACKED_IDENTITIES) return null;
      bucket = { windowStartedAt: now, failures: 0, inFlight: 0 };
      if (now < lastAttemptWindowStart) attemptsMonotonic = false;
      else lastAttemptWindowStart = now;
      attempts.set(username, bucket);
    }
    if (
      bucket.failures + bucket.inFlight >= MAX_ATTEMPTS_PER_WINDOW ||
      bucket.inFlight >= MAX_CONCURRENT_PER_IDENTITY
    ) {
      return null;
    }
    bucket.inFlight++;
    activeVerifications++;
    return bucket;
  }

  function releaseAttempt(bucket: AttemptBucket, succeeded: boolean): void {
    bucket.inFlight = Math.max(0, bucket.inFlight - 1);
    activeVerifications = Math.max(0, activeVerifications - 1);
    if (succeeded) bucket.failures = 0;
    else bucket.failures++;
  }

  function attached(record: Credential): boolean {
    return context.permissions.resolveAuthAttachment(context.name, record.externalId) === record.userId;
  }

  return {
    async describe() {
      const form: AuthForm = {
        fields: [
          { id: "username", type: "text", label: "Username", autocomplete: "username", required: true },
          { id: "password", type: "secret", label: "Password", autocomplete: "current-password", required: true },
        ],
        submitLabel: "Sign in",
      };
      return {
        id: context.name,
        label: "Local account",
        flow: "credentials",
        form,
        // Older auth@1 clients only understand fields. Derive both views from one definition.
        fields: form.fields.map(({ id: name, type, label }) =>
          type === "secret" ? { name, label, secret: true } : { name, label }),
      };
    },

    async beginLogin(call: CallInfo) {
      if (!dummyHashWarmed) {
        dummyHashWarmed = true;
        void credentials.warmDummyHash?.();
      }
      const now = Date.now();
      pruneChallenges(now);
      if (challenges.size >= MAX_CHALLENGES) {
        warn("Login challenge limit reached.");
        throw new Error(LOGIN_FAILURE);
      }
      const challengeId = crypto.randomUUID();
      const expiresAt = now + CHALLENGE_TTL_MS;
      if (expiresAt < lastChallengeExpiresAt) challengesMonotonic = false;
      else lastChallengeExpiresAt = expiresAt;
      challenges.set(challengeId, { caller: call.caller, expiresAt });
      return { challengeId, flow: "credentials", expiresAt };
    },

    async completeLogin(call: CallInfo, input) {
      const caller = typeof call?.caller === "string" ? call.caller : "unknown";
      if (!isRecord(input) || typeof input.challengeId !== "string") return fail(caller);

      const challenge = challenges.get(input.challengeId);
      // Consume a known challenge before any later checks so every terminal attempt is single use.
      if (challenge) challenges.delete(input.challengeId);
      const now = Date.now();
      if (!challenge || challenge.expiresAt <= now || challenge.caller !== caller || !isRecord(input.payload)) {
        return fail(caller);
      }

      const { username, password } = input.payload;
      if (
        !Object.hasOwn(input.payload, "username") || !Object.hasOwn(input.payload, "password") ||
        Object.keys(input.payload).length !== 2 ||
        typeof username !== "string" || username.length > MAX_USERNAME_LENGTH ||
        typeof password !== "string" || password.length > MAX_PASSWORD_LENGTH
      ) {
        return fail(caller);
      }

      const reservation = reserveAttempt(username, now);
      if (!reservation) {
        warn("Login throttled by attempt or concurrency limits.");
        return fail(caller);
      }

      let record: Credential | null = null;
      let verified = false;
      try {
        record = await credentials.verify(username, password, () => warn("Password verification failed internally."));
        verified = record !== null && record.username === username && validCredential(record)
          && credentials.isCurrent(record) && attached(record);
      } catch {
        warn("Credential or account attachment verification failed.");
        verified = false;
      } finally {
        releaseAttempt(reservation, verified);
      }
      if (!verified || record === null) return fail(caller);

      const verifiedRecord = record;
      let minted: MintedToken | undefined;
      let cancelled = false;
      try {
        const emitted = await context.emit("auth@1", "AuthVerify", {
          userId: verifiedRecord.userId,
          provider: context.name,
          externalId: verifiedRecord.externalId,
          caller,
        }, async () => {
          // A CLI reset may run while approval hooks are pending. Serialize this last
          // check and mint with the reset, so an old password cannot outlive revocation.
          minted = credentials.transaction(() => {
            if (!credentials.isCurrent(verifiedRecord) || !attached(verifiedRecord)) throw new Error(LOGIN_FAILURE);
            return context.tokens.mint({
              userId: verifiedRecord.userId,
              externalId: verifiedRecord.externalId,
            });
          });
          return {
            tokenId: minted.tokenId,
            userId: minted.userId,
            expiresAt: minted.expiresAt,
          };
        }, { schema: authEventSchemas["auth@1:AuthVerify"], editableFields: [] });
        cancelled = emitted.cancelled;
      } catch {
        warn("AuthVerify or token issuance failed.");
        return fail(caller);
      }

      if (cancelled || !minted) {
        warn(cancelled ? "AuthVerify cancelled login." : "AuthVerify completed without issuing a token.");
        return fail(caller);
      }
      return {
        token: minted.token,
        tokenId: minted.tokenId,
        userId: minted.userId,
        provider: context.name,
        externalId: verifiedRecord.externalId,
        authenticatedAt: Date.now(),
        expiresAt: minted.expiresAt,
      };
    },
  };
}
