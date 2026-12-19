export const DEFAULT_MIN_PASSWORD_LENGTH = 15;
export const MAX_PASSWORD_BYTES = 1024;

export function resolveMinimumPasswordLength(value: unknown): number {
  if (value === undefined) return DEFAULT_MIN_PASSWORD_LENGTH;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > MAX_PASSWORD_BYTES) {
    throw new TypeError(`minPasswordLength must be an integer from 1 to ${MAX_PASSWORD_BYTES}.`);
  }
  return value;
}

export function passwordRequirement(minPasswordLength: number): string {
  const unit = minPasswordLength === 1 ? "character" : "characters";
  return `Use at least ${minPasswordLength} ${unit} and at most ${MAX_PASSWORD_BYTES} UTF-8 bytes for the password.`;
}
