// Live password rules shown under the password fields (designs:
// PasswordForced, Account). They mirror the server policy (F-001, SEC-20);
// the server stays the authority.

export const MIN_PASSWORD = 12;
export const MAX_PASSWORD = 128;

export interface PasswordRules {
  length: boolean;
  notUsername: boolean;
  match: boolean;
}

export function checkPassword(username: string, next: string, confirm: string): PasswordRules {
  const length = [...next].length;
  return {
    length: length >= MIN_PASSWORD && length <= MAX_PASSWORD,
    notUsername: next.length > 0 && next.trim().toLowerCase() !== username.toLowerCase(),
    match: confirm.length > 0 && next === confirm,
  };
}

export function allMet(r: PasswordRules): boolean {
  return r.length && r.notUsername && r.match;
}
