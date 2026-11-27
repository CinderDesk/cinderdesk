export interface PasswordPolicy {
  min_length: number;
  max_length: number;
  min_char_classes: number;
  forbid_username: boolean;
  reject_common_passwords: boolean;
}

export type PasswordViolationCode =
  | "forbidden_control_or_format_char"
  | "too_short"
  | "too_long"
  | "insufficient_char_classes"
  | "contains_username"
  | "common_password";

export interface PasswordAnalysis {
  scalarLen: number;
  hasLowercase: boolean;
  hasUppercase: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  hasForbiddenControlOrFormat: boolean;
  classCount: number;
  classNames: Array<"lowercase" | "uppercase" | "digit" | "symbol">;
}

export interface PasswordEvaluation {
  valid: boolean;
  analysis: PasswordAnalysis;
  codes: PasswordViolationCode[];
  score: 0 | 1 | 2 | 3 | 4;
}

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  min_length: 8,
  max_length: 128,
  min_char_classes: 2,
  forbid_username: true,
  reject_common_passwords: true,
};

const RE_CC_OR_CF = /[\p{Cc}\p{Cf}]/u;
const RE_LL = /^\p{Ll}$/u;
const RE_LU = /^\p{Lu}$/u;
const RE_ND = /^\p{Nd}$/u;
const RE_VISIBLE_SYMBOL = /^[\p{P}\p{S}]$/u;

const COMMON_WEAK_PASSWORDS = new Set<string>([
  "00000000",
  "01234567",
  "11111111",
  "12341234",
  "12344321",
  "12345678",
  "123456789",
  "1234567890",
  "76543210",
  "87654321",
  "88888888",
  "98765432",
  "99999999",
  "abc12345",
  "abcd1234",
  "admin123",
  "admin1234",
  "administrator",
  "asdf1234",
  "asdfghjk",
  "baseball",
  "batman123",
  "changeme",
  "changeme1",
  "cinderdesk",
  "cinderdesk123",
  "computer",
  "default1",
  "dragon123",
  "football",
  "guest123",
  "iloveyou",
  "letmein1",
  "letmein123",
  "master123",
  "monkey123",
  "p@ssw0rd",
  "p@ssword",
  "passw0rd",
  "password",
  "password1",
  "password123",
  "princess",
  "qazwsxed",
  "qwerty12",
  "qwerty123",
  "qwertyuiop",
  "root1234",
  "rustdesk",
  "rustdesk123",
  "shadow123",
  "sunshine",
  "superman",
  "test1234",
  "toor1234",
  "trustno1",
  "welcome1",
  "welcome123",
  "zaq12wsx",
  "zxcvbnm1",
]);

export function normalizeIdentifier(value: string): string {
  return value.trim().toLowerCase();
}

export function isCommonWeakPassword(password: string): boolean {
  const norm = normalizeIdentifier(password);
  if (COMMON_WEAK_PASSWORDS.has(norm)) {
    return true;
  }
  const scalars = Array.from(norm);
  if (scalars.length >= 8 && scalars.every((ch) => ch === scalars[0])) {
    return true;
  }
  return false;
}

export function analyzePassword(password: string): PasswordAnalysis {
  const scalars = Array.from(password);
  let hasLowercase = false;
  let hasUppercase = false;
  let hasDigit = false;
  let hasSymbol = false;
  let hasForbiddenControlOrFormat = false;

  for (const ch of scalars) {
    if (RE_CC_OR_CF.test(ch)) {
      hasForbiddenControlOrFormat = true;
      continue;
    }
    if (RE_LL.test(ch)) {
      hasLowercase = true;
    } else if (RE_LU.test(ch)) {
      hasUppercase = true;
    } else if (RE_ND.test(ch)) {
      hasDigit = true;
    } else if (RE_VISIBLE_SYMBOL.test(ch)) {
      hasSymbol = true;
    }
  }

  const classNames: Array<"lowercase" | "uppercase" | "digit" | "symbol"> = [];
  if (hasLowercase) classNames.push("lowercase");
  if (hasUppercase) classNames.push("uppercase");
  if (hasDigit) classNames.push("digit");
  if (hasSymbol) classNames.push("symbol");

  return {
    scalarLen: scalars.length,
    hasLowercase,
    hasUppercase,
    hasDigit,
    hasSymbol,
    hasForbiddenControlOrFormat,
    classCount: classNames.length,
    classNames,
  };
}

function computeStrengthScore(
  analysis: PasswordAnalysis,
  codes: PasswordViolationCode[],
): 0 | 1 | 2 | 3 | 4 {
  if (analysis.scalarLen === 0) return 0;
  if (codes.length > 0) return 1;
  let score = 2;
  if (analysis.scalarLen >= 12 || analysis.classCount >= 3) score += 1;
  if (analysis.scalarLen >= 14 && analysis.classCount >= 3) score += 1;
  else if (analysis.scalarLen >= 12 && analysis.classCount === 4) score += 1;
  return Math.min(4, score) as 0 | 1 | 2 | 3 | 4;
}

export function evaluateLongTermPassword(
  password: string,
  username: string | null | undefined,
  policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY,
): PasswordEvaluation {
  const analysis = analyzePassword(password);
  const codes: PasswordViolationCode[] = [];

  if (analysis.hasForbiddenControlOrFormat) {
    codes.push("forbidden_control_or_format_char");
  }
  if (analysis.scalarLen < policy.min_length) {
    codes.push("too_short");
  }
  if (analysis.scalarLen > policy.max_length) {
    codes.push("too_long");
  }
  if (analysis.classCount < policy.min_char_classes) {
    codes.push("insufficient_char_classes");
  }
  if (policy.forbid_username && username) {
    const unameNorm = normalizeIdentifier(username);
    if (unameNorm.length > 0 && normalizeIdentifier(password).includes(unameNorm)) {
      codes.push("contains_username");
    }
  }
  if (policy.reject_common_passwords && isCommonWeakPassword(password)) {
    codes.push("common_password");
  }

  return {
    valid: codes.length === 0,
    analysis,
    codes,
    score: computeStrengthScore(analysis, codes),
  };
}

export function evaluateTemporaryPassword(
  password: string,
  username: string | null | undefined,
): PasswordEvaluation {
  const analysis = analyzePassword(password);
  const codes: PasswordViolationCode[] = [];

  if (analysis.hasForbiddenControlOrFormat) {
    codes.push("forbidden_control_or_format_char");
  }
  if (analysis.scalarLen < 8) {
    codes.push("too_short");
  }
  if (analysis.scalarLen > 128) {
    codes.push("too_long");
  }
  if (username) {
    const unameNorm = normalizeIdentifier(username);
    if (unameNorm.length > 0 && normalizeIdentifier(password).includes(unameNorm)) {
      codes.push("contains_username");
    }
  }
  if (isCommonWeakPassword(password)) {
    codes.push("common_password");
  }

  return {
    valid: codes.length === 0,
    analysis,
    codes,
    score: computeStrengthScore(analysis, codes),
  };
}

const UNAMBIGUOUS_LOWER = "abcdefghijkmnpqrstuvwxyz";
const UNAMBIGUOUS_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const UNAMBIGUOUS_DIGITS = "23456789";
const UNAMBIGUOUS_ALL = UNAMBIGUOUS_LOWER + UNAMBIGUOUS_UPPER + UNAMBIGUOUS_DIGITS;

function randomIndex(bound: number): number {
  const arr = new Uint32Array(1);
  const limit = 0xffff_ffff - (0xffff_ffff % bound);
  for (;;) {
    crypto.getRandomValues(arr);
    const value = arr[0];
    if (value !== undefined && value < limit) {
      return value % bound;
    }
  }
}

export function generateTemporaryPassword(username?: string | null): string {
  for (;;) {
    const chars: string[] = [
      UNAMBIGUOUS_LOWER.charAt(randomIndex(UNAMBIGUOUS_LOWER.length)),
      UNAMBIGUOUS_UPPER.charAt(randomIndex(UNAMBIGUOUS_UPPER.length)),
      UNAMBIGUOUS_DIGITS.charAt(randomIndex(UNAMBIGUOUS_DIGITS.length)),
    ];
    while (chars.length < 8) {
      chars.push(UNAMBIGUOUS_ALL.charAt(randomIndex(UNAMBIGUOUS_ALL.length)));
    }
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = randomIndex(i + 1);
      const tmp = chars[i] ?? "";
      chars[i] = chars[j] ?? "";
      chars[j] = tmp;
    }
    const candidate = chars.join("");
    if (evaluateTemporaryPassword(candidate, username).valid) {
      return candidate;
    }
  }
}

export function describeViolationCode(
  code: PasswordViolationCode,
  policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY,
): string {
  switch (code) {
    case "forbidden_control_or_format_char":
      return "Must not contain control or invisible format characters";
    case "too_short":
      return `Must be at least ${policy.min_length} characters`;
    case "too_long":
      return `Must be at most ${policy.max_length} characters`;
    case "insufficient_char_classes":
      return `Must include at least ${policy.min_char_classes} character classes (lowercase, uppercase, digits, symbols)`;
    case "contains_username":
      return "Must not contain the username";
    case "common_password":
      return "Too common or trivial";
  }
}
