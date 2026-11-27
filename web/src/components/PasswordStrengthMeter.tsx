import { Check, CircleAlert } from "lucide-react";
import {
  DEFAULT_PASSWORD_POLICY,
  type PasswordPolicy,
  describeViolationCode,
  evaluateLongTermPassword,
  evaluateTemporaryPassword,
} from "../lib/passwordPolicy";

const SCORE_LABELS: Record<0 | 1 | 2 | 3 | 4, string> = {
  0: "Empty",
  1: "Weak",
  2: "Acceptable",
  3: "Good",
  4: "Strong",
};

const SCORE_COLORS: Record<0 | 1 | 2 | 3 | 4, string> = {
  0: "bg-slate-400/25",
  1: "bg-rose-500",
  2: "bg-amber-500",
  3: "bg-emerald-500",
  4: "bg-emerald-400",
};

export function PasswordStrengthMeter({
  password,
  username,
  policy = DEFAULT_PASSWORD_POLICY,
  mode = "long_term",
}: {
  password: string;
  username?: string | null;
  policy?: PasswordPolicy;
  mode?: "long_term" | "temporary";
}) {
  const evaluation =
    mode === "temporary"
      ? evaluateTemporaryPassword(password, username)
      : evaluateLongTermPassword(password, username, policy);

  const effectivePolicy: PasswordPolicy =
    mode === "temporary"
      ? {
          min_length: 8,
          max_length: 128,
          min_char_classes: 1,
          forbid_username: true,
          reject_common_passwords: true,
        }
      : policy;

  const activeColor = SCORE_COLORS[evaluation.score];

  return (
    <div className="space-y-2 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="cinder-muted">
          {mode === "temporary" ? "Temporary password strength" : "Password strength"}
        </span>
        <span
          className={`font-medium ${
            evaluation.score <= 1
              ? "text-rose-500"
              : evaluation.score === 2
                ? "text-amber-500"
                : "text-emerald-500"
          }`}
        >
          {SCORE_LABELS[evaluation.score]}
        </span>
      </div>

      <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
        {[1, 2, 3, 4].map((segment) => (
          <div
            key={segment}
            className={`h-1.5 rounded-full transition-colors ${
              evaluation.score >= segment ? activeColor : "bg-slate-500/20"
            }`}
          />
        ))}
      </div>

      {password.length > 0 && evaluation.codes.length > 0 ? (
        <ul className="space-y-1 text-[11px] text-rose-500 dark:text-rose-300">
          {evaluation.codes.map((code) => (
            <li key={code} className="flex items-start gap-1.5">
              <CircleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{describeViolationCode(code, effectivePolicy)}</span>
            </li>
          ))}
        </ul>
      ) : password.length > 0 && evaluation.valid ? (
        <p className="flex items-center gap-1.5 text-[11px] text-emerald-600 dark:text-emerald-300">
          <Check className="h-3.5 w-3.5 shrink-0" />
          <span>
            {mode === "temporary"
              ? "Meets temporary password requirements"
              : "Meets server password policy"}
          </span>
        </p>
      ) : (
        <p className="cinder-muted text-[11px]">
          {mode === "temporary"
            ? "At least 8 characters, not common or containing the username."
            : `At least ${policy.min_length} characters and ${policy.min_char_classes} character class${policy.min_char_classes === 1 ? "" : "es"}.`}
        </p>
      )}
    </div>
  );
}
