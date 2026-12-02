import { Globe } from "lucide-react";
import {
  SUPPORTED_LOCALES,
  type LocaleCode,
  useI18n,
} from "../i18n";

export function LanguageSelector({
  variant = "console",
}: {
  variant?: "console" | "webclient";
}) {
  const { locale, setLocale, t } = useI18n();

  if (variant === "webclient") {
    return (
      <label className="inline-flex items-center gap-1 rounded-md border border-neutral-700 bg-neutral-800 px-1.5 py-1 text-[11px] font-medium text-neutral-200 hover:border-amber-500/50">
        <Globe className="h-3 w-3 shrink-0 text-neutral-400" aria-hidden="true" />
        <select
          aria-label={t("common.language")}
          value={locale}
          onChange={(e) => void setLocale(e.target.value as LocaleCode)}
          className="cursor-pointer bg-transparent text-[11px] text-neutral-200 outline-none"
        >
          {SUPPORTED_LOCALES.map((item) => (
            <option
              key={item.code}
              value={item.code}
              className="bg-neutral-900 text-neutral-100"
            >
              {item.nativeName}
            </option>
          ))}
        </select>
      </label>
    );
  }

  return (
    <label className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-xs transition-colors hover:border-amber-500/40">
      <Globe className="cinder-muted h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <select
        aria-label={t("common.language")}
        value={locale}
        onChange={(e) => void setLocale(e.target.value as LocaleCode)}
        className="cursor-pointer bg-transparent text-xs outline-none"
      >
        {SUPPORTED_LOCALES.map((item) => (
          <option
            key={item.code}
            value={item.code}
            className="bg-[var(--bg-surface)] text-[var(--text-primary)]"
          >
            {item.nativeName}
          </option>
        ))}
      </select>
    </label>
  );
}
