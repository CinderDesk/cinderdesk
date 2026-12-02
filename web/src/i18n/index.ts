import { create } from "zustand";
import en from "./locales/en";

export const SUPPORTED_LOCALES = [
  { code: "en", label: "English", nativeName: "English" },
  { code: "zh-CN", label: "Chinese (Simplified)", nativeName: "简体中文" },
  { code: "zh-TW", label: "Chinese (Traditional)", nativeName: "繁體中文" },
  { code: "ja", label: "Japanese", nativeName: "日本語" },
  { code: "de", label: "German", nativeName: "Deutsch" },
  { code: "fr", label: "French", nativeName: "Français" },
  { code: "es", label: "Spanish", nativeName: "Español" },
  { code: "ko", label: "Korean", nativeName: "한국어" },
  { code: "ru", label: "Russian", nativeName: "Русский" },
  { code: "pt-BR", label: "Portuguese (Brazil)", nativeName: "Português (Brasil)" },
] as const;

export type LocaleCode = (typeof SUPPORTED_LOCALES)[number]["code"];
export type TranslationKey = keyof typeof en;
export type TranslationDict = Record<TranslationKey, string>;
export type TranslationVars = Record<string, string | number>;

export const LOCALE_STORAGE_KEY = "cinderdesk_locale";

const VALID_LOCALE_CODES = new Set<string>(SUPPORTED_LOCALES.map((l) => l.code));

export function isLocaleCode(value: string | null | undefined): value is LocaleCode {
  return Boolean(value && VALID_LOCALE_CODES.has(value));
}

/**
 * Matches a BCP-47 language tag (e.g. `zh-HK`, `zh-Hans-CN`, `ja-JP`, `pt-PT`) to one of
 * CinderDesk's supported locales, falling back to `"en"`.
 */
export function matchBrowserLocale(tag: string | null | undefined): LocaleCode | null {
  if (!tag) return null;
  const trimmed = tag.trim();
  if (!trimmed) return null;
  if (isLocaleCode(trimmed)) return trimmed;

  const lower = trimmed.toLowerCase();
  if (lower.startsWith("zh")) {
    if (
      lower.includes("tw") ||
      lower.includes("hk") ||
      lower.includes("mo") ||
      lower.includes("hant")
    ) {
      return "zh-TW";
    }
    return "zh-CN";
  }
  if (lower.startsWith("ja")) return "ja";
  if (lower.startsWith("de")) return "de";
  if (lower.startsWith("fr")) return "fr";
  if (lower.startsWith("es")) return "es";
  if (lower.startsWith("ko")) return "ko";
  if (lower.startsWith("ru")) return "ru";
  if (lower.startsWith("pt")) return "pt-BR";
  if (lower.startsWith("en")) return "en";
  return null;
}

export function resolveInitialLocale(): LocaleCode {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
      if (isLocaleCode(saved)) return saved;
    }
  } catch {
    // Restricted storage (e.g. private browsing / iframe sandbox)
  }

  if (typeof navigator !== "undefined") {
    const candidates: string[] = [];
    if (Array.isArray(navigator.languages)) {
      candidates.push(...navigator.languages);
    }
    if (navigator.language) {
      candidates.push(navigator.language);
    }
    for (const candidate of candidates) {
      const matched = matchBrowserLocale(candidate);
      if (matched) return matched;
    }
  }

  return "en";
}

const LOCALE_LOADERS: Record<
  Exclude<LocaleCode, "en">,
  () => Promise<{ default: TranslationDict }>
> = {
  "zh-CN": () => import("./locales/zh-CN"),
  "zh-TW": () => import("./locales/zh-TW"),
  ja: () => import("./locales/ja"),
  de: () => import("./locales/de"),
  fr: () => import("./locales/fr"),
  es: () => import("./locales/es"),
  ko: () => import("./locales/ko"),
  ru: () => import("./locales/ru"),
  "pt-BR": () => import("./locales/pt-BR"),
};

const loadedDicts: Partial<Record<LocaleCode, TranslationDict>> = {
  en,
};

function applyDocumentLang(locale: LocaleCode): void {
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.lang = locale;
  }
}

export function interpolateMessage(
  template: string,
  vars?: TranslationVars,
): string {
  if (!vars) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, key: string) => {
    const val = vars[key];
    return val === undefined ? match : String(val);
  });
}

interface I18nState {
  locale: LocaleCode;
  messages: TranslationDict;
  loading: boolean;
  setLocale: (next: LocaleCode) => Promise<void>;
}

const initialLocale = resolveInitialLocale();
applyDocumentLang(initialLocale);

let localeLoadSeq = 0;
let lastLoadedLocale: LocaleCode = "en";

function persistLocale(locale: LocaleCode): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    }
  } catch {
    // Ignore storage failures
  }
}

async function loadLocale(
  next: LocaleCode,
  options: { persist: boolean },
): Promise<void> {
  const reqId = ++localeLoadSeq;
  const fallbackLocale = lastLoadedLocale;
  const fallbackMessages = loadedDicts[fallbackLocale] ?? en;

  const cached = loadedDicts[next];
  if (cached) {
    lastLoadedLocale = next;
    if (options.persist) {
      persistLocale(next);
    }
    applyDocumentLang(next);
    useI18nStore.setState({ locale: next, messages: cached, loading: false });
    return;
  }

  applyDocumentLang(next);
  useI18nStore.setState({ locale: next, loading: true });
  try {
    const mod = await LOCALE_LOADERS[next as Exclude<LocaleCode, "en">]();
    loadedDicts[next] = mod.default;
    if (reqId === localeLoadSeq) {
      lastLoadedLocale = next;
      if (options.persist) {
        persistLocale(next);
      }
      applyDocumentLang(next);
      useI18nStore.setState({
        locale: next,
        messages: mod.default,
        loading: false,
      });
    }
  } catch {
    if (reqId === localeLoadSeq) {
      applyDocumentLang(fallbackLocale);
      useI18nStore.setState({
        locale: fallbackLocale,
        messages: fallbackMessages,
        loading: false,
      });
    }
  }
}

export const useI18nStore = create<I18nState>(() => ({
  locale: initialLocale,
  messages: loadedDicts[initialLocale] ?? en,
  loading: initialLocale !== "en",
  setLocale: (next: LocaleCode) => loadLocale(next, { persist: true }),
}));

// Kick off lazy load immediately when initial resolved locale is non-English
// without persisting to localStorage so auto-detected browser locale stays dynamic.
if (initialLocale !== "en") {
  void loadLocale(initialLocale, { persist: false });
}

export function translate(key: TranslationKey, vars?: TranslationVars): string {
  const dict = useI18nStore.getState().messages;
  const raw = dict[key] ?? en[key] ?? key;
  return interpolateMessage(raw, vars);
}

export function useI18n() {
  const locale = useI18nStore((s) => s.locale);
  const messages = useI18nStore((s) => s.messages);
  const loading = useI18nStore((s) => s.loading);
  const setLocale = useI18nStore((s) => s.setLocale);

  const t = (key: TranslationKey, vars?: TranslationVars): string => {
    const raw = messages[key] ?? en[key] ?? key;
    return interpolateMessage(raw, vars);
  };

  return { locale, loading, setLocale, t };
}
