import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LanguageSelector } from "../../src/components/LanguageSelector";
import { formatRelativeTime } from "../../src/lib/format";
import {
  LOCALE_STORAGE_KEY,
  SUPPORTED_LOCALES,
  type LocaleCode,
  type TranslationDict,
  interpolateMessage,
  matchBrowserLocale,
  useI18n,
  useI18nStore,
} from "../../src/i18n";
import en from "../../src/i18n/locales/en";
import zhCN from "../../src/i18n/locales/zh-CN";
import zhTW from "../../src/i18n/locales/zh-TW";
import ja from "../../src/i18n/locales/ja";
import de from "../../src/i18n/locales/de";
import fr from "../../src/i18n/locales/fr";
import es from "../../src/i18n/locales/es";
import ko from "../../src/i18n/locales/ko";
import ru from "../../src/i18n/locales/ru";
import ptBR from "../../src/i18n/locales/pt-BR";

const ALL_DICTS: Record<LocaleCode, TranslationDict> = {
  en,
  "zh-CN": zhCN,
  "zh-TW": zhTW,
  ja,
  de,
  fr,
  es,
  ko,
  ru,
  "pt-BR": ptBR,
};

function extractPlaceholders(str: string): string[] {
  const matches = str.match(/\{[a-zA-Z0-9_]+\}/g) ?? [];
  return Array.from(new Set(matches)).sort();
}

function SampleConsumer() {
  const { locale, t } = useI18n();
  return (
    <div>
      <LanguageSelector />
      <span data-testid="active-locale">{locale}</span>
      <span data-testid="sample-nav">{t("nav.fleet")}</span>
      <span data-testid="sample-wheel">{t("wc.invertWheel")}</span>
      <span data-testid="sample-reltime">{formatRelativeTime(null, t)}</span>
    </div>
  );
}

describe("i18n 10-language parity, browser matching, and runtime switching", () => {
  beforeEach(async () => {
    window.localStorage.clear();
    await act(async () => {
      await useI18nStore.getState().setLocale("en");
    });
  });

  afterEach(async () => {
    cleanup();
    window.localStorage.clear();
    await act(async () => {
      await useI18nStore.getState().setLocale("en");
    });
  });

  it("exposes all 10 supported locales with exact key and placeholder parity against English", () => {
    expect(SUPPORTED_LOCALES.map((l) => l.code)).toEqual([
      "en",
      "zh-CN",
      "zh-TW",
      "ja",
      "de",
      "fr",
      "es",
      "ko",
      "ru",
      "pt-BR",
    ]);

    const enKeys = Object.keys(en).sort();
    expect(enKeys.length).toBeGreaterThan(350);

    for (const [code, dict] of Object.entries(ALL_DICTS) as [LocaleCode, TranslationDict][]) {
      const keys = Object.keys(dict).sort();
      expect(keys, `${code} key set must exactly match en`).toEqual(enKeys);

      for (const key of enKeys as (keyof TranslationDict)[]) {
        const val = dict[key];
        expect(typeof val, `${code}.${key} must be string`).toBe("string");
        expect(val.trim().length, `${code}.${key} must be non-empty`).toBeGreaterThan(0);

        const expectedVars = extractPlaceholders(en[key]);
        const actualVars = extractPlaceholders(val);
        expect(
          actualVars,
          `${code}.${key} placeholders must match en (${expectedVars.join(",")})`,
        ).toEqual(expectedVars);
      }
    }
  });

  it("matches browser BCP-47 language tags cleanly to supported locales", () => {
    expect(matchBrowserLocale("zh-CN")).toBe("zh-CN");
    expect(matchBrowserLocale("zh-Hans-CN")).toBe("zh-CN");
    expect(matchBrowserLocale("zh")).toBe("zh-CN");
    expect(matchBrowserLocale("zh-TW")).toBe("zh-TW");
    expect(matchBrowserLocale("zh-HK")).toBe("zh-TW");
    expect(matchBrowserLocale("zh-Hant")).toBe("zh-TW");
    expect(matchBrowserLocale("ja-JP")).toBe("ja");
    expect(matchBrowserLocale("de-AT")).toBe("de");
    expect(matchBrowserLocale("fr-CA")).toBe("fr");
    expect(matchBrowserLocale("es-MX")).toBe("es");
    expect(matchBrowserLocale("ko-KR")).toBe("ko");
    expect(matchBrowserLocale("ru-RU")).toBe("ru");
    expect(matchBrowserLocale("pt-PT")).toBe("pt-BR");
    expect(matchBrowserLocale("en-GB")).toBe("en");
    expect(matchBrowserLocale("sv-SE")).toBeNull();
  });

  it("interpolates placeholders and switches UI live via LanguageSelector with localStorage persistence", async () => {
    expect(interpolateMessage("Hello {name} ({count})", { name: "Ada", count: 3 })).toBe(
      "Hello Ada (3)",
    );

    render(<SampleConsumer />);
    expect(screen.getByTestId("active-locale").textContent).toBe("en");
    expect(screen.getByTestId("sample-wheel").textContent).toBe("Invert Mouse Wheel");

    const select = screen.getByLabelText("Language") as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "zh-CN" } });

    await waitFor(() => {
      expect(screen.getByTestId("active-locale").textContent).toBe("zh-CN");
      expect(screen.getByTestId("sample-wheel").textContent).toBe(zhCN["wc.invertWheel"]);
    });
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("zh-CN");
    expect(document.documentElement.lang).toBe("zh-CN");

    fireEvent.change(select, { target: { value: "ja" } });
    await waitFor(() => {
      expect(screen.getByTestId("active-locale").textContent).toBe("ja");
      expect(screen.getByTestId("sample-nav").textContent).toBe(ja["nav.fleet"]);
    });
    expect(document.documentElement.lang).toBe("ja");
  });

  it("re-renders formatRelativeTime(null, t) immediately when switching locales", async () => {
    render(<SampleConsumer />);
    expect(screen.getByTestId("sample-reltime").textContent).toBe(en["time.never"]);

    await act(async () => {
      await useI18nStore.getState().setLocale("zh-CN");
    });
    expect(screen.getByTestId("sample-reltime").textContent).toBe(zhCN["time.never"]);

    await act(async () => {
      await useI18nStore.getState().setLocale("ja");
    });
    expect(screen.getByTestId("sample-reltime").textContent).toBe(ja["time.never"]);
  });

  it("does not write localStorage during initial auto-detected locale load, only on explicit setLocale", async () => {
    const origLanguages = Object.getOwnPropertyDescriptor(navigator, "languages");
    const origLanguage = Object.getOwnPropertyDescriptor(navigator, "language");
    try {
      window.localStorage.clear();
      Object.defineProperty(navigator, "languages", {
        value: ["ja-JP"],
        configurable: true,
      });
      Object.defineProperty(navigator, "language", {
        value: "ja-JP",
        configurable: true,
      });

      vi.resetModules();
      const freshI18n = await import("../../src/i18n");

      await waitFor(() => {
        expect(freshI18n.useI18nStore.getState().loading).toBe(false);
        expect(freshI18n.useI18nStore.getState().locale).toBe("ja");
      });
      expect(freshI18n.useI18nStore.getState().messages["nav.fleet"]).toBe(ja["nav.fleet"]);
      expect(document.documentElement.lang).toBe("ja");
      expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBeNull();

      await freshI18n.useI18nStore.getState().setLocale("de");
      expect(freshI18n.useI18nStore.getState().locale).toBe("de");
      expect(document.documentElement.lang).toBe("de");
      expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("de");
    } finally {
      if (origLanguages) {
        Object.defineProperty(navigator, "languages", origLanguages);
      } else {
        delete (navigator as { languages?: readonly string[] }).languages;
      }
      if (origLanguage) {
        Object.defineProperty(navigator, "language", origLanguage);
      } else {
        delete (navigator as { language?: string }).language;
      }
      vi.resetModules();
    }
  });

  it("restores previously loaded locale and <html lang> when dynamic locale load fails", async () => {
    try {
      window.localStorage.clear();
      vi.resetModules();
      vi.doMock("../../src/i18n/locales/de", () => {
        throw new Error("Simulated chunk load failure");
      });

      const freshI18n = await import("../../src/i18n");
      await freshI18n.useI18nStore.getState().setLocale("zh-CN");
      expect(freshI18n.useI18nStore.getState().locale).toBe("zh-CN");
      expect(document.documentElement.lang).toBe("zh-CN");
      expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("zh-CN");

      await freshI18n.useI18nStore.getState().setLocale("de");
      expect(freshI18n.useI18nStore.getState().locale).toBe("zh-CN");
      expect(freshI18n.useI18nStore.getState().loading).toBe(false);
      expect(freshI18n.useI18nStore.getState().messages["nav.fleet"]).toBe(zhCN["nav.fleet"]);
      expect(document.documentElement.lang).toBe("zh-CN");
      expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("zh-CN");
    } finally {
      vi.doUnmock("../../src/i18n/locales/de");
      vi.resetModules();
    }
  });
});
