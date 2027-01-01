import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import portuguese from "./translations-pt.json";
export type Language = "en" | "pt";
export const THEMES = [
  "graphite",
  "dim",
  "midnight",
  "forest",
  "light",
  "mint",
  "rose",
  "sandstone",
] as const;
export type Theme = (typeof THEMES)[number];
const translations: Record<string, string> = portuguese;
export function translate(text: string, language: Language): string {
  if (language !== "pt") return text;
  const code = /^TypeScript error (TS\d{1,5})$/.exec(text)?.[1];
  if (code) return `${translations["TypeScript compile error"]} ${code}`;
  return translations[text] ?? text;
}
const Preferences = createContext({
  language: "en" as Language,
  theme: "graphite" as Theme,
  setLanguage: (_: Language) => {},
  setTheme: (_: Theme) => {},
  t: (text: string) => text,
});
export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [language, setLanguage] = useState<Language>("en");
  const [theme, setTheme] = useState<Theme>("graphite");
  useEffect(() => {
    document.documentElement.lang = language === "pt" ? "pt-BR" : "en";
    document.documentElement.dataset["theme"] = theme;
    document.documentElement.classList.toggle(
      "dark",
      !["light", "mint", "rose", "sandstone"].includes(theme),
    );
  }, [language, theme]);
  const t = useCallback((text: string) => translate(text, language), [language]);
  return (
    <Preferences.Provider value={{ language, theme, setLanguage, setTheme, t }}>
      {children}
    </Preferences.Provider>
  );
}
export function usePreferences() {
  return useContext(Preferences);
}
