/** Dashboard UI copy: EN baseline + zh-CN mirror, translated through
 *  ZJDesign's LocaleProvider (which owns persistence and <html lang>). */

import { createTranslator, useZjLocale } from "@hezhijie0327/zjdesign/i18n";
import { useMemo } from "react";
import { EN, type StringKey } from "./en";
import { ZH } from "./zh";

export type { StringKey } from "./en";

/** Context-free translator for document.title and non-reactive callers. */
export const translateFor = createTranslator<StringKey>({ en: EN, "zh-CN": ZH }, EN);

/** Reactive dashboard translator bound to ZJDesign's LocaleProvider. */
export function useT() {
  const { locale } = useZjLocale();
  return useMemo(() => translateFor(locale), [locale]);
}

/** UI language switch (en <-> zh-CN). */
export function useLocaleSwitch(): () => void {
  return useZjLocale().toggleLocale;
}
