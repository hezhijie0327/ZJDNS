import {
  AppShell,
  LanguageToggle,
  SiteNav,
  ThemeToggle,
} from "@hezhijie0327/zjdesign";
import { Wordmark } from "@hezhijie0327/zjdesign/brand";
import { ICON_BTN } from "@hezhijie0327/zjdesign/styles";
import { LogOut } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { logout } from "./api/client";
import type { QueryLogFilter } from "./api/types";
import { LocaleProvider } from "@hezhijie0327/zjdesign/i18n";
import { useLocaleSwitch, useT } from "./i18n";
import { Overview } from "./pages/Overview";
import { QueryLog } from "./pages/QueryLog";
import { Login } from "./pages/Login";

const AUTH_KEY = "zjdns-dashboard-auth";

function currentRoute(): string {
  return location.hash.replace(/^#\/?/, "") || "overview";
}

const NAV = [
  { id: "overview", key: "nav.overview", href: "#/overview" },
  { id: "querylog", key: "nav.querylog", href: "#/querylog" },
] as const;

function Navigation({ route, onLogout }: { route: string; onLogout: () => void }): ReactNode {
  const t = useT();
  const switchLocale = useLocaleSwitch();
  return (
    <SiteNav
      actions={
        <>
          {/* project-specific logout rides left of the shared family group
              (theme -> language always anchors the right edge) */}
          <button
            aria-label={t("app.logout")}
            className={ICON_BTN}
            onClick={onLogout}
            title={t("app.logout")}
            type="button"
          >
            <LogOut aria-hidden="true" className="size-4" />
          </button>
          <ThemeToggle variant="dynamic" />
          <LanguageToggle onClick={switchLocale} />
        </>
      }
      brand={<Wordmark>ZJDNS</Wordmark>}
      collapseKey={route}
      items={NAV.map((n) => ({
        active: route === n.id,
        href: n.href,
        label: t(n.key),
      }))}
      menuId="dashboard-menu"
    />
  );
}

function Shell(): ReactNode {
  const [authed, setAuthed] = useState(() => localStorage.getItem(AUTH_KEY) === "1");
  const [route, setRoute] = useState(currentRoute);
  /** drill-down filter handed from the overview top lists to the query log */
  const [logSeed, setLogSeed] = useState<Partial<QueryLogFilter> | null>(null);

  useEffect(() => {
    const onHash = () => setRoute(currentRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const onLogout = useCallback(() => {
    void logout();
    localStorage.removeItem(AUTH_KEY);
    setAuthed(false);
  }, []);

  const onDrill = useCallback((filter: { search: string }) => {
    setLogSeed(filter);
    location.hash = "#/querylog";
    setRoute("querylog");
  }, []);

  if (!authed) return <Login onLogin={() => { localStorage.setItem(AUTH_KEY, "1"); setAuthed(true); }} />;

  return (
    <AppShell
      backToTopLabel
      header={<Navigation onLogout={onLogout} route={route} />}
      skipLabel
    >
      {route === "querylog"
        ? <QueryLog onSeedConsumed={() => setLogSeed(null)} seed={logSeed} />
        : <Overview onDrill={onDrill} />}
    </AppShell>
  );
}

export function App(): ReactNode {
  return (
    <LocaleProvider initialLocale="zh-CN">
      <Shell />
    </LocaleProvider>
  );
}
