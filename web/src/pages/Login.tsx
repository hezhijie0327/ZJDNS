import { LockScreen, LanguageToggle, SiteNav, ThemeToggle } from "@hezhijie0327/zjdesign";
import { Wordmark } from "@hezhijie0327/zjdesign/brand";
import { login } from "../api/client";
import { useLocaleSwitch, useT } from "../i18n";

/** Single-admin console: the dashboard is unlocked by passphrase alone (the
 *  username is fixed by the server config), so the family LockScreen carries
 *  the sign-in — under the same SiteNav chrome as the console itself. */
export function Login({ onLogin }: { onLogin: () => void }) {
  const t = useT();
  const switchLocale = useLocaleSwitch();
  const submit = async (password: string): Promise<boolean> => {
    try {
      await login(password);
      onLogin();
      return true;
    } catch {
      return false;
    }
  };
  return (
    <div className="flex min-h-dvh flex-col bg-bg">
      <SiteNav
        actions={
          <>
            <ThemeToggle variant="dynamic" />
            <LanguageToggle onClick={switchLocale} />
          </>
        }
        brand={<Wordmark>ZJDNS</Wordmark>}
        items={[]}
        menuId="login-menu"
      />
      <div className="flex flex-1 items-center justify-center px-4 py-10">
        <LockScreen
          labels={{
            eyebrow: "ZJDNS",
            title: t("login.brand.sub"),
            description: t("login.demoHint"),
            label: t("login.password"),
            submit: t("login.submit"),
            pending: t("login.busy"),
            wrong: t("login.error.default"),
            stamp: "ZJDNS.",
          }}
          onSubmit={submit}
          seed="zjdns-dashboard"
        />
      </div>
    </div>
  );
}
