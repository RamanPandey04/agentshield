import { login } from "./actions";

interface LoginPageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

export default async function LoginPage({ searchParams }: LoginPageProps) {
  const params = await searchParams;
  const error = params.error;
  const message = error === "config"
    ? "Set DASHBOARD_PASSWORD and DASHBOARD_SESSION_SECRET before signing in."
    : error === "invalid" ? "The password was not accepted." : "Sign in to open the dashboard.";

  return (
    <main className="login-shell">
      <section className="login-card" aria-labelledby="login-title">
        <div className="brand-mark" aria-hidden="true">AS</div>
        <p className="eyebrow">AgentShield administration</p>
        <h1 id="login-title">Dashboard sign in</h1>
        <p className="muted">{message}</p>
        <form action={login} className="login-form">
          <label htmlFor="password">Dashboard password</label>
          <input id="password" name="password" type="password" autoComplete="current-password" required />
          <button className="button button-primary" type="submit">Sign in</button>
        </form>
      </section>
    </main>
  );
}
