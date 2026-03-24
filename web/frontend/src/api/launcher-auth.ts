/**
 * Dashboard launcher token login. Uses plain fetch (not launcherFetch) to avoid
 * redirect loops on 401 while on the login page.
 */
export async function postLauncherDashboardLogin(
  token: string,
): Promise<boolean> {
  const res = await fetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({ token: token.trim() }),
  })
  return res.ok
}
