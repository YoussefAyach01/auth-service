const BASE_URL = process.env.SMOKE_BASE_URL ?? 'http://localhost:3000';

async function expectStatus(res: Response, expected: number, label: string) {
  if (res.status !== expected) {
    const body = await res.text();
    throw new Error(`${label}: expected status ${expected}, got ${res.status} (${body})`);
  }
}

function uniqueEmail(): string {
  return `smoke-${Date.now()}-${Math.random().toString(36).slice(2)}@example.com`;
}

async function main() {
  const health = await fetch(`${BASE_URL}/health`);
  await expectStatus(health, 200, 'GET /health');

  const email = uniqueEmail();
  const password = 'correct horse battery staple';

  const registered = await fetch(`${BASE_URL}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  await expectStatus(registered, 201, 'POST /register');

  const duplicate = await fetch(`${BASE_URL}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  await expectStatus(duplicate, 409, 'POST /register (duplicate)');

  const badLogin = await fetch(`${BASE_URL}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password: 'wrong password' }),
  });
  await expectStatus(badLogin, 401, 'POST /login (wrong password)');

  const unknownLogin = await fetch(`${BASE_URL}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: uniqueEmail(), password }),
  });
  await expectStatus(unknownLogin, 401, 'POST /login (unknown email)');
  if ((await unknownLogin.clone().json()).error !== (await badLogin.clone().json()).error) {
    throw new Error('login error message differs between wrong-password and unknown-email');
  }

  const login = await fetch(`${BASE_URL}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  await expectStatus(login, 200, 'POST /login');
  const { accessToken, refreshToken } = (await login.json()) as {
    accessToken: string;
    refreshToken: string;
  };

  const noAuth = await fetch(`${BASE_URL}/me`);
  await expectStatus(noAuth, 401, 'GET /me (no token)');

  const me = await fetch(`${BASE_URL}/me`, {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  await expectStatus(me, 200, 'GET /me');
  const meBody = (await me.json()) as { email: string };
  if (meBody.email !== email) {
    throw new Error(`GET /me: expected email ${email}, got ${meBody.email}`);
  }

  const refreshed = await fetch(`${BASE_URL}/refresh`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ refreshToken }),
  });
  await expectStatus(refreshed, 200, 'POST /refresh');
  const { refreshToken: newRefreshToken } = (await refreshed.json()) as { refreshToken: string };

  const reuseOldRefresh = await fetch(`${BASE_URL}/refresh`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ refreshToken }),
  });
  await expectStatus(reuseOldRefresh, 401, 'POST /refresh (reused, rotated-out token)');

  const logout = await fetch(`${BASE_URL}/logout`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ refreshToken: newRefreshToken }),
  });
  await expectStatus(logout, 204, 'POST /logout');

  const refreshAfterLogout = await fetch(`${BASE_URL}/refresh`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ refreshToken: newRefreshToken }),
  });
  await expectStatus(refreshAfterLogout, 401, 'POST /refresh (after logout)');

  console.log('All smoke tests passed.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
