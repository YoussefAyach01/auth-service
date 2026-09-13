function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required env var: ${name}`);
  }
  return value;
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  databaseUrl: process.env.DATABASE_URL ?? 'postgres://authsvc:authsvc@localhost:5432/authsvc',
  jwtAccessSecret:
    process.env.NODE_ENV === 'test'
      ? (process.env.JWT_ACCESS_SECRET ?? 'test-secret-not-for-production-xxxxxxxxxxxxxxxx')
      : required('JWT_ACCESS_SECRET'),
  accessTokenTtlSeconds: Number(process.env.ACCESS_TOKEN_TTL_SECONDS ?? 900),
  refreshTokenTtlDays: Number(process.env.REFRESH_TOKEN_TTL_DAYS ?? 7),
  loginRateLimitMax: Number(process.env.LOGIN_RATE_LIMIT_MAX ?? 5),
  loginRateLimitWindowMs: Number(process.env.LOGIN_RATE_LIMIT_WINDOW_MS ?? 60_000),
  logLevel: process.env.LOG_LEVEL ?? 'info',
};
