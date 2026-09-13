import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { pool } from './db.js';
import { registerSchema, loginSchema, refreshSchema } from './schemas.js';
import {
  hashPassword,
  verifyPassword,
  signAccessToken,
  verifyAccessToken,
  generateRefreshToken,
  hashRefreshToken,
} from './tokens.js';
import { config } from './config.js';

// A valid argon2id hash of a random string, used to make login take the same
// time whether or not the email exists, so an attacker can't enumerate accounts by timing.
const DUMMY_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$WhcXf6TeQxIQz/HXZDdMzMg91j9RzlKvsx/Pxo0dfCk';

async function requireAuth(request: FastifyRequest, reply: FastifyReply) {
  const header = request.headers.authorization;
  if (!header?.startsWith('Bearer ')) {
    return reply.code(401).send({ error: 'unauthorized' });
  }
  try {
    const payload = verifyAccessToken(header.slice('Bearer '.length));
    request.user = payload;
  } catch {
    return reply.code(401).send({ error: 'unauthorized' });
  }
}

export async function registerRoutes(app: FastifyInstance): Promise<void> {
  app.get('/health', async () => ({ status: 'ok' }));

  app.post('/register', async (request, reply) => {
    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid email or password' });
    }
    const { email, password } = parsed.data;

    const passwordHash = await hashPassword(password);
    try {
      const { rows } = await pool.query(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
        [email, passwordHash],
      );
      return reply.code(201).send(rows[0]);
    } catch (err) {
      if ((err as { code?: string }).code === '23505') {
        return reply.code(409).send({ error: 'email already registered' });
      }
      throw err;
    }
  });

  app.register(async (scoped) => {
    await scoped.register(import('@fastify/rate-limit'), {
      max: config.loginRateLimitMax,
      timeWindow: config.loginRateLimitWindowMs,
    });

    scoped.post('/login', async (request, reply) => {
      const parsed = loginSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'invalid email or password' });
      }
      const { email, password } = parsed.data;

      const { rows } = await pool.query(
        'SELECT id, email, password_hash FROM users WHERE email = $1',
        [email],
      );
      const user = rows[0] as { id: number; email: string; password_hash: string } | undefined;

      const valid = await verifyPassword(user?.password_hash ?? DUMMY_HASH, password);
      if (!user || !valid) {
        return reply.code(401).send({ error: 'invalid email or password' });
      }

      const accessToken = signAccessToken({ sub: user.id, email: user.email });
      const refresh = generateRefreshToken();
      const expiresAt = new Date(Date.now() + config.refreshTokenTtlDays * 86_400_000);
      await pool.query(
        'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
        [user.id, refresh.hash, expiresAt],
      );

      return reply.send({ accessToken, refreshToken: refresh.token });
    });
  });

  app.post('/refresh', async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid refresh token' });
    }
    const providedHash = hashRefreshToken(parsed.data.refreshToken);

    const { rows } = await pool.query(
      `SELECT rt.id, rt.user_id, rt.expires_at, rt.revoked_at, u.email
       FROM refresh_tokens rt
       JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1`,
      [providedHash],
    );
    const record = rows[0] as
      | { id: number; user_id: number; expires_at: Date; revoked_at: Date | null; email: string }
      | undefined;

    if (!record || record.revoked_at || record.expires_at < new Date()) {
      return reply.code(401).send({ error: 'invalid refresh token' });
    }

    // Rotation: revoke the used token and issue a new one, so a stolen (and
    // later replayed) refresh token can't be used twice without detection.
    await pool.query('UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1', [record.id]);

    const newRefresh = generateRefreshToken();
    const expiresAt = new Date(Date.now() + config.refreshTokenTtlDays * 86_400_000);
    await pool.query(
      'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
      [record.user_id, newRefresh.hash, expiresAt],
    );

    const accessToken = signAccessToken({ sub: record.user_id, email: record.email });
    return reply.send({ accessToken, refreshToken: newRefresh.token });
  });

  app.post('/logout', async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid refresh token' });
    }
    const providedHash = hashRefreshToken(parsed.data.refreshToken);
    await pool.query(
      'UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL',
      [providedHash],
    );
    return reply.code(204).send();
  });

  app.get('/me', { preHandler: requireAuth }, async (request, reply) => {
    if (!request.user) return reply.code(401).send({ error: 'unauthorized' });
    return { id: request.user.sub, email: request.user.email };
  });
}
