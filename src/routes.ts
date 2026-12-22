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

/**
 * Swaps a refresh token for a new one, or returns null if it can't be used.
 * A token that was already rotated means two parties hold it, so every refresh
 * token of that user is deleted and they have to log in again.
 */
async function rotateRefreshToken(tokenHash: string) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Lock the user row first, so parallel refreshes run one at a time.
    const users = await client.query(
      `SELECT id, email FROM users
       WHERE id = (SELECT user_id FROM refresh_tokens WHERE token_hash = $1)
       FOR UPDATE`,
      [tokenHash],
    );
    const user = users.rows[0] as { id: number; email: string } | undefined;
    const tokens = await client.query(
      'SELECT id, expires_at, revoked_at FROM refresh_tokens WHERE token_hash = $1',
      [tokenHash],
    );
    const record = tokens.rows[0] as
      | { id: number; expires_at: Date; revoked_at: Date | null }
      | undefined;

    let session: { userId: number; email: string; refreshToken: string } | null = null;
    if (user && record?.revoked_at) {
      await client.query('DELETE FROM refresh_tokens WHERE user_id = $1', [user.id]);
    } else if (user && record && record.expires_at >= new Date()) {
      await client.query('UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1', [record.id]);
      const next = generateRefreshToken();
      const expiresAt = new Date(Date.now() + config.refreshTokenTtlDays * 86_400_000);
      await client.query(
        'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
        [user.id, next.hash, expiresAt],
      );
      session = { userId: user.id, email: user.email, refreshToken: next.token };
    }
    await client.query('COMMIT');
    return session;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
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
    const session = await rotateRefreshToken(providedHash);
    if (!session) {
      return reply.code(401).send({ error: 'invalid refresh token' });
    }

    const accessToken = signAccessToken({ sub: session.userId, email: session.email });
    return reply.send({ accessToken, refreshToken: session.refreshToken });
  });

  app.post('/logout', async (request, reply) => {
    const parsed = refreshSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid refresh token' });
    }
    const providedHash = hashRefreshToken(parsed.data.refreshToken);
    // Delete rather than revoke: `revoked_at` means "rotated", so replaying a
    // logged-out token is just an unknown token, not a sign of theft.
    await pool.query('DELETE FROM refresh_tokens WHERE token_hash = $1 AND revoked_at IS NULL', [
      providedHash,
    ]);
    return reply.code(204).send();
  });

  app.get('/me', { preHandler: requireAuth }, async (request, reply) => {
    if (!request.user) return reply.code(401).send({ error: 'unauthorized' });
    return { id: request.user.sub, email: request.user.email };
  });
}
