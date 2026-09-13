import { randomBytes, createHash } from 'node:crypto';
import { hash as argon2Hash, verify as argon2Verify } from '@node-rs/argon2';
import jwt from 'jsonwebtoken';
import { config } from './config.js';

export async function hashPassword(password: string): Promise<string> {
  return argon2Hash(password, { algorithm: 2 /* argon2id */ });
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  return argon2Verify(hash, password);
}

export interface AccessTokenPayload {
  sub: number;
  email: string;
}

export function signAccessToken(payload: AccessTokenPayload): string {
  return jwt.sign(payload, config.jwtAccessSecret, {
    expiresIn: config.accessTokenTtlSeconds,
  });
}

export function verifyAccessToken(token: string): AccessTokenPayload {
  const payload = jwt.verify(token, config.jwtAccessSecret);
  return payload as unknown as AccessTokenPayload;
}

export function generateRefreshToken(): { token: string; hash: string } {
  const token = randomBytes(32).toString('base64url');
  return { token, hash: hashRefreshToken(token) };
}

export function hashRefreshToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}
