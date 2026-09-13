import type { AccessTokenPayload } from './tokens.js';

declare module 'fastify' {
  interface FastifyRequest {
    user?: AccessTokenPayload;
  }
}
