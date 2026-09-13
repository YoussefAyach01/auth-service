import Fastify, { type FastifyError } from 'fastify';
import helmet from '@fastify/helmet';
import { config } from './config.js';
import { migrate } from './db.js';
import { registerRoutes } from './routes.js';

export async function buildServer() {
  const app = Fastify({
    logger: {
      level: config.logLevel,
      transport:
        process.env.NODE_ENV === 'production'
          ? undefined
          : { target: 'pino-pretty', options: { colorize: true } },
    },
  });

  await app.register(helmet);

  app.setErrorHandler((err: FastifyError, request, reply) => {
    request.log.error(err);
    const status = err.statusCode ?? 500;
    reply.code(status).send({ error: status < 500 ? err.message : 'internal server error' });
  });

  await registerRoutes(app);

  return app;
}

async function main() {
  await migrate();
  const app = await buildServer();
  await app.listen({ port: config.port, host: '0.0.0.0' });
}

if (process.env.NODE_ENV !== 'test') {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
