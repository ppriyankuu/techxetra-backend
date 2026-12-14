import { it, expect } from 'vitest';
import request from 'supertest';
import express from 'express';
import { app } from '../src/app';
import { env, envSchema } from '../src/config/env';
import { loginRateLimiter, createRateLimiter } from '../src/middleware/rate-limiter';

it('restricts browser reads and writes to the configured origin', async () => {
  const origin = new URL(env.FRONTEND_ORIGIN).origin;
  await request(app).get('/missing').set('Origin', origin).expect('Access-Control-Allow-Origin', origin);
  const result = await request(app).post('/missing').set('Origin', 'https://other.invalid')
    .set('x-test-csrf', '1').expect(403);
  expect(result.headers['access-control-allow-origin']).toBeUndefined();
  expect(envSchema.safeParse({ ...env, FRONTEND_ORIGIN: '*' }).success).toBe(false);
});

it('shares client quotas across paths and ignores untrusted forwarding headers', async () => {
  const server = express();
  server.use(createRateLimiter({ windowMs: 60000, max: 1 }));
  for (const [path, status] of [['/one', 404], ['/two', 429]] as const) {
    await request(server).get(path).set('x-test-rate-limit', '1')
      .set('X-Forwarded-For', status === 404 ? '192.0.2.1' : '192.0.2.2').expect(status);
  }
});

it('limits login attempts by normalized email', async () => {
  const server = express();
  server.use(express.json(), loginRateLimiter);
  for (let i = 0; i <= 10; i++) {
    await request(server).post('/').set('x-test-rate-limit', '1')
      .send({ email: i === 10 ? 'A@example.org' : 'a@example.org' }).expect(i === 10 ? 429 : 404);
  }
});
