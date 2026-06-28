import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest';

vi.mock('../config/logging.js', () => ({ log: vi.fn() }));

import errorHandler from '../middleware/errorHandler.js';

/**
 * Security battery for the centralized error handler (middleware/errorHandler.ts).
 *
 * The handler is the last line before an error reaches the client. Two things
 * matter for security:
 *   1. Information disclosure — internal stack traces must only ever be returned
 *      when NODE_ENV is 'development', never in production.
 *   2. Correct status mapping — auth/permission/validation/conflict errors must
 *      map to 401/403/400/409 and unknown errors must default to 500 so clients
 *      and proxies cannot infer a wrong outcome.
 */

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function makeRes(): any {
  const res: Record<string, unknown> = { statusCode: null, body: null };
  res.status = function (c: number) {
    res.statusCode = c;
    return res;
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  res.json = function (d: any) {
    res.body = d;
    return res;
  };
  return res;
}

describe('errorHandler', () => {
  const originalEnv = process.env.NODE_ENV;
  afterEach(() => {
    process.env.NODE_ENV = originalEnv;
  });
  beforeEach(() => {
    process.env.NODE_ENV = 'production';
  });

  describe('information disclosure', () => {
    it('does NOT leak the stack trace in production', () => {
      const res = makeRes();
      const err = new Error('boom');
      err.stack = 'Error: boom\n    at secret/internal/path.ts:42';
      errorHandler(err, {}, res, () => {});
      expect(res.body.details).toBeUndefined();
      expect(JSON.stringify(res.body)).not.toContain('secret/internal/path.ts');
    });

    it('includes the stack only when NODE_ENV is development', () => {
      process.env.NODE_ENV = 'development';
      const res = makeRes();
      const err = new Error('boom');
      err.stack = 'STACK_MARKER';
      errorHandler(err, {}, res, () => {});
      expect(res.body.details).toBe('STACK_MARKER');
    });
  });

  describe('status code mapping', () => {
    it('defaults unknown errors to 500 with a generic message', () => {
      const res = makeRes();
      errorHandler({ name: 'WeirdError', message: 'x' }, {}, res, () => {});
      expect(res.statusCode).toBe(500);
    });

    it('maps UnauthorizedError to 401 with a fixed message', () => {
      const res = makeRes();
      errorHandler(
        { name: 'UnauthorizedError', message: 'orig' },
        {},
        res,
        () => {}
      );
      expect(res.statusCode).toBe(401);
      expect(res.body.error).toMatch(/Unauthorized/);
    });

    it('maps ForbiddenError to 403', () => {
      const res = makeRes();
      errorHandler({ name: 'ForbiddenError' }, {}, res, () => {});
      expect(res.statusCode).toBe(403);
    });

    it('maps ValidationError to 400 and preserves its message', () => {
      const res = makeRes();
      errorHandler(
        { name: 'ValidationError', message: 'bad field x' },
        {},
        res,
        () => {}
      );
      expect(res.statusCode).toBe(400);
      expect(res.body.error).toBe('bad field x');
    });

    it('maps a Postgres unique-violation (23505) to 409 conflict', () => {
      const res = makeRes();
      errorHandler({ code: '23505', message: 'dup' }, {}, res, () => {});
      expect(res.statusCode).toBe(409);
      expect(res.body.error).toMatch(/Conflict/);
    });

    it('honors an explicit statusCode on the error', () => {
      const res = makeRes();
      errorHandler({ statusCode: 418, message: 'teapot' }, {}, res, () => {});
      expect(res.statusCode).toBe(418);
    });
  });
});
