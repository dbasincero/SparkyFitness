import { vi, beforeEach, describe, expect, it } from 'vitest';

/**
 * Security battery for the authenticate middleware (middleware/authMiddleware.ts).
 *
 * Two security-critical behaviors are pinned here, separate from the caching
 * concern covered in authMiddleware.cache.test.ts:
 *
 *  1. Bearer-token classification — long, dot-free tokens are treated as API
 *     keys (x-api-key), while short/dotted tokens are treated as session
 *     tokens. Misclassifying one as the other breaks auth or rate limiting.
 *
 *  2. Context-switch (acting-as) authorization — the sparky_active_user_id
 *     cookie must NOT let a user read another user's data unless
 *     canAccessUserData grants it. This is the IDOR guard: on denial the
 *     middleware must fall back to the authenticated user's own id, never the
 *     requested victim id.
 */

const { mockGetSession, mockCanAccess } = vi.hoisted(() => ({
  mockGetSession: vi.fn(),
  mockCanAccess: vi.fn(),
}));

vi.mock('../auth.js', () => ({
  auth: {
    api: { getSession: mockGetSession },
    options: {
      advanced: { cookiePrefix: 'sparky', useSecureCookies: false },
      secret: 'test-secret',
    },
  },
}));

vi.mock('../models/userRepository.js', () => ({
  default: {
    ensureUserInitialization: vi.fn().mockResolvedValue(undefined),
    getUserRole: vi.fn().mockResolvedValue('user'),
    updateUserLastLogin: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock('../utils/permissionUtils.js', () => ({
  canAccessUserData: mockCanAccess,
}));

vi.mock('../config/logging.js', () => ({ log: vi.fn() }));

vi.mock('better-call', () => ({
  serializeSignedCookie: vi.fn().mockResolvedValue('=signed-cookie-value'),
}));

import { authenticate } from '../middleware/authMiddleware.js';
import { clearApiKeySessionCache } from '../utils/apiKeySessionCache.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function makeRes(): any {
  const res: Record<string, unknown> = { statusCode: null, body: null };
  res.set = () => res;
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

describe('authenticate: Bearer-token classification', () => {
  beforeEach(() => {
    clearApiKeySessionCache();
    mockGetSession.mockReset().mockResolvedValue({ user: { id: 'u1' } });
    mockCanAccess.mockReset().mockResolvedValue(false);
  });

  it('routes a long dot-free Bearer token to the x-api-key header', async () => {
    const apiKey = 'k'.repeat(64);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const req: any = {
      headers: { authorization: `Bearer ${apiKey}` },
      cookies: {},
      path: '/api/x',
    };
    await authenticate(req, makeRes(), vi.fn());
    expect(req.headers['x-api-key']).toBe(apiKey);
    expect(req.headers.authorization).toBeUndefined();
  });

  it('does NOT treat a short Bearer token as an API key (session path instead)', async () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const req: any = {
      headers: { authorization: 'Bearer short.session.token' },
      cookies: {},
      path: '/api/x',
    };
    await authenticate(req, makeRes(), vi.fn());
    expect(req.headers['x-api-key']).toBeUndefined();
    // converted to a session cookie instead
    expect(req.headers.cookie).toContain('sparky.session_token=');
    expect(req.headers.authorization).toBeUndefined();
  });

  it('does NOT treat a 64-char token that contains a dot as an API key', async () => {
    // A JWT-like value of sufficient length but with dots must go the session route.
    const dotted = 'a'.repeat(40) + '.' + 'b'.repeat(23); // length 64, has a dot
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const req: any = {
      headers: { authorization: `Bearer ${dotted}` },
      cookies: {},
      path: '/api/x',
    };
    await authenticate(req, makeRes(), vi.fn());
    expect(req.headers['x-api-key']).toBeUndefined();
    expect(req.headers.cookie).toContain('sparky.session_token=');
  });

  it('rejects a request with no credentials (401)', async () => {
    mockGetSession.mockResolvedValue(null);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const req: any = { headers: {}, cookies: {}, path: '/api/x' };
    const res = makeRes();
    const next = vi.fn();
    await authenticate(req, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(401);
  });
});

describe('authenticate: context-switch (acting-as) IDOR guard', () => {
  beforeEach(() => {
    clearApiKeySessionCache();
    mockGetSession.mockReset().mockResolvedValue({ user: { id: 'attacker' } });
    mockCanAccess.mockReset();
  });

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  function reqActingAs(victimId: string): any {
    return {
      headers: {},
      cookies: { sparky_active_user_id: victimId },
      path: '/api/x',
    };
  }

  it('DENIES the switch and falls back to the authenticated user when no permission exists', async () => {
    mockCanAccess.mockResolvedValue(false);
    const req = reqActingAs('victim');
    const next = vi.fn();
    await authenticate(req, makeRes(), next);

    expect(next).toHaveBeenCalledTimes(1);
    // Must NOT adopt the victim id as the RLS target.
    expect(req.activeUserId).toBe('attacker');
    expect(req.userId).toBe('attacker');
    expect(req.userId).not.toBe('victim');
  });

  it('ALLOWS the switch only when canAccessUserData grants access', async () => {
    // Grant on at least one of the checked permissions (reports/diary/checkin).
    mockCanAccess.mockResolvedValue(true);
    const req = reqActingAs('owner');
    await authenticate(req, makeRes(), vi.fn());

    expect(req.activeUserId).toBe('owner');
    expect(req.userId).toBe('owner');
    // The actual logged-in actor is still tracked for admin/escalation checks.
    expect(req.authenticatedUserId).toBe('attacker');
  });

  it('ignores the cookie when it equals the authenticated user (no self-switch lookup)', async () => {
    const req = reqActingAs('attacker'); // same as session user
    await authenticate(req, makeRes(), vi.fn());
    expect(req.userId).toBe('attacker');
    expect(mockCanAccess).not.toHaveBeenCalled();
  });

  it('checks permission against the AUTHENTICATED actor, not the requested victim', async () => {
    mockCanAccess.mockResolvedValue(false);
    const req = reqActingAs('victim');
    await authenticate(req, makeRes(), vi.fn());
    // Every permission probe must pass the attacker as the requesting actor.
    for (const call of mockCanAccess.mock.calls) {
      expect(call[0]).toBe('victim'); // target being accessed
      expect(call[2]).toBe('attacker'); // authenticated requester
    }
  });
});
