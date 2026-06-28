import { vi, describe, it, expect, beforeEach } from 'vitest';
import { EventEmitter } from 'events';

/**
 * Security battery for utils/imageDownloader.ts (exercise image fetch + save).
 *
 * The download path takes a remote URL and writes it under the uploads dir.
 * These tests pin the filename-handling so a URL cannot steer the written file
 * outside its per-exercise folder: the saved name is derived via path.basename,
 * which collapses any "../" embedded in the URL's path to a single segment.
 *
 * NOTE (reported separately, not asserted as desired behavior): downloadImage
 * performs no SSRF allowlist on the URL and does not sanitize exerciseId, so a
 * caller passing attacker-controlled values would benefit from an explicit
 * private-network guard (see utils/corsHelper.isPrivateNetworkAddress) and an
 * exerciseId UUID check before this lands in a user-reachable path.
 */

const { mkdirMock, createWriteStreamMock, axiosMock, capturedPaths } =
  vi.hoisted(() => ({
    mkdirMock: vi.fn().mockResolvedValue(undefined),
    createWriteStreamMock: vi.fn(),
    axiosMock: vi.fn(),
    capturedPaths: [] as string[],
  }));

vi.mock('fs', () => ({
  default: { createWriteStream: createWriteStreamMock },
  createWriteStream: createWriteStreamMock,
  promises: { mkdir: mkdirMock },
}));

vi.mock('axios', () => ({ default: axiosMock }));

import { downloadImage } from '../utils/imageDownloader.js';

beforeEach(() => {
  capturedPaths.length = 0;
  mkdirMock.mockClear();
  axiosMock.mockReset();
  createWriteStreamMock.mockReset();

  // Fake writable that completes on next tick; record the path it was opened on.
  createWriteStreamMock.mockImplementation((p: string) => {
    capturedPaths.push(p);
    const writer = new EventEmitter();
    setImmediate(() => writer.emit('finish'));
    return writer;
  });

  // Fake response stream whose pipe() just returns the writer (which self-finishes).
  const responseStream = { pipe: (w: unknown) => w };
  axiosMock.mockResolvedValue({ data: responseStream });
});

describe('downloadImage', () => {
  it('returns the web-accessible path scoped to the exercise id', async () => {
    const out = await downloadImage('http://cdn.example/img/squat.png', 'ex-1');
    expect(out).toBe('/uploads/exercises/ex-1/squat.png');
  });

  it('derives the filename via basename, collapsing URL-embedded traversal', async () => {
    const out = await downloadImage(
      'http://cdn.example/a/b/../../../../etc/passwd',
      'ex-9'
    );
    // The "../" sequence cannot escape: only the final path segment survives.
    expect(out).toBe('/uploads/exercises/ex-9/passwd');
    const written = capturedPaths[capturedPaths.length - 1];
    expect(written.endsWith('passwd')).toBe(true);
    expect(written).not.toContain('..');
  });

  it('creates the per-exercise upload directory before writing', async () => {
    await downloadImage('http://cdn.example/x.gif', 'ex-2');
    const dirArgs = mkdirMock.mock.calls.map((c) => String(c[0]));
    expect(dirArgs.some((d) => d.endsWith('/exercises/ex-2'))).toBe(true);
  });

  it('propagates a download failure instead of returning a partial path', async () => {
    axiosMock.mockRejectedValue(new Error('network down'));
    await expect(
      downloadImage('http://cdn.example/x.png', 'ex-3')
    ).rejects.toThrow('network down');
  });
});
