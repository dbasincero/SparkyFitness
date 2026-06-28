import { describe, it, expect } from 'vitest';
import crypto from 'crypto';
import { encrypt, decrypt, ENCRYPTION_KEY } from '../security/encryption.js';

/**
 * Security battery for the AES-256-GCM helpers in security/encryption.ts.
 *
 * These helpers protect at-rest secrets such as external provider tokens and
 * API credentials. The goal here is to prove three things:
 *   1. Correctness  — a value survives an encrypt/decrypt round-trip intact.
 *   2. Confidentiality — ciphertext does not leak the plaintext and IVs are
 *      never reused (GCM is catastrophically broken under IV reuse).
 *   3. Integrity — any tampering with ciphertext, IV, or auth tag, or use of a
 *      wrong key, is detected and rejected (no silent corruption).
 */
describe('security/encryption (AES-256-GCM)', () => {
  const KEY = ENCRYPTION_KEY; // 64-char hex key resolved by the module

  describe('key handling', () => {
    it('resolves the configured key to 64 hex characters (256-bit)', () => {
      expect(KEY).toMatch(/^[0-9a-f]{64}$/i);
    });
  });

  describe('round-trip correctness', () => {
    it('decrypts back to the original ASCII plaintext', async () => {
      const secret = 'super-secret-provider-token-12345';
      const { encryptedText, iv, tag } = await encrypt(secret, KEY);
      const out = await decrypt(encryptedText, iv, tag, KEY);
      expect(out).toBe(secret);
    });

    it('preserves multi-byte unicode and emoji exactly', async () => {
      const secret = 'café — 日本語 — 🔐 — Ωμέγα';
      const { encryptedText, iv, tag } = await encrypt(secret, KEY);
      expect(await decrypt(encryptedText, iv, tag, KEY)).toBe(secret);
    });

    it('handles a large payload without truncation', async () => {
      const secret = 'A'.repeat(100_000);
      const { encryptedText, iv, tag } = await encrypt(secret, KEY);
      expect(await decrypt(encryptedText, iv, tag, KEY)).toBe(secret);
    });
  });

  describe('confidentiality', () => {
    it('does not expose the plaintext inside the ciphertext', async () => {
      const secret = 'plaintext-should-not-appear';
      const { encryptedText } = await encrypt(secret, KEY);
      expect(encryptedText).not.toContain(secret);
      // base64 ciphertext should not contain the raw bytes either
      const decoded = Buffer.from(encryptedText as string, 'base64').toString(
        'latin1'
      );
      expect(decoded).not.toContain(secret);
    });

    it('uses a fresh random IV for every call (no GCM IV reuse)', async () => {
      const ivs = new Set<string>();
      for (let i = 0; i < 50; i++) {
        const { iv } = await encrypt('same-plaintext-every-time', KEY);
        ivs.add(iv as string);
      }
      expect(ivs.size).toBe(50);
    });

    it('produces different ciphertext for the same plaintext (semantic security)', async () => {
      const a = await encrypt('repeat-me', KEY);
      const b = await encrypt('repeat-me', KEY);
      expect(a.encryptedText).not.toBe(b.encryptedText);
    });

    it('emits a 12-byte (96-bit) IV as recommended for GCM', async () => {
      const { iv } = await encrypt('x', KEY);
      expect(Buffer.from(iv as string, 'base64')).toHaveLength(12);
    });
  });

  describe('integrity / tamper detection', () => {
    it('rejects a flipped bit in the ciphertext', async () => {
      const { encryptedText, iv, tag } = await encrypt('integrity', KEY);
      const buf = Buffer.from(encryptedText as string, 'base64');
      buf[0] ^= 0x01; // flip one bit
      const tampered = buf.toString('base64');
      await expect(decrypt(tampered, iv, tag, KEY)).rejects.toThrow();
    });

    it('rejects a tampered authentication tag', async () => {
      const { encryptedText, iv, tag } = await encrypt('integrity', KEY);
      const buf = Buffer.from(tag as string, 'base64');
      buf[0] ^= 0xff;
      const badTag = buf.toString('base64');
      await expect(decrypt(encryptedText, iv, badTag, KEY)).rejects.toThrow();
    });

    it('rejects a tampered IV', async () => {
      const { encryptedText, iv, tag } = await encrypt('integrity', KEY);
      const buf = Buffer.from(iv as string, 'base64');
      buf[0] ^= 0xff;
      const badIv = buf.toString('base64');
      await expect(decrypt(encryptedText, badIv, tag, KEY)).rejects.toThrow();
    });

    it('rejects decryption with a different key', async () => {
      const { encryptedText, iv, tag } = await encrypt('integrity', KEY);
      const otherKey = crypto.randomBytes(32).toString('hex');
      await expect(decrypt(encryptedText, iv, tag, otherKey)).rejects.toThrow();
    });

    it('does not let a tag from one message authenticate another', async () => {
      const a = await encrypt('message-a', KEY);
      const b = await encrypt('message-b', KEY);
      // Swap tags: b's tag must not validate a's ciphertext.
      await expect(
        decrypt(a.encryptedText, a.iv, b.tag, KEY)
      ).rejects.toThrow();
    });
  });

  describe('null / incomplete input handling', () => {
    it('returns all-null envelope when encrypting falsy text', async () => {
      expect(await encrypt('', KEY)).toEqual({
        encryptedText: null,
        iv: null,
        tag: null,
      });
      expect(await encrypt(null, KEY)).toEqual({
        encryptedText: null,
        iv: null,
        tag: null,
      });
    });

    it('returns null (not throw) when any decrypt component is missing', async () => {
      expect(await decrypt(null, 'iv', 'tag', KEY)).toBeNull();
      expect(await decrypt('ct', null, 'tag', KEY)).toBeNull();
      expect(await decrypt('ct', 'iv', null, KEY)).toBeNull();
    });
  });
});
