import { describe, it, expect } from 'vitest';
import {
  getImageExtension,
  isAllowedImageBuffer,
} from '../middleware/checkInPhotoUpload.js';

/**
 * Security battery for the content-based image gate used by check-in photo
 * uploads (middleware/checkInPhotoUpload.ts).
 *
 * The multer fileFilter only inspects the client-supplied filename and MIME
 * type, both of which are trivially spoofable. isAllowedImageBuffer /
 * getImageExtension are the REAL gate: they sniff the leading bytes so the
 * stored extension (and therefore the served Content-Type) always reflects the
 * actual bytes. These tests prove a spoofed upload — an HTML/SVG/script payload
 * wearing a .jpg name — never passes the gate, and that the stored extension is
 * derived from content, defeating polyglot / content-type-confusion attacks.
 */
describe('check-in photo content gate (magic-byte validation)', () => {
  // Minimal valid signatures for each accepted format.
  const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
  const PNG = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00,
  ]);
  const GIF = Buffer.from([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]); // GIF89a
  const webp = (): Buffer => {
    const b = Buffer.alloc(16);
    b.write('RIFF', 0, 'ascii');
    b.writeUInt32LE(8, 4); // size
    b.write('WEBP', 8, 'ascii');
    return b;
  };

  describe('accepts genuine images and reports the content-derived extension', () => {
    it('detects JPEG', () => {
      expect(getImageExtension(JPEG)).toBe('jpg');
      expect(isAllowedImageBuffer(JPEG)).toBe(true);
    });
    it('detects PNG', () => {
      expect(getImageExtension(PNG)).toBe('png');
      expect(isAllowedImageBuffer(PNG)).toBe(true);
    });
    it('detects GIF', () => {
      expect(getImageExtension(GIF)).toBe('gif');
      expect(isAllowedImageBuffer(GIF)).toBe(true);
    });
    it('detects WebP (full RIFF....WEBP container)', () => {
      expect(getImageExtension(webp())).toBe('webp');
      expect(isAllowedImageBuffer(webp())).toBe(true);
    });
  });

  describe('rejects spoofed / hostile payloads regardless of filename or MIME', () => {
    it('rejects an HTML document (stored XSS via image route)', () => {
      const html = Buffer.from('<!DOCTYPE html><script>alert(1)</script>');
      expect(isAllowedImageBuffer(html)).toBe(false);
      expect(getImageExtension(html)).toBeNull();
    });
    it('rejects an SVG (active content disguised as an image)', () => {
      const svg = Buffer.from(
        '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
      );
      expect(isAllowedImageBuffer(svg)).toBe(false);
    });
    it('rejects a PHP / script payload', () => {
      const php = Buffer.from('<?php system($_GET["c"]); ?>');
      expect(isAllowedImageBuffer(php)).toBe(false);
    });
    it('rejects an ELF / arbitrary binary', () => {
      const elf = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01]);
      expect(isAllowedImageBuffer(elf)).toBe(false);
    });
    it('rejects a PDF', () => {
      const pdf = Buffer.from('%PDF-1.7\n%âãÏÓ');
      expect(isAllowedImageBuffer(pdf)).toBe(false);
    });
  });

  describe('rejects look-alike containers and truncated signatures', () => {
    it('does NOT treat a RIFF/WAVE audio file as WebP', () => {
      const wav = Buffer.alloc(16);
      wav.write('RIFF', 0, 'ascii');
      wav.writeUInt32LE(8, 4);
      wav.write('WAVE', 8, 'ascii'); // not WEBP
      expect(getImageExtension(wav)).toBeNull();
      expect(isAllowedImageBuffer(wav)).toBe(false);
    });
    it('does NOT treat a RIFF/AVI file as WebP', () => {
      const avi = Buffer.alloc(16);
      avi.write('RIFF', 0, 'ascii');
      avi.writeUInt32LE(8, 4);
      avi.write('AVI ', 8, 'ascii');
      expect(isAllowedImageBuffer(avi)).toBe(false);
    });
    it('rejects a bare "RIFF" prefix that is too short to carry the WEBP tag', () => {
      const shortRiff = Buffer.from('RIFF', 'ascii');
      expect(isAllowedImageBuffer(shortRiff)).toBe(false);
    });
    it('rejects a truncated PNG signature (partial magic bytes)', () => {
      const partialPng = Buffer.from([0x89, 0x50, 0x4e]); // first 3 of 8 bytes
      expect(isAllowedImageBuffer(partialPng)).toBe(false);
    });
    it('rejects an empty buffer', () => {
      expect(isAllowedImageBuffer(Buffer.alloc(0))).toBe(false);
      expect(getImageExtension(Buffer.alloc(0))).toBeNull();
    });
  });

  describe('polyglot resistance', () => {
    it('accepts a GIF-prefixed polyglot only as a GIF (extension follows the real header)', () => {
      // A GIF89a header followed by HTML is still served with a .gif extension,
      // never .html — the stored Content-Type cannot be steered by appended bytes.
      const polyglot = Buffer.concat([
        Buffer.from([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]),
        Buffer.from('<script>alert(1)</script>'),
      ]);
      expect(getImageExtension(polyglot)).toBe('gif');
    });
    it('rejects an HTML file that merely contains the bytes "GIF89a" later in the body', () => {
      const fakeLeading = Buffer.concat([Buffer.from('<html>GIF89a</html>')]);
      // The signature must be at offset 0, not anywhere in the file.
      expect(isAllowedImageBuffer(fakeLeading)).toBe(false);
    });
  });
});
