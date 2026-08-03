import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

import { decodeBase64Url, encodeBase64Url } from './base64url.js';

const CIPHER_VERSION = 'v1';
const IV_BYTES = 12;
const TAG_BYTES = 16;

export function randomToken(bytes = 32): string {
  return encodeBase64Url(randomBytes(bytes));
}

export function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('base64url');
}

export function pkceChallenge(verifier: string): string {
  return sha256(verifier);
}

export function constantTimeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left, 'utf8');
  const rightBuffer = Buffer.from(right, 'utf8');
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

export class SecretCipher {
  readonly #key: Buffer;

  public constructor(key: Uint8Array) {
    if (key.byteLength !== 32) {
      throw new Error('The encryption key must contain exactly 32 bytes.');
    }
    this.#key = Buffer.from(key);
  }

  public encrypt(value: unknown, associatedData: string): string {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.#key, iv, {
      authTagLength: TAG_BYTES,
    });
    cipher.setAAD(Buffer.from(associatedData, 'utf8'));
    const plaintext = Buffer.from(JSON.stringify(value), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return [
      CIPHER_VERSION,
      encodeBase64Url(iv),
      encodeBase64Url(ciphertext),
      encodeBase64Url(tag),
    ].join('.');
  }

  public decrypt<T>(encoded: string, associatedData: string): T {
    const parts = encoded.split('.');
    if (parts.length !== 4 || parts[0] !== CIPHER_VERSION) {
      throw new Error('Unsupported encrypted value format.');
    }

    const ivPart = parts[1];
    const ciphertextPart = parts[2];
    const tagPart = parts[3];
    if (ivPart === undefined || ciphertextPart === undefined || tagPart === undefined) {
      throw new Error('Malformed encrypted value.');
    }

    const decipher = createDecipheriv('aes-256-gcm', this.#key, decodeBase64Url(ivPart), {
      authTagLength: TAG_BYTES,
    });
    decipher.setAAD(Buffer.from(associatedData, 'utf8'));
    decipher.setAuthTag(decodeBase64Url(tagPart));
    const plaintext = Buffer.concat([
      decipher.update(decodeBase64Url(ciphertextPart)),
      decipher.final(),
    ]);
    return JSON.parse(plaintext.toString('utf8')) as T;
  }
}

export function parseEncryptionKey(value: string): Buffer {
  const trimmed = value.trim();
  if (/^[a-fA-F0-9]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }

  const decoded = Buffer.from(trimmed, 'base64url');
  if (decoded.byteLength !== 32) {
    throw new Error('MCP_GMAIL_ENCRYPTION_KEY must be 32 bytes encoded as base64url or 64 hex characters.');
  }
  return decoded;
}
