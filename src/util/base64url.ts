export function encodeBase64Url(value: Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

export function decodeBase64Url(value: string): Buffer {
  return Buffer.from(value, 'base64url');
}
