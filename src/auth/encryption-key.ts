import { constants } from 'node:fs';
import { access, chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { randomBytes } from 'node:crypto';

import { parseEncryptionKey } from '../util/crypto.js';

export async function loadOrCreateEncryptionKey(
  databasePath: string,
  configuredKey?: string,
): Promise<Buffer> {
  if (configuredKey !== undefined) {
    return parseEncryptionKey(configuredKey);
  }

  const keyPath = `${databasePath}.key`;
  await mkdir(path.dirname(keyPath), { recursive: true });
  try {
    await access(keyPath, constants.R_OK);
    return parseEncryptionKey(await readFile(keyPath, 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw error;
    }
  }

  const key = randomBytes(32);
  try {
    await writeFile(keyPath, key.toString('base64url'), {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
    });
    // Windows ignores POSIX mode, but chmod still narrows permissions where supported.
    await chmod(keyPath, 0o600).catch(() => undefined);
    return key;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
      throw error;
    }
    return parseEncryptionKey(await readFile(keyPath, 'utf8'));
  }
}
