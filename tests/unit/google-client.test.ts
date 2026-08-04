import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  bundledGoogleDesktopClient,
  loadGoogleClientConfig,
} from '../../src/config/google-client.js';

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) =>
    rm(directory, { recursive: true, force: true })));
});

describe('Google OAuth client configuration', () => {
  it('ships a public Desktop client without a client secret', () => {
    expect(bundledGoogleDesktopClient()).toMatchObject({
      kind: 'desktop',
      clientId: expect.stringMatching(/\.apps\.googleusercontent\.com$/u),
      authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenEndpoint: 'https://oauth2.googleapis.com/token',
    });
    expect(bundledGoogleDesktopClient().clientSecret).toBeUndefined();
  });

  it('keeps the legacy FLUJO client-file argument compatible without a secret', async () => {
    const compatibilityClient = await loadGoogleClientConfig(
      path.resolve('google-desktop-client.json'),
    );
    expect(compatibilityClient).toMatchObject(bundledGoogleDesktopClient());
    expect(compatibilityClient.clientSecret).toBeUndefined();
  });

  it('accepts a self-hosted Desktop client file without a client secret', async () => {
    const directory = await mkdtemp(path.join(tmpdir(), 'mcp-gmail-oauth-client-'));
    temporaryDirectories.push(directory);
    const clientPath = path.join(directory, 'desktop.json');
    await writeFile(clientPath, JSON.stringify({
      installed: {
        client_id: 'self-hosted.apps.googleusercontent.com',
        auth_uri: 'https://accounts.google.com/o/oauth2/v2/auth',
        token_uri: 'https://oauth2.googleapis.com/token',
      },
    }));

    await expect(loadGoogleClientConfig(clientPath)).resolves.toEqual({
      kind: 'desktop',
      clientId: 'self-hosted.apps.googleusercontent.com',
      authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenEndpoint: 'https://oauth2.googleapis.com/token',
      redirectUris: [],
    });
  });
});
