import { readFile } from 'node:fs/promises';

import { z } from 'zod';

const OAuthClientFieldsSchema = z.object({
  client_id: z.string().min(1),
  auth_uri: z.url(),
  token_uri: z.url(),
  redirect_uris: z.array(z.url()).default([]),
});

const GoogleClientFileSchema = z.union([
  z.object({
    installed: OAuthClientFieldsSchema.extend({
      // Native apps are public OAuth clients. Google makes this field optional
      // for the authorization-code exchange and it cannot be kept confidential.
      client_secret: z.string().min(1).optional(),
    }),
  }),
  z.object({
    web: OAuthClientFieldsSchema.extend({ client_secret: z.string().min(1) }),
  }),
]);

export type GoogleClientKind = 'desktop' | 'web';

export interface GoogleClientConfig {
  kind: GoogleClientKind;
  clientId: string;
  clientSecret?: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  redirectUris: string[];
}

export async function loadGoogleClientConfig(filePath: string): Promise<GoogleClientConfig> {
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(filePath, 'utf8')) as unknown;
  } catch (error) {
    throw new Error(`Unable to read Google OAuth client file at ${filePath}.`, { cause: error });
  }

  const parsed = GoogleClientFileSchema.safeParse(raw);
  if (!parsed.success) {
    throw new Error(`Invalid Google OAuth client JSON: ${parsed.error.message}`);
  }

  if ('installed' in parsed.data) {
    return mapClient('desktop', parsed.data.installed);
  }
  return mapClient('web', parsed.data.web);
}

function mapClient(
  kind: GoogleClientKind,
  value: z.infer<typeof OAuthClientFieldsSchema> & { client_secret?: string | undefined },
): GoogleClientConfig {
  return {
    kind,
    clientId: value.client_id,
    ...(value.client_secret === undefined ? {} : { clientSecret: value.client_secret }),
    authorizationEndpoint: value.auth_uri,
    tokenEndpoint: value.token_uri,
    redirectUris: value.redirect_uris,
  };
}

/**
 * Public Desktop OAuth identity distributed with the FLUJO Gmail integration.
 *
 * A native-app client ID identifies the consent screen; it is not a credential.
 * PKCE, state, nonce, and the loopback callback protect each authorization flow.
 */
export function bundledGoogleDesktopClient(): GoogleClientConfig {
  return {
    kind: 'desktop',
    clientId: '973643280815-gubvimmic9e05momh2q6v47lfn55js8r.apps.googleusercontent.com',
    authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenEndpoint: 'https://oauth2.googleapis.com/token',
    redirectUris: ['http://localhost'],
  };
}
