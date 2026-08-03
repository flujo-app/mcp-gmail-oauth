import { readFile } from 'node:fs/promises';

import { z } from 'zod';

const OAuthClientFieldsSchema = z.object({
  client_id: z.string().min(1),
  client_secret: z.string().min(1),
  auth_uri: z.url(),
  token_uri: z.url(),
  redirect_uris: z.array(z.url()).default([]),
});

const GoogleClientFileSchema = z.union([
  z.object({ installed: OAuthClientFieldsSchema }),
  z.object({ web: OAuthClientFieldsSchema }),
]);

export type GoogleClientKind = 'desktop' | 'web';

export interface GoogleClientConfig {
  kind: GoogleClientKind;
  clientId: string;
  clientSecret: string;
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
  value: z.infer<typeof OAuthClientFieldsSchema>,
): GoogleClientConfig {
  return {
    kind,
    clientId: value.client_id,
    clientSecret: value.client_secret,
    authorizationEndpoint: value.auth_uri,
    tokenEndpoint: value.token_uri,
    redirectUris: value.redirect_uris,
  };
}
