import { isLoopbackHost } from '../config/config.js';

export const DEFAULT_MCP_SCOPE = 'mcp';
export const DEFAULT_MCP_RESOURCE_PATH = '/mcp';

export interface OAuthServerUrls {
  issuer: string;
  resource: string;
  protectedResourceMetadata: string;
  authorizationServerMetadata: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint: string;
  revocationEndpoint: string;
  googleCallbackEndpoint: string;
}

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  bearer_methods_supported: ['header'];
  scopes_supported: string[];
}

export interface AuthorizationServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint: string;
  revocation_endpoint: string;
  response_types_supported: ['code'];
  grant_types_supported: ['authorization_code', 'refresh_token'];
  token_endpoint_auth_methods_supported: ['none'];
  revocation_endpoint_auth_methods_supported: ['none'];
  code_challenge_methods_supported: ['S256'];
  scopes_supported: string[];
  authorization_response_iss_parameter_supported: true;
  client_id_metadata_document_supported: true;
}

/**
 * Build every externally visible OAuth URL from the configured public origin.
 * Request Host and Forwarded headers are deliberately not consulted.
 */
export function createOAuthServerUrls(
  publicBaseUrl: URL | string,
  resourcePath = DEFAULT_MCP_RESOURCE_PATH,
  allowInsecureHttp = false,
): OAuthServerUrls {
  const base = typeof publicBaseUrl === 'string' ? new URL(publicBaseUrl) : new URL(publicBaseUrl.href);
  assertPublicOrigin(base, allowInsecureHttp);
  assertResourcePath(resourcePath);

  const issuerUrl = new URL('/', base);
  const resourceUrl = new URL(resourcePath, issuerUrl);
  const protectedMetadataPath = resourceUrl.pathname === '/'
    ? '/.well-known/oauth-protected-resource'
    : `/.well-known/oauth-protected-resource${resourceUrl.pathname}`;

  return {
    issuer: issuerUrl.href.replace(/\/$/u, ''),
    resource: resourceUrl.href,
    protectedResourceMetadata: new URL(protectedMetadataPath, issuerUrl).href,
    authorizationServerMetadata: new URL('/.well-known/oauth-authorization-server', issuerUrl).href,
    authorizationEndpoint: new URL('/oauth/authorize', issuerUrl).href,
    tokenEndpoint: new URL('/oauth/token', issuerUrl).href,
    registrationEndpoint: new URL('/oauth/register', issuerUrl).href,
    revocationEndpoint: new URL('/oauth/revoke', issuerUrl).href,
    googleCallbackEndpoint: new URL('/oauth/google/callback', issuerUrl).href,
  };
}

export function createProtectedResourceMetadata(
  urls: OAuthServerUrls,
  scopes: readonly string[] = [DEFAULT_MCP_SCOPE],
): ProtectedResourceMetadata {
  return {
    resource: urls.resource,
    authorization_servers: [urls.issuer],
    bearer_methods_supported: ['header'],
    scopes_supported: [...scopes],
  };
}

export function createAuthorizationServerMetadata(
  urls: OAuthServerUrls,
  scopes: readonly string[] = [DEFAULT_MCP_SCOPE],
): AuthorizationServerMetadata {
  return {
    issuer: urls.issuer,
    authorization_endpoint: urls.authorizationEndpoint,
    token_endpoint: urls.tokenEndpoint,
    registration_endpoint: urls.registrationEndpoint,
    revocation_endpoint: urls.revocationEndpoint,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none'],
    revocation_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [...scopes],
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
  };
}

function assertPublicOrigin(url: URL, allowInsecureHttp: boolean): void {
  if (
    url.username !== ''
    || url.password !== ''
    || url.search !== ''
    || url.hash !== ''
    || (url.pathname !== '' && url.pathname !== '/')
  ) {
    throw new Error('The OAuth public base URL must be an origin without credentials, path, query, or fragment.');
  }
  if (
    url.protocol !== 'https:'
    && !(allowInsecureHttp && url.protocol === 'http:' && isLoopbackHost(url.hostname))
  ) {
    throw new Error('The OAuth public base URL must use HTTPS. Loopback HTTP requires explicit insecure development mode.');
  }
}

function assertResourcePath(path: string): void {
  if (!path.startsWith('/') || path.startsWith('//')) {
    throw new Error('The OAuth resource path must be an absolute path.');
  }
  const parsed = new URL(path, 'https://resource.invalid');
  if (parsed.origin !== 'https://resource.invalid' || parsed.search !== '' || parsed.hash !== '') {
    throw new Error('The OAuth resource path cannot contain an authority, query, or fragment.');
  }
}
