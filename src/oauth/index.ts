export {
  createOAuthAbuseProtection,
  resolveOAuthClientIp,
  type OAuthAbuseProtectionOptions,
} from './abuse-protection.js';
export {
  DEFAULT_OAUTH_DYNAMIC_CLIENT_LIMIT,
  DEFAULT_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS,
  DEFAULT_OAUTH_DCR_RATE_LIMIT_PER_IP,
  DEFAULT_OAUTH_DCR_RATE_LIMIT_WINDOW_MS,
  DEFAULT_OAUTH_GLOBAL_RATE_LIMIT,
  DEFAULT_OAUTH_GLOBAL_DCR_RATE_LIMIT,
  DEFAULT_OAUTH_MAX_CONCURRENT,
  DEFAULT_OAUTH_MAX_CONCURRENT_PER_IP,
  DEFAULT_OAUTH_MAX_TRACKED_IPS,
  DEFAULT_OAUTH_RATE_LIMIT_PER_IP,
  DEFAULT_OAUTH_RATE_LIMIT_WINDOW_MS,
  DEFAULT_OAUTH_TRUSTED_PROXY_HOPS,
  MILLISECONDS_PER_DAY,
} from './defaults.js';
export {
  OAUTH_GRANT_LOCAL,
  createOAuthTokenVerifier,
  getOAuthAccessGrant,
  requireOAuthAccessToken,
  type BearerAuthenticationOptions,
} from './bearer-auth.js';
export {
  DEFAULT_MCP_RESOURCE_PATH,
  DEFAULT_MCP_SCOPE,
  createAuthorizationServerMetadata,
  createOAuthServerUrls,
  createProtectedResourceMetadata,
  type AuthorizationServerMetadata,
  type OAuthServerUrls,
  type ProtectedResourceMetadata,
} from './metadata.js';
export {
  createOAuthRouter,
  type OAuthRouterOptions,
  type OAuthRouterResult,
  type OAuthStore,
  type RemoteGoogleOAuthBroker,
} from './router.js';
