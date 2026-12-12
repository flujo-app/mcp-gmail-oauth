export interface Principal {
  id: string;
  tenantId: string;
  issuer: string;
  subject: string;
  email?: string;
  createdAt: number;
  updatedAt: number;
}

export interface GoogleTokens {
  accessToken?: string;
  refreshToken?: string;
  tokenType?: string;
  expiryDate?: number;
  idToken?: string;
}

export interface GmailConnection {
  connectionId: string;
  principalId: string;
  googleClientId: string;
  googleSubject: string;
  email: string;
  scopes: string[];
  tokens: GoogleTokens;
  createdAt: number;
  updatedAt: number;
}

export type GoogleOAuthFlow = 'stdio-link' | 'remote-login';

export interface GoogleOAuthAttempt {
  id: string;
  flow: GoogleOAuthFlow;
  principalId?: string;
  authorizationRequestId?: string;
  redirectUri: string;
  codeVerifier: string;
  nonce: string;
  expiresAt: number;
  createdAt: number;
}

/**
 * Identifies the control-plane operation that owns a Google callback.
 * Optional values are exact: an omitted value must match SQL NULL.
 */
export interface GoogleOAuthAttemptBinding {
  id: string;
  flow: GoogleOAuthFlow;
  principalId?: string;
  authorizationRequestId?: string;
  redirectUri: string;
}

export interface OAuthClient {
  clientId: string;
  clientName?: string;
  clientUri?: string;
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: 'none';
  registrationSource: 'dynamic';
  registrationMethod?: 'dcr' | 'cimd';
  trustLevel: 'unverified';
  lastUsedAt: number;
  createdAt: number;
}

export interface OAuthAuthorizationRequest {
  id: string;
  clientId: string;
  redirectUri: string;
  clientState: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  browserSessionHash: string;
  redirectConfirmed: boolean;
  expiresAt: number;
  createdAt: number;
}

export interface OAuthAuthorizationCode {
  clientId: string;
  principalId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

export interface OAuthAccessGrant {
  clientId: string;
  principalId: string;
  scope: string;
  resource: string;
  refreshFamilyId?: string;
  expiresAt: number;
}

export interface OAuthRefreshGrant extends OAuthAccessGrant {
  familyId: string;
}

export interface OAuthIssuedTokenGrants {
  accessGrant: OAuthAccessGrant;
  refreshGrant?: OAuthRefreshGrant;
}

export interface RedeemAuthorizationCodeInput {
  rawCode: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  supportedScopes: readonly string[];
  rawAccessToken: string;
  accessExpiresAt: number;
  refresh?: {
    rawToken: string;
    familyId: string;
    expiresAt: number;
  };
  now?: number;
}

export interface RedeemRefreshTokenInput {
  rawRefreshToken: string;
  replacementRawRefreshToken: string;
  rawAccessToken: string;
  clientId: string;
  resource: string;
  requestedScope?: string;
  accessExpiresAt: number;
  refreshExpiresAt: number;
  now?: number;
}

export type OAuthRefreshRedemptionResult =
  | ({ status: 'issued' } & OAuthIssuedTokenGrants)
  | { status: 'invalid' }
  | { status: 'replay' };

export interface IssueAuthorizationCodeInput {
  authorizationRequestId: string;
  rawCode: string;
  principalId: string;
  expiresAt: number;
  now?: number;
}
