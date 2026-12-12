import {
  CLIENT_CAPABILITIES_META_KEY,
  type CallToolResult,
  McpServer,
  ProtocolError,
  ProtocolErrorCode,
  createRequestStateCodec,
  inputRequired,
  isJSONRPCErrorResponse,
  isJSONRPCRequest,
  isJSONRPCResultResponse,
  type JSONRPCMessage,
  type MessageExtraInfo,
  type Server,
  type ServerContext,
  type Transport,
  type TransportSendOptions,
} from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

import { GMAIL_MODIFY_SCOPE } from '../auth/google-oauth.js';
import type { PendingLocalAuthorization } from '../auth/local-oauth-coordinator.js';
import type { GmailConnection } from '../storage/types.js';

export const STDIO_OAUTH_EXTENSION_ID = 'co.com.flujo/mcp-stdio-oauth';
export const STDIO_OAUTH_EXTENSION_VERSION = '0.1';
export const STDIO_OAUTH_STATUS_METHOD = `${STDIO_OAUTH_EXTENSION_ID}/status`;
export const STDIO_OAUTH_START_METHOD = `${STDIO_OAUTH_EXTENSION_ID}/start`;
export const GMAIL_AUTHORIZATION_ID = 'google-workspace';

const GOOGLE_ELICITATION_KEY = 'google-authorization';
const EXTENSION_MRTR_MARKER = `${STDIO_OAUTH_EXTENSION_ID}/internal-mrtr-result`;
const AUTHORIZATION_ERROR_MARKER = `${STDIO_OAUTH_EXTENSION_ID}/internal-authorization-error`;
const AUTHORIZATION_ERROR_CODE = -32_042;

export const StdioOAuthAuthorizationSchema = z.looseObject({
  id: z.string().min(1),
  provider: z.string().min(1).optional(),
  label: z.string().min(1),
  state: z.string().min(1),
  blocksUnattendedUse: z.boolean().optional(),
  message: z.string().optional(),
});

export const StdioOAuthStatusResultSchema = z.looseObject({
  authorizations: z.array(StdioOAuthAuthorizationSchema),
});

const StdioOAuthStartTerminalResultSchema = z.looseObject({
  authorizationId: z.string().min(1),
  state: z.string().min(1),
  message: z.string().optional(),
});

export const StdioOAuthStartResultSchema = z.union([
  StdioOAuthStartTerminalResultSchema,
  z.looseObject({
    resultType: z.literal('input_required'),
    inputRequests: z.record(z.string(), z.unknown()).optional(),
    requestState: z.string().optional(),
  }),
]);

const InternalStartResultSchema = z.union([
  StdioOAuthStartTerminalResultSchema,
  z.looseObject({
    [EXTENSION_MRTR_MARKER]: z.looseObject({
      resultType: z.literal('input_required'),
      inputRequests: z.record(z.string(), z.unknown()).optional(),
      requestState: z.string().optional(),
    }),
  }),
]);

export type StdioOAuthStatusResult = z.infer<typeof StdioOAuthStatusResultSchema>;
export type StdioOAuthStartResult = z.infer<typeof StdioOAuthStartResultSchema>;
type StdioOAuthStartTerminalResult = z.infer<typeof StdioOAuthStartTerminalResultSchema>;

interface ExtensionRequestState {
  version: 1;
  authorizationId: string;
  principalId: string;
  attemptId: string;
}

export interface RegisterStdioOAuthExtensionOptions {
  era: 'legacy' | 'modern';
  store: {
    getGmailConnection(principalId: string): GmailConnection | undefined;
  };
  coordinator: {
    start(principalId: string): Promise<PendingLocalAuthorization>;
    isPending(principalId: string): boolean;
    getPending(principalId: string): PendingLocalAuthorization | undefined;
    cancel(principalId: string): Promise<void>;
  };
  principalId: string;
  googleClientId: string;
  requestStateKey: Uint8Array;
}

/**
 * Creates an internal tool result that the stdio transport adapter converts to
 * the extension's structured JSON-RPC authorization error before it reaches the wire.
 */
export function createStdioOAuthAuthorizationErrorResult(): CallToolResult {
  const error = {
    code: AUTHORIZATION_ERROR_CODE,
    message: 'Google Workspace authorization expired',
    data: {
      [STDIO_OAUTH_EXTENSION_ID]: {
        authorizationId: GMAIL_AUTHORIZATION_ID,
        state: 'authorization_required',
        message: 'Sign in to Google Workspace again.',
      },
    },
  };
  return {
    isError: true,
    content: [{ type: 'text', text: error.message }],
    _meta: { [AUTHORIZATION_ERROR_MARKER]: error },
  };
}

export function hasNegotiatedStdioOAuthExtension(server: Server, context: ServerContext): boolean {
  const capabilities = clientCapabilities(server, context);
  const capability = (capabilities as { extensions?: Record<string, unknown> } | undefined)
    ?.extensions?.[STDIO_OAUTH_EXTENSION_ID];
  const elicitation = (capabilities as {
    elicitation?: { url?: Record<string, never> };
  } | undefined)?.elicitation;
  return capability !== null
    && typeof capability === 'object'
    && (capability as Record<string, unknown>)['version'] === STDIO_OAUTH_EXTENSION_VERSION
    && (capability as Record<string, unknown>)['urlElicitation'] === true
    && elicitation?.url !== undefined;
}

/**
 * Registers the experimental stdio-only downstream authorization control plane.
 *
 * The extension deliberately keeps authorization out of tools/list. The official
 * SDK currently hard-codes core MRTR-capable methods, so registration uses one
 * narrow adapter for the negotiated extension start method. All other methods
 * retain the SDK's normal Server wrapper.
 */
export function registerStdioOAuthExtension(
  mcp: McpServer,
  options: RegisterStdioOAuthExtensionOptions,
): void {
  mcp.server.registerCapabilities({
    extensions: {
      [STDIO_OAUTH_EXTENSION_ID]: {
        version: STDIO_OAUTH_EXTENSION_VERSION,
        urlElicitation: true,
      },
    },
  });

  const stateCodec = createRequestStateCodec<ExtensionRequestState>({
    key: options.requestStateKey,
    ttlSeconds: 10 * 60,
    bind: (context) => `${context.mcpReq.method}\0${options.principalId}`,
  });

  mcp.server.setRequestHandler(
    STDIO_OAUTH_STATUS_METHOD,
    { params: z.looseObject({}), result: StdioOAuthStatusResultSchema },
    async (_params, context) => {
      assertClientNegotiatedExtension(mcp.server, context);
      return getStatus(options);
    },
  );

  mcp.server.setRequestHandler(
    STDIO_OAUTH_START_METHOD,
    {
      params: z.looseObject({ authorizationId: z.string().min(1) }),
      result: InternalStartResultSchema,
    },
    async (params, context) => {
      assertClientNegotiatedExtension(mcp.server, context);
      if (params.authorizationId !== GMAIL_AUTHORIZATION_ID) {
        throw new ProtocolError(
          ProtocolErrorCode.InvalidParams,
          `Unknown authorizationId: ${params.authorizationId}`,
        );
      }

      const status = getStatus(options).authorizations[0];
      if (status?.state === 'ready') {
        return readyResult();
      }

      return options.era === 'modern'
        ? handleModernStart(options, stateCodec, context)
        : handleLegacyStart(options, context);
    },
  );
}

function getStatus(options: RegisterStdioOAuthExtensionOptions): StdioOAuthStatusResult {
  const connection = options.store.getGmailConnection(options.principalId);
  if (isReadyConnection(connection, options.googleClientId)) {
    return {
      authorizations: [{
        id: GMAIL_AUTHORIZATION_ID,
        provider: 'google',
        label: 'Google Workspace',
        state: 'ready',
        blocksUnattendedUse: false,
        message: `Connected as ${connection.email}.`,
      }],
    };
  }

  if (options.coordinator.isPending(options.principalId)) {
    return {
      authorizations: [{
        id: GMAIL_AUTHORIZATION_ID,
        provider: 'google',
        label: 'Google Workspace',
        state: 'authorization_pending',
        blocksUnattendedUse: true,
        message: 'Complete Google authorization in the browser.',
      }],
    };
  }

  return {
    authorizations: [{
      id: GMAIL_AUTHORIZATION_ID,
      provider: 'google',
      label: 'Google Workspace',
      state: 'authorization_required',
      blocksUnattendedUse: true,
      message: connection === undefined
        ? 'Sign in before Gmail tools can run.'
        : 'The stored Google authorization is no longer usable and must be renewed.',
    }],
  };
}

async function handleModernStart(
  options: RegisterStdioOAuthExtensionOptions,
  stateCodec: ReturnType<typeof createRequestStateCodec<ExtensionRequestState>>,
  context: ServerContext,
): Promise<StdioOAuthStartTerminalResult | ExtensionMrtrMarker> {
  const rawState = context.mcpReq.requestState();
  let verifiedState: ExtensionRequestState | undefined;
  if (rawState !== undefined) {
    if (typeof rawState !== 'string') {
      throw invalidRequestState();
    }
    try {
      verifiedState = await stateCodec.verify(rawState, context);
    } catch {
      throw invalidRequestState();
    }
    if (
      verifiedState.version !== 1
      || verifiedState.authorizationId !== GMAIL_AUTHORIZATION_ID
      || verifiedState.principalId !== options.principalId
    ) {
      throw invalidRequestState();
    }
  }

  const rawResponse = context.mcpReq.inputResponses?.[GOOGLE_ELICITATION_KEY];
  const response = parseElicitationResponse(rawResponse);
  if (rawResponse !== undefined && (verifiedState === undefined || response === undefined)) {
    throw invalidRequestState();
  }
  if (response?.action === 'decline' || response?.action === 'cancel') {
    const pending = options.coordinator.getPending(options.principalId);
    if (pending === undefined || pending.attemptId !== verifiedState?.attemptId) {
      throw invalidRequestState();
    }
    await options.coordinator.cancel(options.principalId);
    return {
      authorizationId: GMAIL_AUTHORIZATION_ID,
      state: 'authorization_required',
      message: response.action === 'decline'
        ? 'Google authorization was declined.'
        : 'Google authorization was cancelled.',
    };
  }

  const connection = options.store.getGmailConnection(options.principalId);
  if (isReadyConnection(connection, options.googleClientId)) {
    return readyResult();
  }
  if (response?.action === 'accept') {
    const pending = options.coordinator.getPending(options.principalId);
    if (pending === undefined || pending.attemptId !== verifiedState?.attemptId) {
      throw invalidRequestState();
    }
    return {
      authorizationId: GMAIL_AUTHORIZATION_ID,
      state: 'authorization_pending',
      message: 'Browser navigation was accepted; waiting for the Google callback.',
    };
  }

  let pending = options.coordinator.getPending(options.principalId);
  if (verifiedState !== undefined) {
    if (pending === undefined || pending.attemptId !== verifiedState.attemptId) {
      throw invalidRequestState();
    }
  } else {
    pending = await options.coordinator.start(options.principalId);
  }
  if (pending === undefined) {
    throw new ProtocolError(ProtocolErrorCode.InternalError, 'Unable to start Google authorization.');
  }

  const requestState: string = verifiedState === undefined
    ? await mintState(stateCodec, pending, options, context)
    : rawState as string;
  return markExtensionMrtr(inputRequired({
    inputRequests: {
      [GOOGLE_ELICITATION_KEY]: inputRequired.elicitUrl({
        message: 'Open Google to connect your Gmail account.',
        url: pending.authorizationUrl.toString(),
      }),
    },
    requestState,
  }));
}

async function handleLegacyStart(
  options: RegisterStdioOAuthExtensionOptions,
  context: ServerContext,
): Promise<StdioOAuthStartTerminalResult> {
  const pending = await options.coordinator.start(options.principalId);
  const result = await context.mcpReq.elicitInput({
    mode: 'url',
    message: 'Open Google to connect your Gmail account.',
    url: pending.authorizationUrl.toString(),
    elicitationId: pending.attemptId,
  }).catch(async (error: unknown) => {
    await options.coordinator.cancel(options.principalId);
    throw error;
  });
  if (result.action === 'decline' || result.action === 'cancel') {
    await options.coordinator.cancel(options.principalId);
    return {
      authorizationId: GMAIL_AUTHORIZATION_ID,
      state: 'authorization_required',
      message: result.action === 'decline'
        ? 'Google authorization was declined.'
        : 'Google authorization was cancelled.',
    };
  }
  const connection = options.store.getGmailConnection(options.principalId);
  return isReadyConnection(connection, options.googleClientId)
    ? readyResult()
    : {
        authorizationId: GMAIL_AUTHORIZATION_ID,
        state: 'authorization_pending',
        message: 'Browser navigation was accepted; waiting for the Google callback.',
      };
}

async function mintState(
  codec: ReturnType<typeof createRequestStateCodec<ExtensionRequestState>>,
  pending: PendingLocalAuthorization,
  options: RegisterStdioOAuthExtensionOptions,
  context: ServerContext,
): Promise<string> {
  return codec.mint({
    version: 1,
    authorizationId: GMAIL_AUTHORIZATION_ID,
    principalId: options.principalId,
    attemptId: pending.attemptId,
  }, context);
}

function readyResult(): StdioOAuthStartTerminalResult {
  return { authorizationId: GMAIL_AUTHORIZATION_ID, state: 'ready' };
}

function isReadyConnection(
  connection: GmailConnection | undefined,
  googleClientId: string,
): connection is GmailConnection {
  return connection !== undefined
    && connection.googleClientId === googleClientId
    && connection.scopes.includes(GMAIL_MODIFY_SCOPE)
    && (connection.tokens.refreshToken !== undefined || connection.tokens.accessToken !== undefined);
}

function parseElicitationResponse(value: unknown): { action: 'accept' | 'decline' | 'cancel' } | undefined {
  const parsed = z.object({ action: z.enum(['accept', 'decline', 'cancel']) }).safeParse(value);
  return parsed.success ? parsed.data : undefined;
}

function assertClientNegotiatedExtension(server: Server, context: ServerContext): void {
  const capabilities = clientCapabilities(server, context);
  const capability = (capabilities as { extensions?: Record<string, unknown> } | undefined)
    ?.extensions?.[STDIO_OAUTH_EXTENSION_ID];
  if (
    capability === null
    || typeof capability !== 'object'
    || (capability as Record<string, unknown>)['version'] !== STDIO_OAUTH_EXTENSION_VERSION
    || (capability as Record<string, unknown>)['urlElicitation'] !== true
  ) {
    throw new ProtocolError(
      ProtocolErrorCode.MethodNotFound,
      `${STDIO_OAUTH_EXTENSION_ID}@${STDIO_OAUTH_EXTENSION_VERSION} was not negotiated.`,
    );
  }

  const elicitation = (capabilities as {
    elicitation?: { url?: Record<string, never> };
  } | undefined)?.elicitation;
  if (elicitation?.url === undefined) {
    throw new ProtocolError(
      ProtocolErrorCode.InvalidRequest,
      'The client did not advertise URL elicitation support.',
    );
  }
}

function clientCapabilities(server: Server, context: ServerContext): unknown {
  const envelopeCapabilities = (context.mcpReq.envelope as Record<string, unknown> | undefined)
    ?.[CLIENT_CAPABILITIES_META_KEY];
  return envelopeCapabilities ?? server.getClientCapabilities();
}

function invalidRequestState(): ProtocolError {
  return new ProtocolError(
    ProtocolErrorCode.InvalidParams,
    'Invalid or expired requestState',
    { reason: 'invalid_request_state' },
  );
}

interface ExtensionMrtrMarker {
  [key: string]: unknown;
  [EXTENSION_MRTR_MARKER]: InputRequiredResultShape;
}

interface InputRequiredResultShape {
  [key: string]: unknown;
  resultType: 'input_required';
  inputRequests?: Record<string, unknown>;
  requestState?: string;
}

function markExtensionMrtr(result: InputRequiredResultShape): ExtensionMrtrMarker {
  return { [EXTENSION_MRTR_MARKER]: result };
}

/**
 * Adds the extension-defined start method to the MRTR-capable wire set without
 * patching the SDK's generic Server instance. The handler returns an internal
 * marker as an ordinary complete result; this transport adapter rewrites only
 * responses associated with the negotiated extension method into the extension
 * MRTR result before bytes reach the wire.
 */
export class StdioOAuthMrtrTransport implements Transport {
  readonly #requestMethods = new Map<string | number, string>();

  public onclose?: () => void;
  public onerror?: (error: Error) => void;
  public onmessage?: <T extends JSONRPCMessage>(message: T, extra?: MessageExtraInfo) => void;

  public constructor(private readonly inner: Transport) {}

  public get sessionId(): string | undefined {
    return this.inner.sessionId;
  }

  public async start(): Promise<void> {
    this.inner.onclose = () => { this.#requestMethods.clear(); this.onclose?.(); };
    this.inner.onerror = (error) => this.onerror?.(error);
    this.inner.onmessage = (message, extra) => {
      if (isJSONRPCRequest(message)) {
        if (this.#requestMethods.size >= 128 || this.#requestMethods.has(message.id)
          || (typeof message.id === 'string' && message.id.length > 256)) {
          this.onerror?.(new Error('Invalid or excessive concurrent MCP request IDs.'));
          void this.close().catch(() => undefined);
          return;
        }
        this.#requestMethods.set(message.id, message.method);
      }
      this.onmessage?.(message, extra);
    };
    await this.inner.start();
  }

  public async send(message: JSONRPCMessage, options?: TransportSendOptions): Promise<void> {
    let outgoing = message;
    if (isJSONRPCResultResponse(message) || isJSONRPCErrorResponse(message)) {
      if (message.id === undefined) {
        await this.inner.send(message, options);
        return;
      }
      const method = this.#requestMethods.get(message.id);
      this.#requestMethods.delete(message.id);
      if (method === STDIO_OAUTH_START_METHOD && isJSONRPCResultResponse(message)) {
        outgoing = rewriteExtensionMrtrResponse(message);
      } else if (method === 'tools/call' && isJSONRPCResultResponse(message)) {
        outgoing = rewriteAuthorizationErrorResponse(message);
      }
    }
    await this.inner.send(outgoing, options);
  }

  public async close(): Promise<void> {
    this.#requestMethods.clear();
    await this.inner.close();
  }

  public setProtocolVersion(version: string): void {
    this.inner.setProtocolVersion?.(version);
  }

  public setSupportedProtocolVersions(versions: string[]): void {
    this.inner.setSupportedProtocolVersions?.(versions);
  }
}

function rewriteAuthorizationErrorResponse<T extends JSONRPCMessage>(message: T): T {
  if (!isJSONRPCResultResponse(message) || !isRecord(message.result)) {
    return message;
  }
  const metadata = message.result['_meta'];
  if (!isRecord(metadata)) {
    return message;
  }
  const marked = metadata[AUTHORIZATION_ERROR_MARKER];
  if (!isAuthorizationErrorShape(marked)) {
    return message;
  }
  return {
    jsonrpc: '2.0',
    id: message.id,
    error: marked,
  } as T;
}

function rewriteExtensionMrtrResponse<T extends JSONRPCMessage>(message: T): T {
  if (!isJSONRPCResultResponse(message) || !isRecord(message.result)) {
    return message;
  }
  const marked = message.result[EXTENSION_MRTR_MARKER];
  if (!isInputRequiredShape(marked)) {
    return message;
  }
  const { [EXTENSION_MRTR_MARKER]: _marker, ...outer } = message.result;
  const rewritten = {
    ...message,
    result: {
      ...outer,
      ...marked,
    },
  };
  return rewritten as T;
}

function isInputRequiredShape(value: unknown): value is InputRequiredResultShape {
  return isRecord(value) && value['resultType'] === 'input_required';
}

function isAuthorizationErrorShape(value: unknown): value is {
  code: number;
  message: string;
  data: Record<string, unknown>;
} {
  if (
    !isRecord(value)
    || value['code'] !== AUTHORIZATION_ERROR_CODE
    || typeof value['message'] !== 'string'
    || !isRecord(value['data'])
  ) {
    return false;
  }
  const extensionData = value['data'][STDIO_OAUTH_EXTENSION_ID];
  return isRecord(extensionData)
    && extensionData['authorizationId'] === GMAIL_AUTHORIZATION_ID
    && extensionData['state'] === 'authorization_required'
    && typeof extensionData['message'] === 'string';
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
