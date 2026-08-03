import { createServer, type Server, type ServerResponse } from 'node:http';

import {
  GoogleAuthorizationError,
  type GoogleAuthorizationResult,
  type GoogleAuthorizationStart,
  type GoogleOAuthBroker,
  type StdioGoogleOAuthAttemptBinding,
} from './google-oauth.js';
import type { Logger } from '../util/logger.js';

const CALLBACK_TIMEOUT_MS = 10 * 60 * 1_000;

export interface PendingLocalAuthorization {
  attemptId: string;
  authorizationUrl: URL;
  expiresAt: number;
  completion: Promise<GoogleAuthorizationResult>;
}

interface InternalPending extends PendingLocalAuthorization {
  server: Server;
  redirectUri: string;
  timeout: NodeJS.Timeout | undefined;
  terminal: boolean;
  resolveCompletion: (value: GoogleAuthorizationResult) => void;
  rejectCompletion: (reason: unknown) => void;
}

type LocalGoogleOAuthBroker = Pick<
  GoogleOAuthBroker,
  'beginStdio' | 'completeStdio' | 'invalidateStdioAttempt'
>;

type TerminalOutcome =
  | { status: 'resolved'; value: GoogleAuthorizationResult }
  | { status: 'rejected'; reason: unknown };

export class LocalOAuthCoordinator {
  readonly #pending = new Map<string, InternalPending>();

  public constructor(
    private readonly broker: LocalGoogleOAuthBroker,
    private readonly logger: Logger,
    private readonly callbackTimeoutMs = CALLBACK_TIMEOUT_MS,
  ) {}

  public async start(principalId: string): Promise<PendingLocalAuthorization> {
    const existing = this.#pending.get(principalId);
    if (existing !== undefined && existing.expiresAt > Date.now()) {
      return existing;
    }
    if (existing !== undefined) {
      await this.finishPending(
        principalId,
        existing,
        { status: 'rejected', reason: new Error('Google authorization timed out.') },
        true,
      );
    }

    const server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    });
    const address = server.address();
    if (address === null || typeof address === 'string') {
      server.close();
      throw new Error('Failed to allocate the Google OAuth loopback listener.');
    }
    const redirectUri = `http://127.0.0.1:${address.port}`;
    let started: GoogleAuthorizationStart;
    try {
      started = this.broker.beginStdio(principalId, redirectUri);
    } catch (error) {
      await closeServer(server);
      throw error;
    }

    let resolveCompletion!: (value: GoogleAuthorizationResult) => void;
    let rejectCompletion!: (reason: unknown) => void;
    const completion = new Promise<GoogleAuthorizationResult>((resolve, reject) => {
      resolveCompletion = resolve;
      rejectCompletion = reject;
    });
    // A rejected callback must not become an unhandled rejection if the MCP client polls status.
    void completion.catch(() => undefined);

    const pending: InternalPending = {
      attemptId: started.attemptId,
      authorizationUrl: started.authorizationUrl,
      expiresAt: started.expiresAt,
      completion,
      server,
      redirectUri,
      timeout: undefined,
      terminal: false,
      resolveCompletion,
      rejectCompletion,
    };
    server.on('request', (request, response) => {
      void this.handleCallback(principalId, pending, request.url, response);
    });
    server.on('error', (error) => {
      this.logger.error('Google loopback listener failed.', { error: error.message });
      void this.finishPending(
        principalId,
        pending,
        { status: 'rejected', reason: error },
        true,
      );
    });
    this.#pending.set(principalId, pending);
    const timeoutDelay = Math.max(
      0,
      Math.min(this.callbackTimeoutMs, started.expiresAt - Date.now()),
    );
    pending.timeout = setTimeout(() => {
      void this.finishPending(
        principalId,
        pending,
        { status: 'rejected', reason: new Error('Google authorization timed out.') },
        true,
      );
    }, timeoutDelay);
    pending.timeout.unref();
    return pending;
  }

  public isPending(principalId: string): boolean {
    const pending = this.#pending.get(principalId);
    return pending !== undefined && pending.expiresAt > Date.now();
  }

  public getPending(principalId: string): PendingLocalAuthorization | undefined {
    const pending = this.#pending.get(principalId);
    if (pending === undefined || pending.expiresAt <= Date.now()) {
      return undefined;
    }
    return pending;
  }

  public async cancel(principalId: string): Promise<void> {
    const pending = this.#pending.get(principalId);
    if (pending !== undefined) {
      await this.finishPending(
        principalId,
        pending,
        { status: 'rejected', reason: new Error('Google authorization was cancelled.') },
        true,
      );
    }
  }

  public async close(): Promise<void> {
    await Promise.all(
      [...this.#pending.entries()].map(([principalId, pending]) =>
        this.finishPending(
          principalId,
          pending,
          { status: 'rejected', reason: new Error('Google authorization was interrupted.') },
          true,
        )),
    );
  }

  private async handleCallback(
    principalId: string,
    pending: InternalPending,
    requestUrl: string | undefined,
    response: ServerResponse,
  ): Promise<void> {
    try {
      const url = new URL(requestUrl ?? '/', 'http://127.0.0.1');
      if (url.pathname !== '/') {
        response.writeHead(404, secureHtmlHeaders());
        response.end('Not found');
        return;
      }
      const state = url.searchParams.get('state');
      const code = url.searchParams.get('code');
      const providerError = url.searchParams.get('error');
      const errorDescription = url.searchParams.get('error_description');
      const result = await this.broker.completeStdio(bindingFor(principalId, pending), {
        ...(state === null ? {} : { state }),
        ...(code === null ? {} : { code }),
        ...(providerError === null ? {} : { error: providerError }),
        ...(errorDescription === null ? {} : { errorDescription }),
      });
      response.writeHead(200, secureHtmlHeaders());
      response.end(successPage());
      await this.finishPending(
        principalId,
        pending,
        { status: 'resolved', value: result },
        false,
      );
    } catch (error) {
      this.logger.warn('Google loopback callback failed.', {
        error: error instanceof Error ? error.message : String(error),
      });
      response.writeHead(400, secureHtmlHeaders());
      response.end(failurePage());
      if (isErrorForPending(error, principalId, pending)) {
        await this.finishPending(
          principalId,
          pending,
          { status: 'rejected', reason: error },
          true,
        );
      }
    }
  }

  private async finishPending(
    principalId: string,
    pending: InternalPending,
    outcome: TerminalOutcome,
    invalidateAttempt: boolean,
  ): Promise<void> {
    if (pending.terminal) {
      return;
    }
    pending.terminal = true;
    if (this.#pending.get(principalId) === pending) {
      this.#pending.delete(principalId);
    }
    if (pending.timeout !== undefined) {
      clearTimeout(pending.timeout);
      pending.timeout = undefined;
    }
    if (invalidateAttempt) {
      try {
        this.broker.invalidateStdioAttempt(bindingFor(principalId, pending));
      } catch (error) {
        this.logger.error('Unable to invalidate the Google authorization attempt.', {
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    if (outcome.status === 'resolved') {
      pending.resolveCompletion(outcome.value);
    } else {
      pending.rejectCompletion(outcome.reason);
    }
    await closeServer(pending.server);
  }
}

function bindingFor(
  principalId: string,
  pending: InternalPending,
): StdioGoogleOAuthAttemptBinding {
  return {
    attemptId: pending.attemptId,
    principalId,
    redirectUri: pending.redirectUri,
  };
}

function isErrorForPending(
  error: unknown,
  principalId: string,
  pending: InternalPending,
): boolean {
  return error instanceof GoogleAuthorizationError
    && error.attempt?.id === pending.attemptId
    && error.attempt.flow === 'stdio-link'
    && error.attempt.principalId === principalId
    && error.attempt.authorizationRequestId === undefined
    && error.attempt.redirectUri === pending.redirectUri;
}

async function closeServer(server: Server): Promise<void> {
  if (!server.listening) {
    return;
  }
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

function secureHtmlHeaders(): Record<string, string> {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
  };
}

function successPage(): string {
  return '<!doctype html><html><body><h1>Gmail connected</h1><p>You can close this tab and return to your MCP client.</p></body></html>';
}

function failurePage(): string {
  return '<!doctype html><html><body><h1>Gmail connection failed</h1><p>Return to your MCP client and try again.</p></body></html>';
}
