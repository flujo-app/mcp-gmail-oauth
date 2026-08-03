import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  GoogleAuthorizationError,
  type GoogleOAuthBroker,
  type StdioGoogleOAuthAttemptBinding,
} from '../../src/auth/google-oauth.js';
import { LocalOAuthCoordinator } from '../../src/auth/local-oauth-coordinator.js';
import { Logger } from '../../src/util/logger.js';

type LocalBroker = Pick<
  GoogleOAuthBroker,
  'beginStdio' | 'completeStdio' | 'invalidateStdioAttempt'
>;

describe('LocalOAuthCoordinator callback binding', () => {
  const coordinators: LocalOAuthCoordinator[] = [];

  afterEach(async () => {
    await Promise.all(coordinators.splice(0).map(async (coordinator) => coordinator.close()));
    vi.restoreAllMocks();
  });

  it('keeps the listener and timeout active after unrelated or unbound requests', async () => {
    let redirectUri: string | undefined;
    const invalidateStdioAttempt = vi.fn(() => true);
    const broker: LocalBroker = {
      beginStdio: (_principalId, callback) => {
        redirectUri = callback;
        return {
          attemptId: 'attempt-1',
          authorizationUrl: new URL('https://accounts.google.test/authorize'),
          expiresAt: Date.now() + 60_000,
        };
      },
      completeStdio: async () => {
        throw new GoogleAuthorizationError('invalid_callback', 'Missing or unknown state.');
      },
      invalidateStdioAttempt,
    };
    const coordinator = new LocalOAuthCoordinator(broker, new Logger('error'), 250);
    coordinators.push(coordinator);
    const pending = await coordinator.start('principal-1');
    if (redirectUri === undefined) {
      throw new Error('Expected a loopback callback URI.');
    }

    expect((await fetch(`${redirectUri}/unrelated`)).status).toBe(404);
    expect(coordinator.isPending('principal-1')).toBe(true);
    expect((await fetch(redirectUri)).status).toBe(400);
    expect(coordinator.isPending('principal-1')).toBe(true);
    await expect(pending.completion).rejects.toThrow('timed out');
    expect(coordinator.isPending('principal-1')).toBe(false);
    expect(invalidateStdioAttempt).toHaveBeenCalledOnce();
    expect(invalidateStdioAttempt).toHaveBeenCalledWith({
      attemptId: 'attempt-1',
      principalId: 'principal-1',
      redirectUri,
    });
  });

  it('closes the listener after a state-bound terminal provider error', async () => {
    let redirectUri: string | undefined;
    const invalidateStdioAttempt = vi.fn(() => false);
    const broker: LocalBroker = {
      beginStdio: (_principalId, callback) => {
        redirectUri = callback;
        return {
          attemptId: 'attempt-2',
          authorizationUrl: new URL('https://accounts.google.test/authorize'),
          expiresAt: Date.now() + 60_000,
        };
      },
      completeStdio: async (binding) => {
        throw new GoogleAuthorizationError('access_denied', 'Denied.', {
          attempt: stdioAttempt(binding),
        });
      },
      invalidateStdioAttempt,
    };
    const coordinator = new LocalOAuthCoordinator(broker, new Logger('error'));
    coordinators.push(coordinator);
    const pending = await coordinator.start('principal-2');
    if (redirectUri === undefined) {
      throw new Error('Expected a loopback callback URI.');
    }

    expect((await fetch(`${redirectUri}/?state=bound&error=access_denied`)).status).toBe(400);
    await expect(pending.completion).rejects.toMatchObject({ reason: 'access_denied' });
    expect(coordinator.isPending('principal-2')).toBe(false);
    expect(invalidateStdioAttempt).toHaveBeenCalledWith({
      attemptId: 'attempt-2',
      principalId: 'principal-2',
      redirectUri,
    });
  });

  it('does not terminate a listener for an error bound to another attempt', async () => {
    let redirectUri: string | undefined;
    const invalidateStdioAttempt = vi.fn(() => true);
    const broker: LocalBroker = {
      beginStdio: (_principalId, callback) => {
        redirectUri = callback;
        return {
          attemptId: 'owned-attempt',
          authorizationUrl: new URL('https://accounts.google.test/authorize'),
          expiresAt: Date.now() + 60_000,
        };
      },
      completeStdio: async (binding) => {
        throw new GoogleAuthorizationError('access_denied', 'Wrong attempt.', {
          attempt: {
            ...stdioAttempt(binding),
            id: 'other-attempt',
          },
        });
      },
      invalidateStdioAttempt,
    };
    const coordinator = new LocalOAuthCoordinator(broker, new Logger('error'));
    coordinators.push(coordinator);
    const pending = await coordinator.start('principal-3');
    void pending.completion.catch(() => undefined);
    if (redirectUri === undefined) {
      throw new Error('Expected a loopback callback URI.');
    }

    expect((await fetch(`${redirectUri}/?state=wrong&error=access_denied`)).status).toBe(400);
    expect(coordinator.isPending('principal-3')).toBe(true);
    expect(invalidateStdioAttempt).not.toHaveBeenCalled();

    await coordinator.cancel('principal-3');
    expect(coordinator.isPending('principal-3')).toBe(false);
    expect(invalidateStdioAttempt).toHaveBeenCalledWith({
      attemptId: 'owned-attempt',
      principalId: 'principal-3',
      redirectUri,
    });
  });

  it('invalidates and rejects an attempt when the user cancels', async () => {
    let redirectUri: string | undefined;
    const invalidateStdioAttempt = vi.fn(() => true);
    const broker: LocalBroker = {
      beginStdio: (_principalId, callback) => {
        redirectUri = callback;
        return {
          attemptId: 'cancelled-attempt',
          authorizationUrl: new URL('https://accounts.google.test/authorize'),
          expiresAt: Date.now() + 60_000,
        };
      },
      completeStdio: async () => {
        throw new Error('Unexpected callback.');
      },
      invalidateStdioAttempt,
    };
    const coordinator = new LocalOAuthCoordinator(broker, new Logger('error'));
    coordinators.push(coordinator);
    const pending = await coordinator.start('principal-4');
    const rejection = pending.completion.catch((error: unknown) => error);

    await coordinator.cancel('principal-4');

    await expect(rejection).resolves.toMatchObject({
      message: 'Google authorization was cancelled.',
    });
    expect(invalidateStdioAttempt).toHaveBeenCalledWith({
      attemptId: 'cancelled-attempt',
      principalId: 'principal-4',
      redirectUri,
    });
  });

  it('invalidates and rejects pending attempts during shutdown', async () => {
    let redirectUri: string | undefined;
    const invalidateStdioAttempt = vi.fn(() => true);
    const broker: LocalBroker = {
      beginStdio: (_principalId, callback) => {
        redirectUri = callback;
        return {
          attemptId: 'shutdown-attempt',
          authorizationUrl: new URL('https://accounts.google.test/authorize'),
          expiresAt: Date.now() + 60_000,
        };
      },
      completeStdio: async () => {
        throw new Error('Unexpected callback.');
      },
      invalidateStdioAttempt,
    };
    const coordinator = new LocalOAuthCoordinator(broker, new Logger('error'));
    coordinators.push(coordinator);
    const pending = await coordinator.start('principal-5');
    const rejection = pending.completion.catch((error: unknown) => error);

    await coordinator.close();

    await expect(rejection).resolves.toMatchObject({
      message: 'Google authorization was interrupted.',
    });
    expect(invalidateStdioAttempt).toHaveBeenCalledWith({
      attemptId: 'shutdown-attempt',
      principalId: 'principal-5',
      redirectUri,
    });
  });
});

function stdioAttempt(binding: StdioGoogleOAuthAttemptBinding) {
  return {
    id: binding.attemptId,
    flow: 'stdio-link' as const,
    principalId: binding.principalId,
    redirectUri: binding.redirectUri,
    codeVerifier: 'verifier',
    nonce: 'nonce',
    expiresAt: Date.now() + 60_000,
    createdAt: Date.now(),
  };
}
