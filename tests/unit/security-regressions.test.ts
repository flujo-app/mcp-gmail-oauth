import { createServer, type Server } from 'node:http';
import { google, type gmail_v1 } from 'googleapis';
import { expect, it, vi } from 'vitest';
import { GoogleOAuthBroker, GMAIL_MODIFY_SCOPE } from '../../src/auth/google-oauth.js';
import { LocalOAuthCoordinator } from '../../src/auth/local-oauth-coordinator.js';
import { GmailClientFactory } from '../../src/gmail/client.js';
import { SqliteStore } from '../../src/storage/sqlite-store.js';
import { Logger } from '../../src/util/logger.js';
import { createHttpApp } from '../../src/http-app.js';
import { resolveConfig } from '../../src/config/config.js';
const client = { kind: 'desktop' as const, clientId: 'fixture-client', authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth', tokenEndpoint: 'https://oauth2.googleapis.com/token', redirectUris: ['http://localhost'] };
const logger = new Logger('error');
it('rejects another browser origin on an allowed hostname', async () => {
 const store = new SqliteStore(':memory:', Buffer.alloc(32, 8));
 const config = resolveConfig({transport:'http',googleClientPath:'unused',publicBaseUrl:'https://127.0.0.1'});
 const result = createHttpApp({config: {...config, publicBaseUrl: config.publicBaseUrl!}, store, googleBroker:new GoogleOAuthBroker(client,store,logger),gmail:new GmailClientFactory(client,store,logger),logger});
 const server = createServer(result.app);
 await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));
 const port = (server.address() as {port:number}).port;
 try {
  for (const origin of ['https://127.0.0.1:8443','http://127.0.0.1','null','https://evil.example.test']) {
   const response = await fetch(`http://127.0.0.1:${port}/.well-known/oauth-authorization-server`,{headers:{host:'127.0.0.1',origin}});
   expect(response.status,origin).toBe(403);
  }
  const response = await fetch(`http://127.0.0.1:${port}/.well-known/oauth-authorization-server`,{headers:{host:'127.0.0.1',origin:'https://127.0.0.1'}});
  expect(response.status).toBe(200);
 } finally { server.closeAllConnections(); await new Promise<void>(r=>server.close(()=>r()));await result.handler.close();store.close();}
});
it('shares one loopback listener across simultaneous starts and disallows starts after close', async () => {
 const begin = vi.fn((_principal: string,_redirect:string)=>({attemptId:crypto.randomUUID(),authorizationUrl:new URL('https://accounts.google.test'),expiresAt:Date.now()+60000}));
 const coordinator = new LocalOAuthCoordinator({beginStdio:begin,completeStdio:vi.fn(),invalidateStdioAttempt:()=>true},logger);
 const pending = await Promise.all([coordinator.start('p'),coordinator.start('p')]);
 try { expect(pending[0]).toBe(pending[1]);expect(begin).toHaveBeenCalledOnce();await coordinator.close();await expect(coordinator.start('p')).rejects.toThrow(/closed|shutdown/iu);}
 finally {await coordinator.close(); for(const item of pending){const server=(item as unknown as {server:Server}).server;server.closeAllConnections();server.close();}}
});
it('does not persist a stale refresh into a reconnected grant for the same account', () => {
 const store = new SqliteStore(':memory:',Buffer.alloc(32,9));
 try {
  const principal=store.ensureLocalPrincipal('p');
  const connection={principalId:principal.id,googleClientId:client.clientId,googleSubject:'subject',email:'owner@example.test',scopes:[GMAIL_MODIFY_SCOPE],tokens:{refreshToken:'old-refresh'}};
  store.saveGmailConnection(connection);
  let auth:InstanceType<typeof google.auth.OAuth2>|undefined;
  const factory=new GmailClientFactory(client,store,logger,a=>{auth=a;return {} as gmail_v1.Gmail;});
  factory.create(principal.id);
  store.saveGmailConnection({...connection,tokens:{refreshToken:'new-refresh'}});
  auth!.emit('tokens',{refresh_token:'stale-refresh',access_token:'stale-access'});
  expect(store.getGmailConnection(principal.id)?.tokens).toEqual({refreshToken:'new-refresh'});
 }finally{store.close();}
});
