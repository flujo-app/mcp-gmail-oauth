import { createServer, request as httpRequest, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { OAuth2Client, type LoginTicket } from 'google-auth-library';
import { afterEach, expect, it, vi } from 'vitest';
import { GoogleOAuthBroker, GMAIL_MODIFY_SCOPE } from '../../src/auth/google-oauth.js';
import { LocalOAuthCoordinator } from '../../src/auth/local-oauth-coordinator.js';
import { GmailClientFactory } from '../../src/gmail/client.js';
import type { GmailService } from '../../src/gmail/service.js';
import { SqliteStore } from '../../src/storage/sqlite-store.js';
import { MIGRATIONS } from '../../src/storage/migrations.js';
import { providerBoundary } from '../../src/util/provider-boundary.js';
import { Logger } from '../../src/util/logger.js';

const client={kind:'desktop' as const,clientId:'fixture-client',authorizationEndpoint:'https://accounts.google.com/o/oauth2/v2/auth',tokenEndpoint:'https://oauth2.googleapis.com/token',redirectUris:['http://localhost']};
const logger=new Logger('error');
const cleanup:Array<()=>void|Promise<void>>=[];
afterEach(async()=>{for(const close of cleanup.splice(0).reverse())await close();vi.restoreAllMocks();});
async function listen(server:Server){await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));cleanup.push(async()=>{server.closeAllConnections();await new Promise<void>(r=>server.close(()=>r()));});return 'http://127.0.0.1:'+(server.address() as {port:number}).port;}

it('does not retry an actual failed Google token exchange',async()=>{
 let requests=0;
 const base=await listen(createServer((_req,res)=>{requests++;res.writeHead(503,{'content-type':'application/json'});res.end('{"error":"fixture_unavailable"}');}));
 const oauth=new OAuth2Client({clientId:client.clientId,endpoints:{oauth2TokenUrl:base+'/token'}});
 oauth.transporter.interceptors.request.add(providerBoundary(AbortSignal.timeout(3000)));
 await expect(oauth.getToken('fixture-code')).rejects.toThrow();
 expect(requests).toBe(1);
});
it('aborts an actual token HTTP socket and prevents late persistence after cancellation',async()=>{
 const store=new SqliteStore(':memory:',Buffer.alloc(32,24));cleanup.push(()=>store.close());
 const principal=store.ensureLocalPrincipal('fixture');
 store.createGoogleOAuthAttempt({id:'attempt',state:'fixture-state',flow:'stdio-link',principalId:principal.id,
  redirectUri:'http://127.0.0.1:30001',codeVerifier:'v'.repeat(43),nonce:'fixture-nonce',expiresAt:Date.now()+60000});
 let accepted!:()=>void;const accepting=new Promise<void>(r=>accepted=r);
 let closed!:()=>void;const closing=new Promise<void>(r=>closed=r);
 const base=await listen(createServer((req,res)=>{req.resume();res.on('close',closed);accepted();}));
 const oauth=new OAuth2Client({clientId:client.clientId,endpoints:{oauth2TokenUrl:base+'/token'}});
 const verify=vi.spyOn(oauth,'verifyIdToken').mockResolvedValue({getPayload:()=>({iss:'https://accounts.google.com',sub:'s',email:'owner@example.test',email_verified:true,nonce:'fixture-nonce'})} as LoginTicket as never);
 const broker=new GoogleOAuthBroker(client,store,logger,()=>oauth);cleanup.push(()=>broker.close());
 const controller=new AbortController();
 const result=broker.completeStdio({attemptId:'attempt',principalId:principal.id,redirectUri:'http://127.0.0.1:30001'},
  {state:'fixture-state',code:'fixture-code'},controller.signal);
 const rejection=expect(result).rejects.toThrow();
 await accepting;controller.abort(new Error('cancel fixture'));await rejection;await closing;
 expect(verify).not.toHaveBeenCalled();expect(store.getGmailConnection(principal.id)).toBeUndefined();
});
it('prevents persistence even if a provider adapter ignores cancellation and resolves later',async()=>{
 const store=new SqliteStore(':memory:',Buffer.alloc(32,25));cleanup.push(()=>store.close());
 const principal=store.ensureLocalPrincipal('fixture');
 store.createGoogleOAuthAttempt({id:'late',state:'late-state',flow:'stdio-link',principalId:principal.id,
  redirectUri:'http://127.0.0.1:30002',codeVerifier:'v'.repeat(43),nonce:'late-nonce',expiresAt:Date.now()+60000});
 const oauth=new OAuth2Client();let finish!:(value:unknown)=>void;
 vi.spyOn(oauth,'getToken').mockImplementation(()=>new Promise(r=>finish=r) as never);
 const verify=vi.spyOn(oauth,'verifyIdToken');
 const broker=new GoogleOAuthBroker(client,store,logger,()=>oauth);
 const result=broker.completeStdio({attemptId:'late',principalId:principal.id,redirectUri:'http://127.0.0.1:30002'},
  {state:'late-state',code:'fixture-code'});
 const rejection=expect(result).rejects.toThrow();broker.close();await rejection;
 finish({tokens:{id_token:'fixture',refresh_token:'late-refresh',scope:GMAIL_MODIFY_SCOPE}});
 await new Promise(r=>setImmediate(r));
 expect(verify).not.toHaveBeenCalled();expect(store.getGmailConnection(principal.id)).toBeUndefined();
});
it('checks callback method, exact Host, Origin and duplicate query values before exchanging',async()=>{
 let callback='';
 const complete=vi.fn(async()=>{throw new Error('unexpected callback');});
 const coordinator=new LocalOAuthCoordinator({beginStdio:(_principal,url)=>{callback=url;return {attemptId:'callback',authorizationUrl:new URL('https://accounts.google.test'),expiresAt:Date.now()+60000};},completeStdio:complete,invalidateStdioAttempt:()=>true},logger);
 cleanup.push(()=>coordinator.close());await coordinator.start('fixture');
 async function probe(route:string,headers:Record<string,string>={},method='GET'){
  return new Promise<number>((resolve,reject)=>{const req=httpRequest(callback+route,{method,headers},res=>{res.resume();resolve(res.statusCode!);});req.on('error',reject);req.end();});
 }
 expect(await probe('/?state=a&code=b',{},'POST')).toBe(400);
 expect(await probe('/?state=a&code=b',{Host:'evil.example.test'})).toBe(400);
 expect(await probe('/?state=a&code=b',{Origin:'https://evil.example.test'})).toBe(400);
 expect(await probe('/?state=a&state=b&code=c')).toBe(400);
 expect(complete).not.toHaveBeenCalled();expect(coordinator.isPending('fixture')).toBe(true);
});
it('closes a coordinator racing a listener start',async()=>{
 const begin=vi.fn(()=>({attemptId:'race',authorizationUrl:new URL('https://accounts.google.test'),expiresAt:Date.now()+60000}));
 const coordinator=new LocalOAuthCoordinator({beginStdio:begin,completeStdio:vi.fn(),invalidateStdioAttempt:()=>true},logger);
 const starting=coordinator.start('fixture');const failure=expect(starting).rejects.toThrow(/closed/u);
 await coordinator.close();await failure;expect(begin).not.toHaveBeenCalled();
});
it('bounds active Gmail operations and releases cancellation slots',async()=>{
 const store=new SqliteStore(':memory:',Buffer.alloc(32,26));cleanup.push(()=>store.close());
 const factory=new GmailClientFactory(client,store,logger);cleanup.push(()=>factory.close());
 vi.spyOn(factory,'create').mockReturnValue({} as GmailService);
 const controllers=Array.from({length:16},()=>new AbortController());
 const pending=controllers.map(c=>factory.run('fixture',c.signal,()=>new Promise(()=>undefined)).catch(()=>undefined));
 await expect(factory.run('fixture',new AbortController().signal,async()=>true)).rejects.toMatchObject({code:'rate_limited'});
 controllers.forEach(c=>c.abort());await Promise.all(pending);
 expect(await factory.run('fixture',new AbortController().signal,async()=>true)).toBe(true);
});
// This fixture performs durable native SQLite schema writes; Windows disks can exceed Vitest's 5-second default.
it('migrates a v3 database without losing existing clients, tokens or relationships',()=>{
 const directory=mkdtempSync(path.join(tmpdir(),'gmail-migration-'));cleanup.push(()=>rmSync(directory,{recursive:true,force:true}));
 const file=path.join(directory,'old.sqlite');const db=new Database(file);
 MIGRATIONS.slice(0,3).forEach((sql,index)=>{db.exec(sql);db.pragma('user_version = '+(index+1));});
 db.prepare("INSERT INTO tenants VALUES('default','default',1)").run();
 db.prepare("INSERT INTO principals VALUES('p','default','fixture','subject','owner@example.test',1,1)").run();
 db.prepare("INSERT INTO oauth_clients(client_id,redirect_uris_json,grant_types_json,response_types_json,token_endpoint_auth_method,registration_source,trust_level,created_at,last_used_at) VALUES('c','[]','[]','[]','none','dynamic','unverified',1,1)").run();
 db.prepare("INSERT INTO oauth_access_tokens(token_hash,client_id,principal_id,scope,resource,expires_at,created_at) VALUES('fixture-hash','c','p','mcp','https://gmail.example.test/mcp',9999999999999,1)").run();db.close();
 const store=new SqliteStore(file,Buffer.alloc(32,27));store.close();
 const migrated=new Database(file);try{
  expect(migrated.pragma('user_version',{simple:true})).toBe(MIGRATIONS.length);
  expect(migrated.prepare('SELECT count(*) AS n FROM oauth_access_tokens').get()).toEqual({n:1});
  expect(migrated.prepare("SELECT registration_method FROM oauth_clients WHERE client_id='c'").get()).toEqual({registration_method:'dcr'});
  expect(migrated.pragma('foreign_key_check')).toEqual([]);
 }finally{migrated.close();}
}, 20_000);
