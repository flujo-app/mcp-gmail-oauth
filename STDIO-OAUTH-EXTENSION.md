# Stdio downstream OAuth extension

This document describes the experimental stdio-only authorization control plane implemented by this repository.

It solves one narrow problem: a local stdio MCP server sometimes needs an interactive browser flow to connect a downstream provider—in this case Google—without turning authentication into a model-callable tool.

It does **not** authenticate the MCP client to the stdio server, proxy remote MCP OAuth, or send Google credentials through MCP. Streamable HTTP uses the separate OAuth authorization server described in [README.md](./README.md).

## Identity

```text
Extension ID:      co.com.flujo/mcp-stdio-oauth
Extension version: 0.1
Status method:     co.com.flujo/mcp-stdio-oauth/status
Start method:      co.com.flujo/mcp-stdio-oauth/start
Authorization ID: google-workspace
```

The extension is experimental and its version is independent of the npm package version.

## Why this is not a tool

Authorization is host orchestration, not Gmail business data. Putting a `connect_gmail` tool in `tools/list` would let a model or unattended job initiate an interactive security flow and would make generic clients infer authorization behavior from tool naming.

This server therefore exposes only Gmail business tools. An extension-aware client discovers the control-plane capability, reads status, and starts authorization only after an explicit user action.

## Negotiation

The server advertises:

```json
{
  "extensions": {
    "co.com.flujo/mcp-stdio-oauth": {
      "version": "0.1",
      "urlElicitation": true
    }
  }
}
```

The client must advertise the same extension entry and URL elicitation support:

```json
{
  "extensions": {
    "co.com.flujo/mcp-stdio-oauth": {
      "version": "0.1",
      "urlElicitation": true
    }
  },
  "elicitation": {
    "url": {}
  }
}
```

For initialize-era protocols, including the SDK’s `2025-11-25` era, these are negotiated in the initialize capability exchange. For the modern `2026-07-28` era they are supplied through `server/discover` and the per-request client capability envelope.

Both custom methods reject calls when version `0.1`, `urlElicitation: true`, and URL elicitation were not negotiated. No behavior is inferred from server name, tool names, configuration, or environment variables.

## Status

Request:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "co.com.flujo/mcp-stdio-oauth/status",
  "params": {}
}
```

Example response before authorization:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "authorizations": [
      {
        "id": "google-workspace",
        "provider": "google",
        "label": "Google Workspace",
        "state": "authorization_required",
        "blocksUnattendedUse": true,
        "message": "Sign in before Gmail tools can run."
      }
    ]
  }
}
```

Implemented states are:

- `authorization_required`: no matching Google connection exists;
- `authorization_pending`: a loopback attempt is active;
- `ready`: a Google connection exists for the configured Desktop client ID.

Only `ready` is non-blocking. A ready entry sets `blocksUnattendedUse` to `false`; all other states set it to `true`.

Status is read-only. It does not open a port, start OAuth, launch a browser, return an elicitation, refresh Gmail credentials, or call Google.

## Start

The client may call `start` only in response to an explicit user action, using the authorization ID from its latest successful status result:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "co.com.flujo/mcp-stdio-oauth/start",
  "params": {
    "authorizationId": "google-workspace"
  }
}
```

An unknown authorization ID is invalid parameters. If the connection is already ready, the result is terminal:

```json
{
  "authorizationId": "google-workspace",
  "state": "ready"
}
```

Otherwise, the server:

1. binds an HTTP callback listener to `127.0.0.1` on an ephemeral port;
2. creates a ten-minute Google authorization attempt with state, nonce, and PKCE;
3. returns or requests a standard URL elicitation;
4. completes Google’s callback at the loopback root path;
5. closes the listener after a state-bound terminal callback, explicit cancellation, or timeout;
6. reports `ready` only after the matching connection has been stored.

The callback is typically shaped like `http://127.0.0.1:<ephemeral-port>` and is valid only for the active attempt.
Unrelated paths and root requests with missing or unknown state do not terminate the listener. This prevents unsolicited localhost traffic from cancelling the active login; among callback requests, only a result bound to that stdio attempt is terminal.

## Modern multi-round-trip result

For the modern protocol era, the initial `start` response is an `input_required` result:

```json
{
  "resultType": "input_required",
  "inputRequests": {
    "google-authorization": {
      "method": "elicitation/create",
      "params": {
        "mode": "url",
        "message": "Open Google to connect your Gmail account.",
        "url": "https://accounts.google.com/..."
      }
    }
  },
  "requestState": "<opaque-server-state>"
}
```

The client presents the URL and separately asks the user whether to navigate. It then retries the same `start` method with a fresh JSON-RPC request ID, the unchanged `authorizationId`, the echoed `requestState`, and an `inputResponses.google-authorization` action of `accept`, `decline`, or `cancel`.

`requestState` is opaque, HMAC-protected, valid for ten minutes, and bound to the start method and local principal. Clients must echo it unchanged and must not inspect or manufacture it.

Accepting navigation does not prove that Google authorization completed. An accepted retry can return:

```json
{
  "authorizationId": "google-workspace",
  "state": "authorization_pending",
  "message": "Browser navigation was accepted; waiting for the Google callback."
}
```

The client should poll the read-only status method after the user completes the browser flow. Decline or cancel closes the pending listener and returns `authorization_required` with a corresponding message.

## Initialize-era behavior

For the legacy/initialize era, the start handler sends the standard `elicitation/create` URL request through the MCP request context and waits for the client response. Accept, decline, and cancel have the same meanings as in the modern flow.

After accept, the start result is `ready` if the callback completed or `authorization_pending` if the browser flow is still in progress. The client can call status again.

## Why there is an MRTR transport adapter

The current MCP SDK’s modern wire codec recognizes a fixed set of core methods as multi-round-trip capable. The extension start method is custom, so returning `input_required` directly from its handler would otherwise be encoded as an ordinary complete result.

`StdioOAuthMrtrTransport` is a narrow, extension-aware adapter:

- it records the method associated with each inbound JSON-RPC request ID;
- the start handler places the intended modern `input_required` value behind an internal marker;
- on the matching response, the adapter removes that marker and writes the value as the actual MRTR result;
- it performs this rewrite only for `co.com.flujo/mcp-stdio-oauth/start`;
- errors, unrelated custom methods, tools, notifications, and normal results pass through unchanged.

The internal marker is never intended to appear on the wire. Unit tests verify both the positive rewrite and non-rewrite of unrelated responses.

## Client security requirements

An extension-aware client should:

- call `status` freely, but call `start` only after an explicit user action;
- never start authorization from an unattended or scheduled run;
- display the complete URL and make the `accounts.google.com` origin clear;
- require a separate consent action before opening the browser;
- never prefetch, unfurl, scan, or navigate to the URL before consent;
- keep the elicitation URL and opaque state out of prompts, model-visible tool content, analytics, and logs;
- accept HTTPS URLs and permit HTTP only for `localhost`, `127.0.0.1`, or `::1` loopback flows;
- reject URLs with embedded credentials or unsupported schemes;
- reject unsolicited URL elicitations not tied to a user-started extension request;
- treat only `ready` as universally non-blocking.

Google authorization URLs contain short-lived state and should be handled as sensitive navigation data even though they do not contain Google access or refresh tokens.

## Server security properties

The implementation:

- uses Google authorization code flow with PKCE, random state, and an OpenID Connect nonce;
- verifies the Google ID token’s signature, audience, issuer, nonce, subject, and verified email;
- requires `gmail.modify` and an offline refresh token;
- consumes each stored OAuth attempt once;
- binds each attempt to one local principal and one exact loopback redirect;
- prevents stdio and hosted callback endpoints from consuming each other’s attempts;
- invalidates pending attempts on cancellation, timeout, and shutdown;
- binds the callback listener to `127.0.0.1`, not all interfaces;
- stores Google credentials encrypted in SQLite;
- never emits Google tokens, authorization codes, client secrets, or PKCE verifiers through MCP.

Stdio itself has no network transport authorization. Its security boundary is the local process launch, OS user, MCP host, database/key permissions, and the explicitly negotiated downstream authorization flow.

## Tool failures after readiness

Status is an orchestration hint, not the Gmail authorization boundary. Google can revoke or expire a grant after status reported `ready`.

The ready check confirms that a stored connection exists for the local principal and configured Google client ID, includes `gmail.modify`, and has an access or refresh token. It remains read-only: it does not contact Google or prove that the stored token has not subsequently expired or been revoked.

Every Gmail operation creates an account-scoped API client from the stored principal connection. When Google reports missing, expired, or revoked authorization, the server atomically removes only the exact connection revision used by that request. This prevents a stale failure from deleting a newer reconnection.

If the client negotiated this extension, the stdio transport returns the structured JSON-RPC error recommended by the extension contract:

```json
{
  "code": -32042,
  "message": "Google Workspace authorization expired",
  "data": {
    "co.com.flujo/mcp-stdio-oauth": {
      "authorizationId": "google-workspace",
      "state": "authorization_required",
      "message": "Sign in to Google Workspace again."
    }
  }
}
```

The client should invalidate cached readiness, run status again, and offer a user-initiated start flow. It must not start reauthorization automatically. Unnegotiated clients retain the ordinary `authorization_required` tool-error result.

## Non-goals

Version `0.1` does not:

- authenticate a client to an MCP server;
- add authentication to the stdio byte stream;
- define a generic provider framework;
- expose an authorization tool;
- open a browser without the client’s explicit URL-elicitation consent;
- support background Google Pub/Sub notifications;
- apply to the Streamable HTTP transport.

This repository embeds the server-side extension needed by the Gmail server. It does not currently publish the standalone client helper or reusable conformance package described by the original `mcp-stdio-oauth` plan.
