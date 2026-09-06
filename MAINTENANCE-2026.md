# September 2026 maintenance and validation

This change retains all 18 Gmail operations and both HTTP and stdio transports. The server uses the actual MCP TypeScript SDK 2.0.0 modern wire entry points with explicit legacy compatibility. The private `co.com.flujo/mcp-stdio-oauth@0.1` extension still requires capability negotiation; it is not a core MCP standard.

## Changes verified locally

- Reproduced and fixed another-port Origin acceptance, duplicate loopback listeners from concurrent starts, and stale refresh-token writes after reconnecting the same Google account.
- Added HTTPS Client ID Metadata Documents (CIMD) alongside compatibility DCR. URL IDs and redirects match exactly. Metadata remains unverified client-supplied information on the consent page.
- CIMD uses cancellable public DNS, pins vetted IP addresses, verifies TLS, sends no cookies or authorization, and rejects redirects, compressed/non-JSON responses and bodies over 32 KiB. At most eight fetches and 128 cache entries are retained. Cache-Control is honored with a maximum five-minute TTL.
- OAuth metadata refresh updates existing SQLite clients in place, preserving their grants. The append-only v4 migration adds registration methods and immutable Gmail connection generations without rebuilding parent tables.
- Google transport requests have 30-second deadlines and disabled automatic retries. Each MCP Gmail operation has a 60-second overall deadline and respects request cancellation; at most 16 are active. Cancelled or closed flows cannot persist late credentials.
- Local callbacks require GET, the exact loopback Host, no Origin header, unique callback parameters and the existing state/PKCE/nonce bindings. One principal shares one listener; at most 16 authorizations are pending.
- Stdio EOF, close and process signals shut down pending OAuth listeners, provider work and storage. In-flight stdio request IDs are bounded, unique and cleared on close.
- Node 22.19+ and 24 are supported. Native SQLite is updated to 13.0.3. Vulnerable transitive dependencies were refreshed; the production audit is currently clean.

## Reproducible gates

```sh
npm ci
npm run check
npm test
npm run build
npm run test:wire
npm run test:package
npm audit --omit=dev
```

Tests include real local HTTP/TLS servers, actual Google-auth token HTTP cancellation and no-retry behavior, v3 SQLite migration preservation, modern and legacy wire conversations, and a production-only installed npm tarball. The installed executable allocates a real OAuth loopback listener and then proves that stdin EOF closes it. No browser is opened and no request goes to Google in these gates.

GitHub Actions runs the same gates on Linux and Windows with Node 22/24, and macOS with Node 24. CI results belong to the exact PR commit; a local Linux pass does not establish a Windows pass.

## Deployment acceptance still required

No Google account, live Gmail read, message send, draft mutation or paid service was used during remediation. The public bundled Desktop OAuth client is not proof that Google's consent screen is published, verified or available to a particular user. A deployer must separately verify Google Cloud Gmail API enablement, the selected client and consent-screen/test-user policy, requested restricted scopes, refresh-token longevity and host support for the negotiated stdio extension. Do not send an email as an unattended smoke test.

This is evidence for the current September 2026 implementation, not a guarantee that external Google or MCP behavior will remain unchanged through December 2026. Track official release notes and rerun the installed-artifact gates when updating Node, the SDK or Google libraries.

## Primary references

- [MCP authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP client registration and CIMD](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
- [MCP security considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
- [Google Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes)
- [Google OAuth 2.0](https://developers.google.com/identity/protocols/oauth2)

Windows package verification uses npm 11.19.1 on both Node 22 and 24. The older npm bundled with Node 22 attempted an unnecessary SQLite rebuild and failed Visual Studio detection; npm 11 is the declared installer requirement. Installed HTTP verification runs in a child process so its native SQLite library is unloaded before removing the temporary consumer on Windows.
