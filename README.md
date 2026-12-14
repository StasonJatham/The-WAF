<p align="center"><img src="assets/logo.svg" width="76" height="76" alt=""></p>
<h1 align="center">The WAF</h1>
<p align="center">A single-container reverse proxy built with Caddy and Cloudflare’s Wirefilter.</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href=".env.example">Example .env</a> ·
  <a href="#rule-editor-and-request-debugger">Editor</a> ·
  <a href="#rest-api">REST API</a> ·
  <a href="#proxy-your-application">Proxy setup</a> ·
  <a href="#traffic-protection">Protection</a> ·
  <a href="#rule-examples">Examples</a> ·
  <a href="#settings">Settings</a>
</p>

The WAF checks incoming requests against a compiled set of rules. Each custom rule pairs conditions with an action. Built-in URI checks start in monitor mode. Optional rate and repeat-offender limits can also stop requests. Build rules visually, test them against a simulated request, and save changes without restarting the proxy.

![Named login rule with an independent rate limit in the visual editor](docs/screenshots/actions.png)

## Quickstart

| Your setup | Start here |
| --- | --- |
| The WAF will handle public HTTPS and route requests to your app | [WAF + reverse proxy](#waf-as-your-reverse-proxy) |
| You already have a central reverse proxy | [Transparent HTTP hop](#behind-an-existing-reverse-proxy) |
| You just want to try the sample rules | [Local demo](#local-demo) |

### Local demo

Install Git and Docker with the Compose plugin. The build runs inside Docker. The demo includes its own origin, so you can test it without an application server.

```sh
git clone https://github.com/StasonJatham/The-WAF.git
cd The-WAF
cp -n .env.example .env
docker compose up -d --build
./smoke.sh
```

Open [the demo origin](http://localhost:8080/) and [the blocked path](http://localhost:8080/fobidden), or try the sample policy from a terminal.

```sh
curl -i http://localhost:8080/                    # 200  origin reached
curl -i http://localhost:8080/demo/private        # 200  GET is allowed
curl -i -X POST http://localhost:8080/demo/private # 403  method and path match
curl -i -H 'X-Waf-Test: block' http://localhost:8080/ # 403  header matches
```

Run `docker compose down` to stop. The policy stays in [config/rules.txt](config/rules.txt).

> [!IMPORTANT]
> The sample policy demonstrates three matches. Review the [supported rule language](#compatibility) and write rules for your application before deployment. The local demo binds both ports to loopback.

## Rule editor and request debugger

The editor is off until you set a secret. If you skipped the [example configuration](.env.example) in the quickstart, the first command copies it without overwriting an existing `.env`.

```sh
cp -n .env.example .env
openssl rand -hex 24
```

Paste the generated key into `WAF_UI_SECRET` in `.env`. On Linux set `WAF_UID` to the numeric owner of the `config` directory, usually the output of `id -u`. Run `docker compose up -d`, open [the editor](http://localhost:9090/) and enter the key.

1. Select **Rule 2**. The builder combines **Method equals POST** and **URI path equals /demo/private**.
2. Enter `https://example.com/demo/private` in the debugger. Select **POST** and **Test request**. You should see **Blocked 403 · Rule 2 matched**. Switch to **GET** and test again to see **Allowed**.
3. Choose **Expression** to edit the rule directly. The compiler checks changes after a 100 ms typing pause. Errors disable testing and saving.
4. Choose **Save changes** to apply the custom rules. The editor checks for stale edits, replaces the file atomically and updates the running proxy.

The debugger evaluates drafts locally as HTTP/1.1. For saved rules it reuses the active compiled policy. If another rule matches, **View rule** opens it directly. It never contacts the supplied URL. Use **Client IP, cookies and headers** to simulate additional request fields.

### Conditions and actions

See [filters, lists and scheduling](docs/filters.md) for visual builder recipes, GeoIP configuration, JSON and form rules, TLS client certificates and limits based on upstream responses.

Choose **Add rule**, give it a name, add conditions or groups, then pick an action. Use **Expression** for more complex nesting. Drag a rule to change its priority or use **Up** and **Down**. **Duplicate** starts disabled. The list supports name and expression search and filtering by action or enabled state.

**Rule safeguards**

- Names are optional. If supplied, use a unique single-line name up to 160 UTF-8 bytes. Case and extra spaces do not distinguish names. Disabled rules also reserve their names.
- **Duplicate** creates a disabled draft with a suggested name. Change its condition, action or action settings before saving. Changing only the name, ID, logging preference or enabled state still counts as a duplicate. A plain expression counts as a Block rule.
- The check compares expression text, preserving quoted values and ignoring surrounding whitespace and repeated spaces between tokens. Hash-delimited raw strings use trimmed text. It does not infer logical equivalence or detect every overlap. Separate Log and Block actions on the same condition are allowed.
- The editor shows the conflicting rule numbers. REST writes return HTTP 422 and keep the active policy unchanged. Before upgrading, check existing policy files for duplicates. Startup validation rejects conflicts too.

| Action | On a match |
| --- | --- |
| Allow | Forward immediately, skipping subsequent rules and global checks. |
| Block | Stop and return the configured 403 page. |
| Log | Record a security event and continue evaluating. |
| Rate limit | Count only matching requests for this rule. Continue below the limit. On excess, return 429 or 403 and start a temporary penalty for that key. |
| Graylist | Return 429 and temporarily limit the client IP across all routes. |
| Blacklist | Return 403 and temporarily block the client IP across all routes. |
| Skip | Skip the selected managed URI checks or global rate limit. Subsequent custom rules still run. |

To protect login submissions without counting other API traffic, try this example.

1. Choose **Add rule**, name it **Login requests** and set **URI path equals /login**, then choose **＋ AND** and set **Method equals POST**. Check the expression preview before choosing an action.
2. Select **Rate limit**, set **Requests** to 5 and **Period** to 60 seconds. Choose **Client IP**, **Limit · 429**, and a 300-second penalty.
3. Enable **Double repeat penalties** and set the maximum to 3,600 seconds. Test six consecutive POST requests in **Repeat requests**. Only the sixth should receive 429. Test a different route before saving.

Each rate rule has a separate fixed window. The client key can include the host or normalized path. A new window starts after a penalty expires. Repeat penalties reset one hour after expiry. An active custom graylist or blacklist applies before new rule matches. Saving custom rules clears the per-rule counters and penalties. Check the client IP before enabling limits behind another proxy.

**Events** shows the last 500 security events on this instance. Use **Clients** to inspect active penalties and **Unblock** to clear all local counters and penalties for an IP. A new matching request can start another penalty. History and client state are in memory. Refresh to see the latest entries.

<details>
<summary>See mobile editing and a live regex error</summary>

<p>
  <img src="docs/screenshots/mobile.png" width="32%" alt="Mobile builder with a valid path regex">
  <img src="docs/screenshots/validation.png" width="65%" alt="Wirefilter identifies an unclosed character class in a draft rule">
</p>

</details>

Keep the editor on a private network. The browser holds the key in memory until sign-out or refresh. The editor uses plain HTTP and container-network peers can reach it. Use an SSH tunnel for remote access. The editor accepts policies up to 4 MiB.

## REST API

The [local API reference](http://localhost:9090/docs) and REST API share the editor listener. Set `WAF_UI_SECRET` as described in the [editor setup](#rule-editor-and-request-debugger), then run `docker compose up -d --build`. No additional port or secret is needed. Leave the key unset to disable the editor and API together. Keep the listener private.

Use `X-WAF-Key` for every operation, including the [OpenAPI 3.1 document](assets/openapi.json). The local reference renders entirely in the browser, includes curl examples and offers a JSON download. To download the running version, set `WAF_UI_SECRET` in your shell to the editor key and run the following.

```sh
api=http://localhost:9090/api/v1
curl -fsS -H "X-WAF-Key: $WAF_UI_SECRET" "$api/openapi.json" -o openapi.json
```

### Create, read, update and delete

Use a test instance for this example. The commands require curl and jq. Writes immediately replace the live policy and clear per-rule counters. Start with a Log rule that continues to later rules.

```sh
waf_request() {
  curl -fsS -H "X-WAF-Key: $WAF_UI_SECRET" -H 'Content-Type: application/json' "$@"
}
id=$(waf_request -X POST "$api/rules" -d '{"Name":"API example","Action":"log","Expr":"http.request.uri.path eq \"/api-example\""}' | jq -er .ID)
waf_request "$api/rules/$id"
waf_request -X PATCH "$api/rules/$id" -d '{"Disabled":true}'
waf_request -X PUT "$api/rules/$id" -d '{"Name":"Replaced example","Action":"log","Expr":"http.request.method eq \"OPTIONS\""}'
waf_request -X DELETE "$api/rules/$id"
```

| Resource under `/api/v1` | Operations |
| --- | --- |
| `/lists`, `/lists/{name}` | GET collections or items, POST to create, PUT to replace, DELETE when unused |
| `/rules` | GET in evaluation order, POST to create |
| `/rules/{id}` | GET, PUT to replace, PATCH to edit or reorder, DELETE |
| `/policy`, `/policy/validate` | GET or PUT the full `Source` text, POST to validate a draft |
| `/simulate` | POST a request with optional draft policy, settings and repeat count |
| `/settings`, `/settings/validate` | GET, PUT, PATCH or DELETE to restore environment defaults, POST to validate a patch |
| `/events`, `/clients` | GET recent events or active penalties |
| `/clients/{ip}` | DELETE to release a client and clear its counters |
| `/openapi.json` | GET the API contract |

- Use the returned `ID` or `Location` for individual rules. POST appends by default. Supply `?position=1` on POST, PUT or PATCH to place a rule first. PATCH with `{}` to move without changing its fields. At least one rule must remain. Disable the last rule to suspend it.
- API-created IDs survive edits, reordering and restarts. Rules without an explicit ID get one derived from their source and occurrence. Editing legacy text directly can change that ID. A REST edit persists it. Preserve `ID` fields when replacing the whole policy.
- GET returns a quoted `ETag`. Pass it unchanged as `If-Match` on writes to reject stale revisions with 412. Rules and policy share a revision. Settings have their own. Reload after 409 conflicts.
- PATCH preserves omitted fields. Use PUT when switching between actions with different options. Settings use **strings** for numeric thresholds, while individual rule counts and durations are **numbers**. Log tokens are write-only. `X-Has-Log-Token` reports whether one is set. Use `PATCH /settings?clearToken=true` with `{}` to remove it.
- Send JSON with `Content-Type: application/json`. Invalid drafts return 422 and leave the live configuration unchanged. Request errors include an `error` string. Validation and simulation neither deliver logs nor update counters.

## Proxy your application

Run these commands once if you skipped the demo. Use a current Docker Compose plugin.

```sh
git clone https://github.com/StasonJatham/The-WAF.git
cd The-WAF
cp -n .env.example .env
```

Set `UPSTREAM` in `.env` to the **private application address** reachable from inside the container. Omit the path. Using the public hostname here can send requests back through the same proxy in a loop.

| Application | Example value |
| --- | --- |
| App on the Docker Desktop host | `host.docker.internal:3000` |
| Container on a [shared Docker network](https://docs.docker.com/compose/how-tos/networking/) | `app:3000` |
| Private HTTPS origin with a trusted certificate | `https://origin.example.org` |

For an app in another Compose project, [attach its Docker network](#shared-docker-networks) so the service name resolves. Keep the app port private. Review [the demo rules](config/rules.txt) before exposing either setup to public traffic.

### WAF as your reverse proxy

`Browser → The WAF (HTTPS + rules) → app`

Point your domain’s DNS at this server and make TCP ports 80 and 443 available to Caddy. Set `SITE_HOST=app.example.com` in `.env` using your own domain. Replace the demo `UPSTREAM` as described above.

Run as a non-root user from the repository directory. The [HTTPS Compose file](examples/https.yaml) replaces the demo ports using [Compose override syntax](https://docs.docker.com/reference/compose-file/merge/#replace-value). The [Caddyfile](examples/Caddyfile.https) enables [automatic HTTPS](https://caddyserver.com/docs/automatic-https) and checks rules before forwarding.

```sh
mkdir -p -m 700 ../thewaf-data
cp -n examples/https.yaml compose.override.yaml
export WAF_UID="$(id -u)"
docker compose up -d --build
docker compose logs -f waf
```

Keep `../thewaf-data` private and persistent. It holds certificate keys and must be writable by `WAF_UID`. Save that numeric UID in `.env` for future deployments. Compose automatically loads `compose.override.yaml` on subsequent runs. If you already have an override, merge the HTTPS settings into it manually. The editor stays on loopback.

### Behind an existing reverse proxy

`Browser → central proxy (HTTPS) → The WAF (HTTP) → app`

Start with the stock `compose.yaml` and omit the HTTPS override above. Keep DNS, certificates and public ports on your existing proxy. Set `UPSTREAM` to the app address the central proxy used previously. Leave `BIND_ADDRESS=127.0.0.1` and `PORT=8080` in `.env`.

```sh
docker compose up -d --build
curl -i -H 'Host: app.example.com' http://127.0.0.1:8080/
```

Once the app responds, change only its backend on the central proxy. For **Caddy on the same host**, keep the existing site settings and update the proxy destination.

```caddyfile
app.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

For **a containerized proxy**, [attach its Docker network](#shared-docker-networks) and use `http://waf:8080` as the backend. Loopback inside the proxy container points to the proxy itself.

Preserve the original Host, method, path and query string. Reload the central proxy and keep the editor port 9090 out of public routes.

**What stays transparent?** Visitors keep the same URL. This is an inline HTTP proxy. It requires the central proxy to decrypt HTTPS and forward requests. With this setup, `ip.src` sees the central proxy peer, `ssl` is false and `http.request.scheme` is `http`. Forwarded headers do not change those fields by default. Configure [trusted proxies](#traffic-protection) before using per-client controls here. Check [Caddy’s forwarded header defaults](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults) if your app depends on the original IP or scheme.

### Shared Docker networks

To reach another container by name, add its network to `compose.override.yaml` next to `compose.yaml`. Merge into the existing `waf` service if using the HTTPS example. Replace `proxy_net` with the network name from `docker network ls`, then run `docker compose up -d`.

```yaml
services:
  waf:
    networks: [default, edge]
networks:
  edge:
    external: true
    name: proxy_net
```

If the app and central proxy use separate networks, add a second external network for the app and include it in the service’s network list. Only The WAF needs to join both.

### Verify either setup

With the sample policy enabled, test through the public hostname. Replace `app.example.com` with your domain and use a known working app path.

```sh
curl -i https://app.example.com/                        # your application's response
curl -i -H 'X-Waf-Test: block' https://app.example.com/ # 403 from The WAF
```

If both requests reach your app, check that the public route points to The WAF and that the sample header rule is active.

### Docker without Compose

Build once, then run with no mounted files. Replace the upstream with your application. Stop the Compose instance first if it uses the same port.

```sh
docker build -t thewaf:local .
docker run --rm --name thewaf -p 127.0.0.1:8080:8080 \
  -e UPSTREAM=host.docker.internal:3000 thewaf:local
```

For a read-only policy add `-v "$PWD/config:/etc/caddy/policy:ro"` before the image name. To enable persistent visual editing instead, use `-e WAF_UI_SECRET -p 127.0.0.1:9090:9090 -v "$PWD/config:/etc/caddy/policy"` with the secret exported in your shell. Make the directory writable by the runtime user (UID 65534 in the standalone image, or specify `--user`). Without a mount, edits survive a restart but disappear when the container is replaced.

## Traffic protection

Open [the editor](http://localhost:9090/) and select **Managed rules**. Choose a default action and optionally override each URI check with **Off**, **Monitor** or **Block**. A blocking signal takes precedence over a monitor signal. Global limits and repeat penalties are below the checks.

**Settings** controls trusted proxy CIDRs, JSON delivery and the block page. **Save settings** applies Managed rules and Settings together. Custom rules save separately. The debugger tests both drafts together without mutating live state.

![Protection settings with a scoped rate limit and request debugger](docs/screenshots/protection.png)

### Try a limit without affecting visitors

1. Set **Requests per minute** to `2`. Under **Rate limit**, add a condition for **URI path equals /login**. Add **AND Method equals POST**. You can also use named cookies, custom headers, OR and NOT, or switch to **Expression** for grouped conditions.
2. Enter `https://example.com/login` in **Request debugger**, select **POST** and open **Repeat requests**. Set **Requests** to `3` and **Seconds apart** to `0`. With the demo rules, the third request gets a simulated 429. Try GET to verify it stays outside the limit.
3. Each test starts with fresh counters. It sends nothing upstream or to the log collector. To preview exponential penalties, set graylisting to 2 strikes and blacklisting to 4, then repeat requests to the demo blocked path `/fobidden` at 30-second intervals.
4. Choose **Discard** to leave live traffic unchanged. **Save settings** validates again, applies immediately and resets live counters. A stale tab cannot overwrite another save. After an external file change, restart the container and reload the editor.

### Storage and precedence

Start with [.env.example](.env.example). Until the first protection save, the container reads the protection variables at startup. Saving creates `config/protection.json`, a complete snapshot that takes precedence over those variables on restart. The UI key and upstream still come from the environment. Blank block page options inherit container defaults. To return to environment settings, move the snapshot to a private backup outside the repository and recreate the container. Mount the policy directory read-write for durable changes.

Keep the snapshot private. A token entered in the UI is stored there in plaintext with file mode `0600` and is never returned by the editor API. An existing environment token stays in the environment and is only reused for its original collector URL. Changing the endpoint clears the old token unless you enter a replacement. The snapshot is excluded from Git and Docker builds.

**Check client identity first.** By default `ip.src`, rate limits, repeat-offender counters and logs use the direct peer. Behind a proxy or Docker NAT, multiple visitors may share that address. Confirm the logged IP with a sample blocked request before enabling limits. When a trusted proxy appends or replaces `X-Forwarded-For`, set `WAF_TRUSTED_PROXIES` to its exact comma-separated CIDRs (for example `192.0.2.10/32`). Keep the listener private. The WAF reads the chain from the right and stops at the first untrusted IP. Never trust a shared network containing untrusted clients. This setting does not change TLS detection or upstream forwarding.

### Standard URI checks

`WAF_STANDARD=monitor` logs suspicious requests and lets them continue. Use `off` to skip these checks or `block` to return 403 after reviewing normal traffic. Custom rules still block in monitor mode. Use an optional Wirefilter expression to limit inspection, for example to exclude documentation where users search for code.

```dotenv
WAF_STANDARD=monitor
WAF_STANDARD_RULE='not starts_with(http.request.uri.path, "/docs/")'
```

Checks look for parent-directory traversal, sensitive files, script markup, SQL UNION SELECT patterns and NUL bytes in the original path and query and up to three percent-decoded copies. The upstream URI is unchanged. Components over 32 KiB produce a monitor-only `inspection_limit` event. Request bodies are outside this coverage.

These are narrow signals related to the [OWASP Top 10](https://owasp.org/Top10/2025/). They cannot verify access control, application logic or software dependencies. This project does not ship the OWASP Core Rule Set. Review [false positives and tuning](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/) before enforcement.

### Rate limits and repeat offenders

All three thresholds default to zero (disabled). This example limits each client to 30 login submissions per minute. Leave `WAF_RATE_RULE` empty to count all requests.

```dotenv
WAF_RATE_PER_MINUTE=30
WAF_RATE_RULE='http.request.method eq "POST" and http.request.uri.path eq "/login"'
WAF_GRAY_AFTER=5
WAF_BLACK_AFTER=10
```

- Each client has a fixed 60-second window starting on its first counted request. Extra requests return **429** with `Retry-After`.
- Custom and standard blocks and rate denials each count as one strike. Monitor events and upstream responses add none. The rate scope only controls counting toward the minute limit.
- With the default durations, once the gray threshold is reached, subsequent requests across **all routes** receive **429** for 30 seconds. Each new strike after expiry doubles the duration up to one hour. Requests during a penalty never extend it.
- At the black threshold, subsequent requests receive **403** for one hour. When enabled, this threshold must exceed the gray threshold. Strikes reset after an hour without a new strike. In **Managed rules**, adjust the first graylist penalty, graylist maximum and blacklist duration from 1 to 3,600 seconds. Set both graylist durations equal for a fixed delay.
- Each process keeps up to 65,536 client entries in memory, evicting the least recently used first. Restarting clears state. Replicas have independent counters.

### JSON security events

The WAF writes one JSON object per monitored or denied request to stderr. Set `WAF_LOG_ENDPOINT=https://logs.example.org/events` to also POST each object as `application/json`. Set `WAF_LOG_TOKEN` for optional Bearer authentication. Use a separate collector outside the protected route and keep its token private.

```json
{"time":"2026-12-14T12:00:00Z","level":"INFO","msg":"waf.request","action":"block","client_ip":"192.0.2.5","method":"POST","reason":"rate_limit","status":429,"retry_after":45}
```

Events include the client IP and omit raw URLs, headers, cookies and bodies. Custom matches include a rule number. Remote delivery is best effort with a 512-event queue, a two-second timeout, no redirects and no retries. Failed or dropped deliveries are counted in `delivery_failures` on the next event. Pending deliveries can be lost on shutdown.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `UPSTREAM` | `127.0.0.1:9080` | Built-in demo origin |
| `BLOCK_PAGE` | `default` | Self-contained 403 page. Set `fobidden` for the test page |
| `BLOCK_TARGETS` | Empty | Comma-separated HTTPS iframe URLs for the test page |
| `BIND_ADDRESS` | `127.0.0.1` | Compose host interface |
| `PORT` | `8080` | Compose host port |
| `WAF_UI_SECRET` | Empty | Shared editor and REST API key |
| `UI_BIND_ADDRESS` | `127.0.0.1` | Compose editor interface |
| `UI_PORT` | `9090` | Compose editor port |
| `WAF_UID` | `1000` | Compose runtime user |

### Block pages

The default response is embedded in the binary and makes no external requests.

<img src="docs/screenshots/blocked.png" width="580" alt="The WAF default 403 Request blocked page">

#### Customize the response

Edit [the example settings](.env.example) in your local `.env`. These settings work with both page styles. Run `docker compose up -d` to apply them without rebuilding the image. The middleware renders the HTML once at startup and keeps the HTTP status at 403.

```dotenv
BLOCK_TITLE="Access restricted"
BLOCK_TAB_TITLE="403 · Example"
BLOCK_TEXT="If you need access, contact our support team."
BLOCK_LABEL="403 / ACCESS RESTRICTED"
BLOCK_BRAND="Example"
BLOCK_SHOW_LOGO=false
BLOCK_LINK_URL=https://example.org/help
BLOCK_LINK_TEXT="Get help"
BLOCK_BACKGROUND="#102923"
BLOCK_FOREGROUND="#f5f8f6"
BLOCK_ACCENT="#77f5bc"
```

`BLOCK_TITLE` changes the heading. `BLOCK_TAB_TITLE` overrides the browser tab title. `BLOCK_TEXT` is plain text and `BLOCK_LABEL` is the small line above the heading. Empty values use the page defaults. Leave `BLOCK_LINK_URL` blank to omit the help link. Use a full HTTPS URL and quote hex colors so the leading `#` survives parsing.

#### Configure the optional test page

Set `BLOCK_PAGE=fobidden` and leave `BLOCK_TARGETS` empty to reproduce this 20-tile example. Run `docker compose up -d` and open [the custom 403 page](http://localhost:8080/fobidden). The grid adapts to the available width.

![The custom 403 page showing 20 square tiles in five columns, each playing the MDN flower video](docs/screenshots/custom.png)

**Any HTTPS webpage can be a target.** Set these values in `.env` and run `docker compose up -d`. In `iframe` mode every URL becomes an iframe source, regardless of provider, path or extension. Browsers enforce the destination’s framing policy. The WAF never fetches or proxies these pages.

```dotenv
BLOCK_PAGE=fobidden
BLOCK_FRAME_MODE=iframe
BLOCK_TARGETS=https://example.org/,https://example.com/?page=2#details
BLOCK_TARGET_LABELS="Homepage,Details"
```

For a mix of websites and direct video files, use the default `auto` mode. Replace the previous example with the following settings.

```dotenv
BLOCK_PAGE=fobidden
BLOCK_FRAME_MODE=auto
BLOCK_TARGETS=https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.webm,https://example.org/,https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.webm
BLOCK_TARGET_LABELS="First clip,Homepage,Replay"
```

`BLOCK_TARGETS` accepts only absolute HTTPS URLs without credentials. Use complete URLs including the scheme. Each entry creates one iframe in order, including duplicates. The mixed example uses the same video twice and a website once. Encode literal commas as `%2C`. Blank settings default to 20 copies of the MDN sample video.

| Tile setting | Default | Effect |
| --- | --- | --- |
| `BLOCK_TARGET_LABELS` | Hostnames | Comma-separated captions in target order, e.g. `First clip,Help,Replay` for the three URLs above. Leave an individual caption empty to use its hostname. |
| `BLOCK_SHOW_LINKS` | `true` | Show a direct link below each iframe. |
| `BLOCK_TILE_WIDTH` | `210` | Preferred minimum tile width in pixels (120–1280). Tiles shrink on narrow screens. |
| `BLOCK_GAP` | `14` | Spacing between tiles in pixels (0–96). |
| `BLOCK_AUTOPLAY` | `true` | Request automatic playback and grant iframe autoplay permission. |
| `BLOCK_MUTED` | `true` | Start direct videos muted. Browsers may prevent unmuted autoplay. |
| `BLOCK_LOOP` | `true` | Replay direct videos when they finish. |
| `BLOCK_CONTROLS` | `true` | Display native playback controls for direct videos. |

By default, direct `.mp4`, `.webm`, `.m4v` and `.ogv` videos start muted and loop as their frames load. Each player has pause and audio controls. For hosted players, supply the provider’s HTTPS embed URL with its supported autoplay and mute options. The page grants iframe autoplay permission. The browser and provider decide whether playback starts.

Use trusted embed URLs only. Visitors’ browsers load frames directly as they approach the viewport. Keep direct links enabled because sites can disallow framing or require features the sandbox restricts. Use [localhost for the demo](http://localhost:8080/fobidden). Invalid entries stop startup. The list applies to every block when `BLOCK_PAGE=fobidden`. The default page loads no external resources.

## Rule examples

Edit [config/rules.txt](config/rules.txt). A plain expression on its own line remains a Block rule. Named rules and actions use one JSON object per line. Both formats can be mixed. Blank lines and lines beginning with `#` are ignored.

```json
{"Name":"Login requests","Expr":"http.request.uri.path eq \"/login\" and http.request.method eq \"POST\"","Action":"rate","Limit":5,"Period":60,"By":"ip","Exceed":"429","Duration":300,"Max":3600}
```


| Goal | Expression |
| --- | --- |
| Block a path and its descendants | `http.request.uri.path matches r"^/private(/.*)?$"` |
| Restrict a method on one route | `http.request.method eq "POST" and http.request.uri.path eq "/demo/private"` |
| Match a named cookie | `any(http.request.cookies["App.Mode"][*] eq "preview")` |
| Combine a custom header and negated cookie | `any(http.request.headers["x-plan"][*] eq "trial") and not any(http.request.cookies["theme"][*] eq "dark")` |
| Combine alternatives | `(http.request.method eq "PUT" or http.request.method eq "DELETE") and http.request.uri.path eq "/preview"` |
| Match any value of a repeated header | `any(http.request.headers["x-waf-test"][*] eq "block")` |
| Match an exact path on one host | `http.host eq "app.example.org" and http.request.uri.path eq "/preview"` |
| Match an example IP range | `ip.src in {192.0.2.0/24}` |

For the first example, test `/private`, `/private/report` and `/privateer`. Only the first two should be blocked. For IP rules, check which peer the proxy actually sees.

Compose mounts the policy directory read-write. For manual file edits, validate the new policy in a temporary container before replacing the running instance.

```sh
docker compose run --rm --no-deps waf validate --config /etc/caddy/Caddyfile &&
  docker compose up -d --force-recreate waf
```

Empty policies, unknown fields, unsupported functions and invalid regexes fail startup. The active process keeps its compiled policy until you apply the edited file or save in the editor. To replace the bundled [SVG logo](assets/logo.svg), edit the asset and rebuild.

## Compatibility

This implements a subset of the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/). Wirefilter parses and compiles comparisons, logical expressions, sets, CIDRs, wildcards and regexes at startup. The middleware passes only fields referenced by the policy in one call per request.

- Request fields include `http.host`, `http.user_agent`, `http.cookie`, `http.referer`, `ssl`, and `ip.src` (direct peer unless trusted proxies are configured).
- Under `http.request.` the fields are `method`, `scheme`, `version`, `full_uri`, `uri`, `uri.path`, `uri.query`, `uri.args`, `headers` and `cookies`. The URI, path and query also have `raw.` variants.
- Functions include ASCII `lower` and `upper`, byte `len`, `starts_with`, `ends_with`, `any` and `all`.
- Header keys are lowercase. Cookie names are case-sensitive and repeated values are preserved. In the debugger enter a `Cookie: App.Mode=preview` header. The builder supports AND, OR and NOT. Use Add group for grouped conditions and Expression mode for deeper nesting. Go handles Host separately. [Query values](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/http.request.uri.args/) stay encoded. Path matching decodes unreserved bytes, uppercases remaining escapes and cleans separators and dot segments. The proxy preserves the original upstream URI. Caddy parsing and [edge normalization](https://developers.cloudflare.com/rules/normalization/how-it-works/) can differ.
- Custom rules can inspect up to 128 KiB of a request body. Response conditions count completed upstream responses for rate limiting. Cloudflare scores, managed lists, managed rule packs and challenges are unavailable. [Filter reference and limits](docs/filters.md).

## Browser checks

After building `thewaf:local`, run `node tests/editor.cjs` with Playwright and its Chromium headless shell installed. The suite creates a disposable container on random loopback ports. It checks live edits, restart persistence, invalid input, draft simulation, phone and tablet editing, and select label fit at 17 viewport widths with 10,003 rules. It also tests protection validation, simulated penalties, live scoped limits, saved settings after restart and responsive protection layouts. It uses the bundled sample rules as its starting policy.

### REST contract checks

With the same image and browser dependencies, install `openapi-spec-validator==0.9.0` into a Python virtual environment and run `WAF_PYTHON=/path/to/venv/bin/python node tests/api.cjs`. This starts its own disposable container, exercises every operation, checks real upstream decisions and verifies response schemas against the embedded document. CI runs both suites.

## Measurement

Run the storefront checks with Docker and Node.js 24 or newer. The test starts an isolated app, plain Caddy and The WAF on ephemeral loopback ports. It installs six rules through the API and checks the app's request counter after each scenario, including blocked orders, checkout headers, login throttling and upstream errors.

```sh
docker build -t thewaf:local .
node tests/storefront.cjs
node tests/storefront.cjs --bench
node tests/storefront.cjs --soak
```

Both benchmark modes warm each path and rotate the order of three 5,000-request rounds with 12 concurrent clients. Latencies are in milliseconds. The soak mode extends the reload test from 3 to 30 batches, each with 2,000 catalog requests, 40 policy updates and 40 debugger calls. Watch resident memory (VmRSS in KiB), threads and file descriptors across batches and after idle. Short runs can reveal growth trends but cannot rule out slow leaks.

For in-process matching and debugger measurements, run the Go benchmarks in Docker. `BenchmarkFilters` isolates the extended fields. `BenchmarkResponseRate` measures decision and counter work with logging disabled. `TestDormantFilters` checks that disabled geo and body rules leave the request stream untouched and load no dataset.

```sh
docker build --target benchmark --no-cache-filter benchmark --progress=plain .
```

Standalone string equalities on fields such as host, method and URI path use per-field indexes. Indexed and other expressions run in policy order. Evaluation continues after non-terminal matches. The benchmark includes separate policies of 5,000 exact paths and 5,000 hostnames and runs the allowed path with a no-op next handler, a single regex and the demo policy. It excludes network and upstream time. Go allocation counts exclude Rust. The normal image build runs the Go integration tests against the linked engine and validates the Caddyfile.
