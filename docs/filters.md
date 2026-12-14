# Building request filters

Choose **Rules → Add rule** and a field. Numeric fields offer comparisons. For a network, choose **Client IP → is in set** and enter comma-separated IPs or CIDRs. Use **Invert match** for exclusions. **Transform value** changes the input before comparison. The preview shows the expression submitted to the compiler.

![JSON integer rule with a nested field and its expression](screenshots/json-filter.png)

## Recipes

| Match | Expression |
| --- | --- |
| Missing header | `not has_key(http.request.headers, "x-store")` |
| Cookie present, including an empty value | `has_key(http.request.cookies, "mode")` |
| Named query parameter | `any(http.request.uri.args["region"][*] eq "eu")` |
| Case-insensitive suffix | `ends_with(lower(http.request.uri.path), ".pdf")` |
| Raw extension | `raw.http.request.uri.path.extension eq "jpg"` |
| Language | `has_value(http.request.accepted_languages, "de")` |
| JSON integer | `lookup_json_integer(http.request.body.raw, "/order/quantity") gt 2` |
| Form value | `any(http.request.body.form["region"][*] eq "EU")` |
| Uploaded filename | `any(http.request.body.multipart.filenames[*] wildcard "*.jpg")` |
| Weekday business hours | `waf.utc.weekday in {1 2 3 4 5} and waf.utc.hour ge 9 and waf.utc.hour lt 17` |
| Known EU location | `waf.geo.found and ip.src.is_in_european_union` |
| Verified TLS client | `ssl and cf.tls_client_auth.cert_verified` |

The [OpenAPI document](../assets/openapi.json) includes a field and function inventory in `x-rule-language`. The editor supports one transform per value. Use Expression for nested calls. UTC weekdays run from 0 (Sunday) to 6. Date and time use `YYYY-MM-DD` and `HH:MM`. UTC schedules do not shift with local daylight saving time.

## Reusable lists

Open **Lists**, choose a type, give the list a lowercase name and enter one item per line. Save it, then use **is in list** on a compatible custom rule. Lists are stored as `#@list` JSON lines in the policy. Keep these lines when replacing the whole file. They share the rules revision, save atomically and reset per-rule counters. A referenced list cannot be deleted. Managed check scopes are stored separately and use inline sets.

Lists hold 1–10,000 unique values. IP entries accept canonical networks and individual addresses. Hostnames use ASCII labels, countries use two-letter codes, ASNs are positive decimal strings and text is case sensitive. Total expansion across references is capped at 4 MiB. The compiler expands lists at save time.

Using the [README shell helper](../README.md#create-read-update-and-delete) on a test instance:

```sh
waf_request -X POST "$api/lists" -d '{"Name":"office","Type":"ip","Values":["192.0.2.0/24"]}'
waf_request -X POST "$api/rules" -d '{"Name":"Office audit","Action":"log","Expr":"ip.src in $office"}'
```

## Local GeoIP and ASN data

Supply your own CSV in `config/geo.csv`. Compose mounts the directory into the container. Set `WAF_GEO_FILE=/etc/caddy/policy/geo.csv` in `.env` and recreate the container. The file must be readable by the container user. There is no network lookup or bundled production dataset.

Each row contains CIDR, country, continent, ASN, city, region and EU membership, with no header. These sample networks are for testing.

```csv
192.0.2.0/24,DE,EU,64501,Berlin,Berlin,true
2001:db8::/32,US,NA,64502,Albany,NY,false
```

The longest matching prefix wins. Unknown addresses have empty text, ASN 0 and false flags. Use `waf.geo.found` to distinguish unknowns. Active geo rules require a valid dataset. Replace the CSV atomically and reload the policy or restart. Behind a reverse proxy, configure trusted proxies before using the client IP.

## Data handling

- Only fields referenced by enabled rules are requested. Disabled rules still undergo syntax checks. The matching layer skips unused body inspection, geographic lookup and response recording.
- Body rules read a prefix of up to 128 KiB plus one byte to detect truncation. The original bytes are replayed to the upstream. With a known content length, size-only rules need no body reads. For unknown lengths the reported size is capped at 131,073 bytes. Use `http.request.body.truncated` for an explicit oversized-body policy. Compressed bodies are not decompressed. Forms and multipart uploads require complete bodies and valid content types. Body reads and malformed multipart parsing can return 400.
- JSON lookups accept a top-level key or JSON Pointer. Missing values and invalid JSON do not supply a matching scalar. Avoid relying on partial JSON. Select **Body and simulated response** in the debugger to test sample bodies and response metadata.
- `url_decode(value)` performs one percent-decoding pass. `url_decode(value, "r")` performs up to four. Plus signs are preserved. `substring` uses byte offsets and an optional exclusive end. `trim` removes ASCII whitespace, `decode_base64` uses standard Base64, `split` accepts a nonempty delimiter and up to 4,096 pieces. `concat` joins two values up to 1 MiB. `coalesce` supplies a fallback for a missing value. `cidr` and `cidr6` return network addresses. Header names are lowercased. Header iteration order is unspecified.
- TLS data describes the connection that reaches Caddy. The bundled HTTP listener does not see client certificates or TLS on a separate upstream-facing proxy. Use HTTPS termination in Caddy and configure client certificate verification for mTLS. The debugger does not perform a handshake. The `cf.tls_*` fields use local Go TLS names, certificate DNs, hex serials and SHA-256 fingerprints.

## Rate limits based on responses

Select **Rate limit → Count selected responses**. Enter comma-separated final status codes, a response header, or both. A blank header value checks presence. Otherwise the value must match exactly. If both filters are filled, both must match. Leave the entire section blank to count requests.

```json
{
  "Name": "Repeated failed sign-ins",
  "Action": "rate",
  "Expr": "http.request.uri.path eq \"/login\"",
  "By": "ip",
  "Limit": 3,
  "Period": 60,
  "Duration": 120,
  "Max": 600,
  "Exceed": "429",
  "ResponseCodes": "401,403"
}
```

After three matching upstream responses in a window, subsequent matching requests receive 429. In-flight requests can complete. The response body streams directly through. A rule or settings replacement discards pending observations from the previous revision. Test with `POST /api/v1/simulate` using `ResponseStatus`, `ResponseHeaders` and `Repeat`. Counters in a simulation are isolated.


## Local benchmark snapshot

Docker Desktop on ARM64, median of three one-second Go benchmark runs. Times cover the entire in-process match for each sample. The allocation counts cover Go only. Run the [measurement commands](../README.md#measurement) on your own hardware before sizing an instance.

| Case | ns/op | Go allocations/op |
| --- | ---: | ---: |
| Six-rule catalog request before these additions | 681 | 0 |
| Same catalog request after, no extended fields | 640 | 0 |
| Last of 5,000 indexed paths | 86 | 0 |
| TLS version | 104 | 1 |
| Named network list | 188 | 0 |
| Country, three synthetic network prefixes | 213 | 0 |
| Recursive percent decode | 307 | 0 |
| Schedule | 359 | 0 |
| Response rate decision and count, logging disabled | 364 | 4 |
| Header existence | 387 | 0 |
| MIME type and size | 484 | 1 |
| Small JSON integer lookup | 618 | 6 |

The separate storefront run used 12 concurrent keep-alive clients, 500 warmup requests and three rounds of 5,000 requests per route in rotating order. Median throughput was 17,522 requests/s through the six-rule WAF and 17,728 requests/s through plain Caddy. Median p95 latencies were 1.001 ms and 1.023 ms respectively. These short loopback runs show normal variation. They cannot establish a zero overhead guarantee. The benchmark excludes large GeoIP datasets and production network conditions.
