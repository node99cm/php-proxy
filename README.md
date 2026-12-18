# Secure PHP Proxy

![PHP](https://img.shields.io/badge/PHP-8.2%2B-777BB4?logo=php&logoColor=white)
![Version](https://img.shields.io/badge/version-2.0-blue)
![Dependencies](https://img.shields.io/badge/dependencies-cURL-green)

A lightweight, single-file HTTP API proxy written in PHP. Forward requests to public HTTP and HTTPS endpoints with API key authentication, destination validation, configurable CORS and bounded request and response sizes. No Composer packages or database required.

## Features

- GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS support.
- JSON, XML and other raw request bodies.
- API key authentication using constant-time comparison.
- SSRF mitigation through public IPv4 validation and DNS pinning.
- Optional exact-host allowlist and configurable CORS origin.
- HTTPS certificate and hostname verification.
- Automatic response decompression and size limits.
- JSON proxy errors and optional diagnostic headers.
- Upstream redirects blocked and active content returned as an attachment.

## Requirements

- PHP 8.2 or newer.
- PHP cURL extension and a working CA certificate store.
- DNS resolution and outbound HTTP/HTTPS connectivity.

## Quick start

Place `proxy.php` in your project directory. From that directory, run the following in a Bash-compatible shell:

```bash
export PROXY_API_KEY="$(php -r 'echo bin2hex(random_bytes(32));')"
export PROXY_ALLOWED_HOSTS="example.com,httpbin.org"
php -S 127.0.0.1:8000
```

The PHP built-in server is for local development only. In another terminal, set `PROXY_API_KEY` to the same generated value and run:

```bash
curl --get 'http://127.0.0.1:8000/proxy.php' \
  --data-urlencode 'url=https://example.com' \
  -H "X-Proxy-Key: $PROXY_API_KEY" \
  -o response.html
```

For production, deploy behind an HTTPS-enabled web server and configure the environment variables in the PHP runtime (for example, PHP-FPM). A `.env` file is not automatically loaded by this script.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `PROXY_API_KEY` | Required | Secret supplied in the `X-Proxy-Key` header. |
| `PROXY_ALLOWED_HOSTS` | Empty | Comma-separated exact hostnames. Empty permits validated public destinations. |
| `PROXY_CORS_ORIGIN` | Empty | One exact allowed browser origin; empty disables CORS. |
| `PROXY_DEBUG` | Disabled | Set to `1` to expose timing and upstream status headers. |

The following limits can be changed in the PHP source:

| Constant | Default |
| --- | --- |
| `MAX_REQUEST` | 2 MiB |
| `MAX_RESPONSE` | 10 MiB |
| `CONNECT_TIMEOUT` | 8 seconds |
| `REQUEST_TIMEOUT` | 30 seconds |

## Usage examples

### GET JSON

```bash
curl --get 'http://127.0.0.1:8000/proxy.php' \
  --data-urlencode 'url=https://httpbin.org/get?name=example&format=json' \
  -H "X-Proxy-Key: $PROXY_API_KEY" \
  -H 'Accept: application/json'
```

### POST JSON

```bash
curl -X POST 'http://127.0.0.1:8000/proxy.php?url=https%3A%2F%2Fhttpbin.org%2Fpost' \
  -H "X-Proxy-Key: $PROXY_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"message":"Hello World"}'
```

### JavaScript (server-side Node.js 18+)

```javascript
const endpoint = new URL('http://127.0.0.1:8000/proxy.php');
endpoint.searchParams.set('url', 'https://httpbin.org/get');
const response = await fetch(endpoint, {
  headers: { 'X-Proxy-Key': process.env.PROXY_API_KEY }
});
if (!response.ok) throw new Error(`HTTP ${response.status}`);
console.log(await response.json());
```

Do not embed your proxy secret in public frontend JavaScript.

## API behavior

The `url` query parameter specifies the destination. URL-encode it, especially when the destination contains its own query parameters. The incoming HTTP method is forwarded; request bodies are forwarded except for GET and HEAD. Only `Content-Type`, `Accept` and `Accept-Language` are forwarded from the client. Cookies, authorization headers and the proxy API key are not forwarded.

Upstream status codes are preserved except for blocked redirects and proxy failures. JSON and plain text are returned directly; other media types are returned as `application/octet-stream` with an attachment disposition. HEAD, 204 and 304 responses have no output body.

### Error responses

Proxy-generated errors use JSON, for example:

```json
{"error":"Unauthorized"}
```

| Status | Meaning |
| --- | --- |
| 400 | Invalid URL or unreadable request |
| 401 | Missing or incorrect API key |
| 403 | Disallowed host or non-public IP |
| 405 | Unsupported HTTP method |
| 413 | Request body too large |
| 502 | DNS failure, blocked redirect, oversized response or upstream failure |
| 503 | API key not configured |
| 504 | Upstream request timed out |

With debug mode enabled, successful upstream exchanges include `X-Proxy-Duration-Ms` and `X-Upstream-Status` headers. Timing covers the cURL exchange, not the preceding DNS lookup.

## Security and limitations

- Prefer a narrow destination allowlist and HTTPS-only destinations. Plain HTTP upstream traffic is not encrypted.
- Only public IPv4 destinations and standard HTTP/HTTPS ports are supported; IP literals and automatic redirects are rejected.
- Add network-level egress restrictions, server-side rate limiting, concurrency limits and monitoring. Application-level validation alone is not a complete security boundary.
- Store secrets outside source control, rotate them as needed and use HTTPS for remote clients.
- CORS is not authentication; it only controls browser access to responses.
- Responses are buffered in memory, not streamed. DNS lookup time is not covered by the cURL timeout.
- This is an API proxy, not a full website browsing proxy. It does not rewrite links, render HTML, forward arbitrary headers or maintain upstream sessions.

## Testing

Check PHP syntax with:

```bash
php -l proxy.php
```

Before deployment, verify authenticated requests, missing and invalid keys, disallowed destinations, private IP resolution, redirects, TLS failures, size limits and CORS behavior in your own environment. Live integration testing and an independent security audit have not been completed.

## Project structure

```text
.
├── proxy.php
└── README.md
```

## Contributing

Issues and pull requests are welcome. Include reproduction steps and avoid posting secrets. Report security vulnerabilities privately to the repository maintainer where possible.

## License

No license has been specified yet. The repository owner should choose a license and add a `LICENSE` file before distributing the project as open source.
