
<?php
/**
 * Advanced Secure PHP Proxy v2.0
 * Requirements: PHP 8.2+ and cURL extension
 */

declare(strict_types=1);

// ==========================================
// CONFIGURATION
// ==========================================

const MAX_REQUEST = 2 * 1024 * 1024;
const MAX_RESPONSE = 10 * 1024 * 1024;
const CONNECT_TIMEOUT = 8;
const REQUEST_TIMEOUT = 30;

// ==========================================
// ERROR HANDLER
// ==========================================

function fail(int $status, string $message): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');

    echo json_encode([
        'error' => $message
    ], JSON_UNESCAPED_SLASHES);

    exit;
}

// ==========================================
// SECURITY HEADERS
// ==========================================

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; sandbox");
header('Referrer-Policy: no-referrer');

// ==========================================
// CORS SUPPORT
// ==========================================

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowedOrigin = getenv('PROXY_CORS_ORIGIN') ?: '';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($allowedOrigin !== '' && $origin === $allowedOrigin) {
    header('Access-Control-Allow-Origin: ' . $allowedOrigin);
    header('Vary: Origin');

    header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS');

    header('Access-Control-Allow-Headers: Content-Type, Accept, X-Proxy-Key');

    header('Access-Control-Expose-Headers: X-Proxy-Duration-Ms, X-Upstream-Status');

    if (
        $method === 'OPTIONS' &&
        isset($_SERVER['HTTP_ACCESS_CONTROL_REQUEST_METHOD'])
    ) {
        http_response_code(204);
        exit;
    }
}

// ==========================================
// API KEY AUTHENTICATION
// ==========================================

$key = getenv('PROXY_API_KEY');

if (!$key) {
    fail(503, 'Proxy API key is not configured');
}

if (!hash_equals($key, $_SERVER['HTTP_X_PROXY_KEY'] ?? '')) {
    fail(401, 'Unauthorized');
}

// ==========================================
// HTTP METHOD VALIDATION
// ==========================================

$allowedMethods = [
    'GET',
    'POST',
    'PUT',
    'PATCH',
    'DELETE',
    'HEAD',
    'OPTIONS'
];

if (!in_array($method, $allowedMethods, true)) {
    header('Allow: ' . implode(', ', $allowedMethods));
    fail(405, 'Method not allowed');
}

// ==========================================
// URL VALIDATION
// ==========================================

$url = $_GET['url'] ?? '';

if (
    !is_string($url) ||
    strlen($url) > 8192 ||
    !filter_var($url, FILTER_VALIDATE_URL) ||
    preg_match('/[\\\\\x00-\x20\x7f]/', $url)
) {
    fail(400, 'Invalid URL');
}

$p = parse_url($url);

$scheme = strtolower($p['scheme'] ?? '');
$host = strtolower($p['host'] ?? '');
$port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);

if (
    !in_array($scheme, ['http', 'https'], true) ||
    isset($p['user']) ||
    isset($p['pass']) ||
    isset($p['fragment']) ||
    $port !== ($scheme === 'https' ? 443 : 80)
) {
    fail(400, 'Unsupported URL');
}

// Reject IP literals and ambiguous hostnames.

if (!preg_match(
    '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D',
    $host
)) {
    fail(400, 'Invalid hostname');
}

// ==========================================
// DOMAIN WHITELIST
// ==========================================

$allowedHosts = array_filter(
    array_map(
        'trim',
        explode(
            ',',
            strtolower(getenv('PROXY_ALLOWED_HOSTS') ?: '')
        )
    )
);

if ($allowedHosts && !in_array($host, $allowedHosts, true)) {
    fail(403, 'Destination not allowed');
}

// ==========================================
// SSRF AND DNS REBINDING PROTECTION
// ==========================================

$ips = gethostbynamel($host);

if (!$ips) {
    fail(502, 'DNS lookup failed');
}

foreach ($ips as $ip) {
    if (!filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE
    )) {
        fail(403, 'Non-public destination blocked');
    }
}

// ==========================================
// REQUEST BODY
// ==========================================

$body = file_get_contents(
    'php://input',
    false,
    null,
    0,
    MAX_REQUEST + 1
);

if ($body === false) {
    fail(400, 'Cannot read request');
}

if (strlen($body) > MAX_REQUEST) {
    fail(413, 'Request too large');
}

// ==========================================
// FORWARD SAFE REQUEST HEADERS
// ==========================================

$headers = [];

$forwardHeaders = [
    'CONTENT_TYPE' => 'Content-Type',
    'HTTP_ACCEPT' => 'Accept',
    'HTTP_ACCEPT_LANGUAGE' => 'Accept-Language'
];

foreach ($forwardHeaders as $server => $name) {
    $value = $_SERVER[$server] ?? '';

    if ($value !== '' && !preg_match('/[\r\n]/', $value)) {
        $headers[] = "$name: $value";
    }
}

// ==========================================
// INITIALIZE CURL
// ==========================================

$ch = curl_init($url);

$response = '';
$tooLarge = false;
$start = microtime(true);

curl_setopt_array($ch, [

    CURLOPT_CUSTOMREQUEST => $method,

    CURLOPT_NOBODY => $method === 'HEAD',

    CURLOPT_HTTPHEADER => $headers,

    // Prevent unsafe redirects.
    CURLOPT_FOLLOWLOCATION => false,

    // Only allow HTTP and HTTPS.
    CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,

    // Disable environment-configured upstream proxies.
    CURLOPT_PROXY => '',

    // Pin the validated IP address.
    CURLOPT_RESOLVE => [
        "$host:$port:" . $ips[0]
    ],

    CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,

    // Secure HTTPS verification.
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_SSL_VERIFYHOST => 2,

    // Connection settings.
    CURLOPT_CONNECTTIMEOUT => CONNECT_TIMEOUT,
    CURLOPT_TIMEOUT => REQUEST_TIMEOUT,

    CURLOPT_USERAGENT => 'SecurePHPProxy/2.0',

    // Automatic compression support.
    CURLOPT_ENCODING => '',

    // Enforce maximum response size.
    CURLOPT_WRITEFUNCTION => function (
        $ch,
        string $chunk
    ) use (&$response, &$tooLarge): int {

        if (strlen($response) + strlen($chunk) > MAX_RESPONSE) {
            $tooLarge = true;
            return 0;
        }

        $response .= $chunk;

        return strlen($chunk);
    },
]);

// Forward request body.

if (!in_array($method, ['GET', 'HEAD'], true)) {
    curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
}

// ==========================================
// EXECUTE REQUEST
// ==========================================

$ok = curl_exec($ch);

$status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
$type = (string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
$errno = curl_errno($ch);

curl_close($ch);

// ==========================================
// ERROR HANDLING
// ==========================================

if ($tooLarge) {
    fail(502, 'Upstream response exceeds size limit');
}

if ($ok === false || $status < 200) {
    fail(
        $errno === CURLE_OPERATION_TIMEDOUT ? 504 : 502,
        'Upstream request failed'
    );
}

if ($status >= 300 && $status < 400 && $status !== 304) {
    fail(502, 'Upstream redirect blocked');
}

// ==========================================
// DEBUG MODE
// ==========================================

if (getenv('PROXY_DEBUG') === '1') {

    $duration = (int) round(
        (microtime(true) - $start) * 1000
    );

    header('X-Proxy-Duration-Ms: ' . $duration);
    header('X-Upstream-Status: ' . $status);
}

// ==========================================
// RESPONSE CONTENT TYPE
// ==========================================

$mime = strtolower(trim(explode(';', $type)[0]));

if (
    $mime === 'application/json' ||
    preg_match('~^application/[a-z0-9.+-]+\+json$~D', $mime)
) {
    header('Content-Type: ' . $mime);

} elseif ($mime === 'text/plain') {

    header('Content-Type: text/plain; charset=utf-8');

} else {

    // Prevent upstream HTML or JavaScript from executing
    // under the proxy server's origin.

    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="response.bin"');
}

// ==========================================
// OUTPUT RESPONSE
// ==========================================

http_response_code($status);

if (
    $method !== 'HEAD' &&
    !in_array($status, [204, 304], true)
) {
    echo $response;
}
