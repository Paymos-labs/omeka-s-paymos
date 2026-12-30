<?php

/**
 * Paymos Crypto Payments module for Omeka S 4.x.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace PaymosPayments\Paymos;

use InvalidArgumentException;
use RuntimeException;

/**
 * Strict, fail-closed verifier and HTTP framing guard for Paymos X-Webhook-Signature deliveries.
 *
 * Canonical header:
 *   X-Webhook-Signature: t={unix_seconds},v1={64-lower-hex}[,v1=...]
 *
 * Security invariants:
 * - Accepts ONLY the canonical X-Webhook-Signature header (never non-canonical aliases).
 * - Validates raw header byte length (<= 4096) and control chars BEFORE trimming.
 * - Rejects invalid UTF-8 raw bodies before hashing or JSON decoding.
 * - Evaluates EVERY (secret, v1) pair across primary and optional previous secret without early exit.
 * - Enforces now > 0, 0 < tolerance <= 86400, no leading zeros on t=, max 16 v1= signatures,
 *   max 1 MiB body, and constant-time hash_equals() comparison.
 * - Nginx + PHP-FPM safe header collection ignores synthetic empty CGI CONTENT_LENGTH / CONTENT_TYPE
 *   entries while validating real headers and flagging conflicting duplicates.
 */
final class WebhookVerifier
{
    public const SIGNATURE_HEADER = 'X-Webhook-Signature';
    public const DEFAULT_TOLERANCE_SECONDS = 300;
    public const MAX_TOLERANCE_SECONDS = 86400;
    public const MAX_HEADER_BYTES = 4096;
    public const MAX_BODY_BYTES = 1048576; // 1 MiB
    public const MAX_SIGNATURES = 16;
    public const MAX_JSON_DEPTH = 32;

    private string $primarySecret;
    private ?string $previousSecret;
    private int $toleranceSeconds;
    private string $apiKey;

    public function __construct(
        string $primarySecret = '',
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        string $apiKey = ''
    ) {
        $this->primarySecret = $primarySecret;
        $this->previousSecret = ($previousSecret !== null && $previousSecret !== '') ? $previousSecret : null;
        $this->toleranceSeconds = $toleranceSeconds;
        $this->apiKey = trim($apiKey);
    }

    public function getToleranceSeconds(): int
    {
        return $this->toleranceSeconds;
    }

    public function hasPrimarySecret(): bool
    {
        return $this->primarySecret !== '';
    }

    public function getApiKey(): string
    {
        return $this->apiKey;
    }

    /**
     * Infer expected is_test flag from a Paymos API key prefix (pk_live_/rk_live_ -> false, pk_test_/rk_test_ -> true).
     */
    public static function inferApiKeyIsTest(?string $apiKey): ?bool
    {
        if (!is_string($apiKey)) {
            return null;
        }
        $trimmed = trim($apiKey);
        if (str_starts_with($trimmed, 'pk_live_') || str_starts_with($trimmed, 'rk_live_')) {
            return false;
        }
        if (str_starts_with($trimmed, 'pk_test_') || str_starts_with($trimmed, 'rk_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Infer expected is_test flag from an explicit webhook signing secret prefix (whsec_live_ -> false, whsec_test_ -> true).
     */
    public static function inferWebhookSecretIsTest(?string $secret): ?bool
    {
        if (!is_string($secret)) {
            return null;
        }
        $trimmed = trim($secret);
        if (str_starts_with($trimmed, 'whsec_live_')) {
            return false;
        }
        if (str_starts_with($trimmed, 'whsec_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Verify a raw webhook payload using this instance's configured secrets and replay tolerance.
     */
    public function verifyPayload(string $rawBody, string $signatureHeader, ?int $now = null): bool
    {
        return self::verify(
            $rawBody,
            $signatureHeader,
            $this->primarySecret,
            $this->previousSecret,
            $this->toleranceSeconds,
            $now
        );
    }

    /**
     * Verify signature and decode the webhook event envelope using this instance's configuration.
     *
     * @param list<int> $allowedVersions
     * @return array<string, mixed>
     * @throws RuntimeException Code 401 on signature failure, 400 on envelope/JSON failure.
     */
    public function verifyAndDecodePayload(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        return self::verifyAndDecode(
            $rawBody,
            $signatureHeader,
            $this->primarySecret,
            $this->previousSecret,
            $this->toleranceSeconds,
            $now,
            $allowedVersions
        );
    }

    /**
     * Verify signature and decode the webhook event envelope, also returning matched signing secret(s)
     * so WebhookController can enforce environment parity before dedup acquisition and event dispatch.
     *
     * @param list<int> $allowedVersions
     * @return array{event:array<string, mixed>, matched_secrets:list<string>}
     * @throws RuntimeException Code 401 on signature failure, 400 on envelope/JSON failure.
     */
    public function verifyAndDecodePayloadWithMatchedSecrets(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        return self::verifyAndDecodeWithMatchedSecrets(
            $rawBody,
            $signatureHeader,
            $this->primarySecret,
            $this->previousSecret,
            $this->toleranceSeconds,
            $now,
            $allowedVersions
        );
    }

    /**
     * Enforce fail-closed environment parity across configured API key, matched webhook secret
     * prefix (whsec_live_ / whsec_test_), and strict boolean data.is_test.
     *
     * @param array<string, mixed> $event
     * @param list<string>         $matchedSecrets
     * @throws RuntimeException Code 403 on environment mismatch or conflicting credentials.
     */
    public function assertEnvironmentParity(
        array $event,
        array $matchedSecrets = [],
        ?string $apiKey = null
    ): void {
        /** @var list<bool> $expectations */
        $expectations = [];

        foreach ([$this->apiKey, $apiKey] as $candidateKey) {
            $inferred = self::inferApiKeyIsTest($candidateKey);
            if ($inferred !== null) {
                $expectations[] = $inferred;
            }
        }

        foreach ($matchedSecrets as $secret) {
            $inferred = self::inferWebhookSecretIsTest($secret);
            if ($inferred !== null) {
                $expectations[] = $inferred;
            }
        }

        if ($expectations === []) {
            return;
        }

        $expectedIsTest = $expectations[0];
        foreach ($expectations as $item) {
            if ($item !== $expectedIsTest) {
                throw new RuntimeException(
                    'Webhook environment does not match configured Paymos environment.',
                    403
                );
            }
        }

        $data = $event['data'] ?? null;
        if (
            !is_array($data)
            || !array_key_exists('is_test', $data)
            || !is_bool($data['is_test'])
            || $data['is_test'] !== $expectedIsTest
        ) {
            throw new RuntimeException(
                'Webhook payload environment does not match configured Paymos environment.',
                403
            );
        }
    }

    /**
     * Extract the single canonical X-Webhook-Signature header value from an HTTP header map.
     *
     * Validates raw byte length (<= 4096) and rejects control characters / invalid UTF-8
     * BEFORE trimming. Returns null when missing, empty, invalid, or duplicated.
     *
     * @param array<string, string|list<string>> $headers
     */
    public static function extractSignatureHeader(array $headers): ?string
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            $normalized = strtolower(trim((string) $name));
            if ($normalized !== 'x-webhook-signature' && $normalized !== 'http_x_webhook_signature') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    return null;
                }
                $first = reset($value);
                if (!is_string($first)) {
                    return null;
                }
                $matches[] = $first;
            } elseif (is_string($value)) {
                $matches[] = $value;
            } else {
                return null;
            }
        }

        if (count($matches) !== 1) {
            return null;
        }

        $raw = $matches[0];
        if (strlen($raw) > self::MAX_HEADER_BYTES || Security::hasUnsafeControlChars($raw)) {
            return null;
        }

        $header = trim($raw);

        return $header !== '' ? $header : null;
    }

    /**
     * Compute a canonical X-Webhook-Signature header value ("t={unix},v1={hex}").
     *
     * @throws InvalidArgumentException
     */
    public static function sign(string $rawBody, string $secret, int $timestamp): string
    {
        if (preg_match('//u', $rawBody) !== 1) {
            throw new InvalidArgumentException('Webhook body must be valid UTF-8.');
        }
        if (Security::hasUnsafeControlChars($secret) || preg_match('/\s/', $secret) === 1 || trim($secret) === '') {
            throw new InvalidArgumentException('Webhook secret must be a non-empty string without whitespace or control characters.');
        }
        if ($timestamp <= 0) {
            throw new InvalidArgumentException('Webhook timestamp must be a positive Unix epoch in seconds.');
        }

        $digest = hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);

        return 't=' . $timestamp . ',v1=' . $digest;
    }

    /**
     * Strictly parse an X-Webhook-Signature header:
     *   t={unix_no_leading_zeros},v1={64-lower-hex}[,v1=...]
     *
     * @return array{timestamp:int, signatures:list<string>}|null
     */
    public static function parseHeader(string $signatureHeader): ?array
    {
        if ($signatureHeader === '' || strlen($signatureHeader) > self::MAX_HEADER_BYTES) {
            return null;
        }
        if (Security::hasUnsafeControlChars($signatureHeader)) {
            return null;
        }

        $header = trim($signatureHeader);
        if ($header === '') {
            return null;
        }

        $timestamp = null;
        $signatures = [];
        $parts = explode(',', $header);

        foreach ($parts as $rawPart) {
            $part = trim($rawPart);
            if ($part === '' || !str_contains($part, '=')) {
                return null;
            }

            [$key, $value] = explode('=', $part, 2);
            if ($key === '' || $value === '' || preg_match('/\s/', $key) === 1 || preg_match('/\s/', $value) === 1) {
                return null;
            }

            if ($key === 't') {
                if ($timestamp !== null) {
                    return null;
                }
                if (preg_match('/\A[1-9][0-9]*\z/', $value) !== 1) {
                    return null;
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($parsedTs)) {
                    return null;
                }
                $timestamp = $parsedTs;
            } elseif ($key === 'v1') {
                if (preg_match('/\A[0-9a-f]{64}\z/', $value) !== 1) {
                    return null;
                }
                if (count($signatures) >= self::MAX_SIGNATURES) {
                    return null;
                }
                $signatures[] = $value;
            } elseif (preg_match('/\A[a-z][a-z0-9_]{0,15}\z/', $key) !== 1) {
                return null;
            }
        }

        if ($timestamp === null || $signatures === []) {
            return null;
        }

        return [
            'timestamp'  => $timestamp,
            'signatures' => $signatures,
        ];
    }

    /**
     * Verify a Paymos webhook signature strictly in constant time.
     *
     * Evaluates EVERY (secret, v1) combination across $secret and optional $previousSecret
     * without early exit.
     */
    public static function verify(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null
    ): bool {
        return self::verifyInternal(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $now
        ) !== null;
    }

    /**
     * @return list<string>|null Matched signing secret(s) on success, or null on verification failure.
     */
    private static function verifyInternal(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null
    ): ?array {
        if ($toleranceSeconds <= 0 || $toleranceSeconds > self::MAX_TOLERANCE_SECONDS) {
            return null;
        }

        $currentTime = $now ?? time();
        if ($currentTime <= 0) {
            return null;
        }

        if (strlen($rawBody) > self::MAX_BODY_BYTES || preg_match('//u', $rawBody) !== 1) {
            return null;
        }

        $parsed = self::parseHeader($signatureHeader);
        if ($parsed === null) {
            return null;
        }

        $secrets = self::collectActiveSecrets($secret, $previousSecret);
        $hasConfiguredSecrets = $secrets !== [];
        $evalSecrets = $hasConfiguredSecrets ? $secrets : [hash('sha256', 'paymos_omeka_s_constant_time_fallback')];

        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];
        $withinWindow = abs($currentTime - $timestamp) <= $toleranceSeconds;
        $signedPayload = $timestamp . '.' . $rawBody;

        $matched = 0;
        $matchedSecrets = [];
        foreach ($evalSecrets as $activeSecret) {
            $expected = hash_hmac('sha256', $signedPayload, $activeSecret);
            $secretMatched = false;
            foreach ($signatures as $candidate) {
                if (hash_equals($expected, $candidate)) {
                    $matched |= 1;
                    $secretMatched = true;
                }
            }
            if ($secretMatched && $hasConfiguredSecrets) {
                $matchedSecrets[] = $activeSecret;
            }
        }

        if (!$hasConfiguredSecrets || !$withinWindow || $matched !== 1) {
            return null;
        }

        return $matchedSecrets;
    }

    /**
     * Verify signature against exact raw UTF-8 bytes FIRST, then decode and validate
     * the canonical Paymos webhook event envelope.
     *
     * @param list<int> $allowedVersions
     * @return array<string, mixed>
     * @throws RuntimeException Code 401 on signature failure, 400 on envelope/JSON failure.
     */
    public static function verifyAndDecode(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        return self::verifyAndDecodeWithMatchedSecrets(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $now,
            $allowedVersions
        )['event'];
    }

    /**
     * Verify signature against exact raw UTF-8 bytes FIRST, then decode and validate
     * the canonical Paymos webhook event envelope, also returning matched signing secret(s).
     *
     * @param list<int> $allowedVersions
     * @return array{event:array<string, mixed>, matched_secrets:list<string>}
     * @throws RuntimeException Code 401 on signature failure, 400 on envelope/JSON failure.
     */
    public static function verifyAndDecodeWithMatchedSecrets(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $matchedSecrets = self::verifyInternal(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $now
        );
        if ($matchedSecrets === null) {
            throw new RuntimeException('Webhook signature verification failed.', 401);
        }

        if (trim($rawBody) === '') {
            throw new RuntimeException('Webhook body must be a non-empty JSON object.', 400);
        }

        try {
            $rawObject = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new RuntimeException('Webhook body is not valid JSON.', 400);
        }

        if (!$rawObject instanceof \stdClass || !is_array($decoded)) {
            throw new RuntimeException('Webhook payload must be a JSON object.', 400);
        }

        $eventId = isset($decoded['event_id']) && is_string($decoded['event_id'])
            ? trim($decoded['event_id'])
            : '';
        if ($eventId === '' || preg_match('/\A[A-Za-z0-9._:-]{1,128}\z/', $eventId) !== 1) {
            throw new RuntimeException('Webhook payload requires a valid string event_id.', 400);
        }

        $eventType = isset($decoded['event_type']) && is_string($decoded['event_type'])
            ? trim($decoded['event_type'])
            : '';
        if ($eventType === '' || preg_match('/\A[a-z0-9._-]{3,128}\z/', $eventType) !== 1) {
            throw new RuntimeException('Webhook payload requires a valid string event_type.', 400);
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || !in_array($version, $allowedVersions, true)) {
            throw new RuntimeException('Webhook payload schema version is missing or unsupported.', 400);
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt < 0) {
            throw new RuntimeException('Webhook payload requires a non-negative integer occurred_at.', 400);
        }

        if (!property_exists($rawObject, 'data') || !$rawObject->data instanceof \stdClass || !is_array($decoded['data'])) {
            throw new RuntimeException('Webhook payload requires an object data field.', 400);
        }

        return [
            'event'           => $decoded,
            'matched_secrets' => $matchedSecrets,
        ];
    }

    /**
     * Collect incoming HTTP request headers safely across Apache, Nginx+PHP-FPM, FastCGI, and CLI.
     *
     * Ignores synthetic empty CGI $_SERVER['CONTENT_LENGTH'] === '' and $_SERVER['CONTENT_TYPE'] === ''
     * entries populated by Nginx/FastCGI when no HTTP header was actually sent, while still
     * validating real headers and promoting conflicting security-sensitive duplicates to arrays.
     *
     * @param array<string, mixed>|null          $server
     * @param array<string, string>|null         $rawAllHeaders Optional pre-captured getallheaders() map for testing.
     * @param string|null                        $sapi          Optional PHP_SAPI override for testing.
     * @return array<string, string|list<string>>
     */
    public static function collectRequestHeaders(
        ?array $server = null,
        ?array $rawAllHeaders = null,
        ?string $sapi = null
    ): array {
        $serverMap = $server ?? $_SERVER;
        $effectiveSapi = $sapi ?? \PHP_SAPI;
        $headers = [];
        $lowerKeyMap = [];
        $securityHeaders = ['content-length', 'transfer-encoding', 'content-type', 'x-webhook-signature'];

        $recordHeader = static function (string $name, string $value) use (&$headers, &$lowerKeyMap, $securityHeaders): void {
            $lower = strtolower(trim($name));
            if ($lower === '') {
                return;
            }
            if (!array_key_exists($lower, $lowerKeyMap)) {
                $headers[$name] = $value;
                $lowerKeyMap[$lower] = $name;

                return;
            }
            if (!in_array($lower, $securityHeaders, true)) {
                return;
            }

            $existingKey = $lowerKeyMap[$lower];
            $existingVal = $headers[$existingKey];
            if (is_array($existingVal)) {
                if (!in_array(trim($value), array_map('trim', $existingVal), true)) {
                    $existingVal[] = $value;
                    $headers[$existingKey] = $existingVal;
                }
            } elseif (trim($existingVal) !== trim($value)) {
                $headers[$existingKey] = [$existingVal, $value];
            }
        };

        $isCgiSapi = in_array($effectiveSapi, ['fpm-fcgi', 'cgi-fcgi', 'cgi', 'litespeed'], true);
        $isSyntheticEmptyCgiCl = $isCgiSapi
            && array_key_exists('CONTENT_LENGTH', $serverMap)
            && $serverMap['CONTENT_LENGTH'] === ''
            && !array_key_exists('HTTP_CONTENT_LENGTH', $serverMap);
        $isSyntheticEmptyCgiCt = $isCgiSapi
            && array_key_exists('CONTENT_TYPE', $serverMap)
            && $serverMap['CONTENT_TYPE'] === ''
            && !array_key_exists('HTTP_CONTENT_TYPE', $serverMap);

        $all = $rawAllHeaders;
        if ($all === null && $server === null && function_exists('getallheaders')) {
            $fetched = getallheaders();
            $all = is_array($fetched) ? $fetched : null;
        }

        if (is_array($all)) {
            foreach ($all as $k => $v) {
                if (!is_string($k) || !is_string($v)) {
                    continue;
                }
                $lowerK = strtolower(trim($k));
                if ($v === '' && $lowerK === 'content-length' && $isSyntheticEmptyCgiCl) {
                    continue;
                }
                if ($v === '' && $lowerK === 'content-type' && $isSyntheticEmptyCgiCt) {
                    continue;
                }
                $recordHeader($k, $v);
            }
        }

        foreach ($serverMap as $key => $value) {
            if (!is_string($key) || !is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = str_replace('_', '-', strtolower(substr($key, 5)));
                $recordHeader($headerName, $value);
            } elseif ($key === 'CONTENT_TYPE' && $value !== '') {
                $recordHeader('content-type', $value);
            } elseif ($key === 'CONTENT_LENGTH' && $value !== '') {
                $recordHeader('content-length', $value);
            }
        }

        return $headers;
    }

    /**
     * Validate that Content-Type is strictly application/json (with optional charset=utf-8).
     *
     * @param array<string, mixed> $headers
     */
    public static function hasValidJsonContentType(array $headers): bool
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            if (strtolower(trim((string) $name)) !== 'content-type') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    return false;
                }
                $first = reset($value);
                if (!is_string($first)) {
                    return false;
                }
                $matches[] = $first;
            } elseif (is_string($value)) {
                $matches[] = $value;
            } else {
                return false;
            }
        }

        if (count($matches) !== 1) {
            return false;
        }

        $raw = $matches[0];
        if (Security::hasUnsafeControlChars($raw) || strlen($raw) > 256) {
            return false;
        }

        $parts = explode(';', trim($raw));
        $mediaType = strtolower(trim($parts[0]));
        if ($mediaType !== 'application/json') {
            return false;
        }

        $paramCount = count($parts);
        $seenCharset = false;
        for ($i = 1; $i < $paramCount; $i++) {
            $param = trim($parts[$i]);
            if ($param === '') {
                continue;
            }
            if (!str_contains($param, '=')) {
                return false;
            }
            [$pKey, $pVal] = explode('=', $param, 2);
            $pKey = strtolower(trim($pKey));
            $pVal = strtolower(trim($pVal));
            if (strlen($pVal) >= 2 && str_starts_with($pVal, '"') && str_ends_with($pVal, '"')) {
                $pVal = substr($pVal, 1, -1);
            }
            if ($pKey !== 'charset' || $seenCharset || $pVal !== 'utf-8') {
                return false;
            }
            $seenCharset = true;
        }

        return true;
    }

    /**
     * Validate RFC 9112 §6.3 HTTP message framing headers (Content-Length & Transfer-Encoding).
     *
     * @param array<string, mixed> $headers
     */
    public static function validateRequestFraming(array $headers): ?ProblemDetails
    {
        $contentLengthValues = [];
        $transferEncodingValues = [];

        foreach ($headers as $name => $value) {
            $lowerName = strtolower(trim((string) $name));
            if ($lowerName === 'content-length') {
                if (is_array($value)) {
                    if ($value === []) {
                        $contentLengthValues[] = '';
                    } else {
                        foreach ($value as $item) {
                            $contentLengthValues[] = $item;
                        }
                    }
                } else {
                    $contentLengthValues[] = $value;
                }
            } elseif ($lowerName === 'transfer-encoding') {
                if (is_array($value)) {
                    if ($value === []) {
                        $transferEncodingValues[] = '';
                    } else {
                        foreach ($value as $item) {
                            $transferEncodingValues[] = $item;
                        }
                    }
                } else {
                    $transferEncodingValues[] = $value;
                }
            }
        }

        $hasCl = $contentLengthValues !== [];
        $hasTe = $transferEncodingValues !== [];

        if ($hasCl && $hasTe) {
            return ProblemDetails::create(
                400,
                'invalid_request_headers',
                'Request must not include both Content-Length and Transfer-Encoding headers.',
                'Bad Request'
            );
        }

        if ($hasTe) {
            $allowedCodings = ['chunked', 'compress', 'deflate', 'gzip', 'x-gzip'];
            $codings = [];
            foreach ($transferEncodingValues as $rawTe) {
                if (!is_string($rawTe) || Security::hasUnsafeControlChars($rawTe)) {
                    return ProblemDetails::create(
                        400,
                        'invalid_request_headers',
                        'Invalid Transfer-Encoding header.',
                        'Bad Request'
                    );
                }
                $trimmedTe = trim($rawTe);
                if ($trimmedTe === '') {
                    return ProblemDetails::create(
                        400,
                        'invalid_request_headers',
                        'Invalid Transfer-Encoding header.',
                        'Bad Request'
                    );
                }
                foreach (explode(',', $trimmedTe) as $part) {
                    $coding = strtolower(trim($part));
                    if ($coding === '' || !in_array($coding, $allowedCodings, true)) {
                        return ProblemDetails::create(
                            400,
                            'invalid_request_headers',
                            'Unsupported or malformed Transfer-Encoding header.',
                            'Bad Request'
                        );
                    }
                    $codings[] = $coding;
                }
            }

            // RFC 9112 §6.3: chunked must appear exactly once and must be the final transfer-coding.
            if (
                $codings === []
                || end($codings) !== 'chunked'
                || count(array_keys($codings, 'chunked', true)) !== 1
            ) {
                return ProblemDetails::create(
                    400,
                    'invalid_request_headers',
                    'Transfer-Encoding must apply chunked exactly once as the final coding.',
                    'Bad Request'
                );
            }
        }

        if ($hasCl) {
            if (count($contentLengthValues) !== 1) {
                return ProblemDetails::create(
                    400,
                    'invalid_request_headers',
                    'Multiple Content-Length headers are not permitted.',
                    'Bad Request'
                );
            }

            $rawCl = $contentLengthValues[0];
            if (!is_string($rawCl) && !is_int($rawCl)) {
                return ProblemDetails::create(
                    400,
                    'invalid_request_headers',
                    'Malformed Content-Length header.',
                    'Bad Request'
                );
            }

            $rawStr = (string) $rawCl;
            if (Security::hasUnsafeControlChars($rawStr) || str_contains($rawStr, ',')) {
                return ProblemDetails::create(
                    400,
                    'invalid_request_headers',
                    'Malformed Content-Length header.',
                    'Bad Request'
                );
            }

            $trimmedCl = trim($rawStr);
            if (preg_match('/\A(?:0|[1-9][0-9]*)\z/', $trimmedCl) !== 1) {
                return ProblemDetails::create(
                    400,
                    'invalid_request_headers',
                    'Content-Length must be a canonical non-negative integer without leading zeros.',
                    'Bad Request'
                );
            }

            $parsedCl = filter_var($trimmedCl, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
            if (!is_int($parsedCl) || $parsedCl > self::MAX_BODY_BYTES) {
                return ProblemDetails::create(
                    413,
                    'payload_too_large',
                    'Webhook payload exceeds the 1 MiB limit.',
                    'Payload Too Large'
                );
            }
        }

        return null;
    }

    /**
     * Read from a PHP stream up to ($maxBytes + 1) bytes using bounded chunks.
     *
     * @param resource $stream
     */
    public static function readBoundedStream($stream, int $maxBytes = self::MAX_BODY_BYTES): string
    {
        if (!is_resource($stream)) {
            return '';
        }

        $limit = max(0, $maxBytes) + 1;
        $buffer = '';
        $received = 0;

        while (!feof($stream) && $received < $limit) {
            $chunkSize = min(8192, $limit - $received);
            $chunk = fread($stream, $chunkSize);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $buffer .= $chunk;
            $received += strlen($chunk);
        }

        return $buffer;
    }

    /**
     * @return list<string>
     */
    private static function collectActiveSecrets(string $secret, ?string $previousSecret): array
    {
        $result = [];
        foreach ([$secret, $previousSecret] as $candidate) {
            if (!is_string($candidate) || $candidate === '') {
                continue;
            }
            if (Security::hasUnsafeControlChars($candidate) || preg_match('/\s/', $candidate) === 1) {
                return [];
            }
            $result[] = $candidate;
        }

        return $result;
    }
}
