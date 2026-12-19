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

/**
 * RFC 9457 Problem Details envelope and HTTP response builder.
 *
 * Security invariants:
 * - Always emits Content-Type: application/problem+json; charset=utf-8
 * - Always emits X-Content-Type-Options: nosniff and Cache-Control: no-store
 * - Never surfaces raw exception messages, stack traces, or secret values
 */
final class ProblemDetails
{
    public const CONTENT_TYPE = 'application/problem+json; charset=utf-8';
    public const MAX_UPSTREAM_BYTES = 4194304;
    public const MAX_JSON_DEPTH = 32;

    private string $type;
    private string $title;
    private int $status;
    private string $detail;
    private string $code;
    private ?string $field;

    /** @var list<array{code:string, field:?string, message:string}> */
    private array $errors;

    /** @var array<string, string> */
    private array $extraHeaders;

    /**
     * @param list<array{code:string, field:?string, message:string}> $errors
     * @param array<string, string>                                   $extraHeaders
     */
    public function __construct(
        int $status,
        string $code,
        string $detail,
        ?string $title = null,
        ?string $type = null,
        ?string $field = null,
        array $errors = [],
        array $extraHeaders = []
    ) {
        $this->status = ($status >= 400 && $status <= 599) ? $status : 500;
        $this->code = Security::sanitizeProblemCode($code);
        $this->type = ($type !== null && trim($type) !== '' && !Security::hasUnsafeControlChars($type))
            ? Security::safeSubstr(trim($type), 256)
            : (Catalog::PROBLEM_TYPE_BASE . $this->code);
        $this->title = ($title !== null && trim($title) !== '')
            ? Security::redactSecrets(Security::safeSubstr(trim($title), 120))
            : Security::defaultStatusTitle($this->status);
        $this->detail = Security::redactSecrets(Security::safeSubstr(trim($detail), 500));
        $this->field = ($field !== null && trim($field) !== '')
            ? Security::redactSecrets(Security::safeSubstr(trim($field), 128))
            : null;
        $this->errors = $errors;
        $this->extraHeaders = $extraHeaders;
    }

    /**
     * Construct a caller-safe RFC 9457 Problem Details envelope with canonical Paymos error URL.
     *
     * @param array<string, string> $extraHeaders
     */
    public static function create(
        int $status,
        string $code,
        string $detail,
        ?string $title = null,
        array $extraHeaders = []
    ): self {
        return new self($status, $code, $detail, $title, null, null, [], $extraHeaders);
    }

    /**
     * Parse and sanitize an upstream Paymos API RFC 9457 Problem Details body (flat or multi-error).
     *
     * @param list<string> $explicitSecrets
     */
    public static function fromUpstream(int $status, string $rawBody, array $explicitSecrets = []): self
    {
        $resolvedStatus = ($status >= 400 && $status <= 599) ? $status : 502;
        $code = self::defaultErrorCodeForStatus($resolvedStatus);
        $title = Security::defaultStatusTitle($resolvedStatus);
        $detail = 'Upstream Paymos API request failed.';
        $field = null;
        $errors = [];

        if ($rawBody !== '' && strlen($rawBody) <= self::MAX_UPSTREAM_BYTES) {
            try {
                $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $decoded = null;
            }

            if (is_array($decoded) && !array_is_list($decoded)) {
                if (isset($decoded['code']) && is_string($decoded['code']) && trim($decoded['code']) !== '') {
                    $code = Security::sanitizeProblemCode(Security::redactSecrets($decoded['code'], $explicitSecrets));
                }
                if (isset($decoded['title']) && is_string($decoded['title']) && trim($decoded['title']) !== '') {
                    $title = Security::redactSecrets(Security::safeSubstr(trim($decoded['title']), 120), $explicitSecrets);
                }
                if (isset($decoded['detail']) && is_string($decoded['detail']) && trim($decoded['detail']) !== '') {
                    $detail = Security::redactSecrets(Security::safeSubstr(trim($decoded['detail']), 500), $explicitSecrets);
                }
                if (isset($decoded['field']) && is_string($decoded['field']) && trim($decoded['field']) !== '') {
                    $field = Security::redactSecrets(Security::safeSubstr(trim($decoded['field']), 128), $explicitSecrets);
                }
                if (isset($decoded['errors']) && is_array($decoded['errors'])) {
                    foreach (array_slice($decoded['errors'], 0, 50) as $item) {
                        if (!is_array($item)) {
                            continue;
                        }
                        $itemCode = isset($item['code']) && is_string($item['code'])
                            ? Security::sanitizeProblemCode(Security::redactSecrets($item['code'], $explicitSecrets))
                            : 'validation_error';
                        $itemField = isset($item['field']) && is_string($item['field']) && trim($item['field']) !== ''
                            ? Security::redactSecrets(Security::safeSubstr(trim($item['field']), 128), $explicitSecrets)
                            : null;
                        $itemMsg = isset($item['message']) && is_string($item['message']) && trim($item['message']) !== ''
                            ? Security::redactSecrets(Security::safeSubstr(trim($item['message']), 300), $explicitSecrets)
                            : 'Invalid field value.';
                        $errors[] = [
                            'code'    => $itemCode,
                            'field'   => $itemField,
                            'message' => $itemMsg,
                        ];
                    }
                }
            }
        }

        return new self(
            $resolvedStatus,
            $code,
            $detail,
            $title,
            Catalog::PROBLEM_TYPE_BASE . Security::sanitizeProblemCode($code),
            $field,
            $errors
        );
    }

    public static function defaultErrorCodeForStatus(int $status): string
    {
        return match ($status) {
            400     => 'validation',
            401     => 'authentication',
            403     => 'permission',
            404     => 'not_found',
            409     => 'conflict',
            410     => 'gone',
            413     => 'payload_too_large',
            415     => 'unsupported_media_type',
            429     => 'rate_limit',
            500     => 'server',
            503     => 'unavailable',
            default => $status >= 500 ? 'upstream_error' : 'bad_request',
        };
    }

    public function getType(): string
    {
        return $this->type;
    }

    public function getTitle(): string
    {
        return $this->title;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    public function getDetail(): string
    {
        return $this->detail;
    }

    public function getCode(): string
    {
        return $this->code;
    }

    public function getField(): ?string
    {
        return $this->field;
    }

    /**
     * @return list<array{code:string, field:?string, message:string}>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $payload = [
            'type'   => $this->type,
            'title'  => $this->title,
            'status' => $this->status,
            'detail' => $this->detail,
            'code'   => $this->code,
        ];

        if ($this->field !== null) {
            $payload['field'] = $this->field;
        }
        if ($this->errors !== []) {
            $payload['errors'] = $this->errors;
        }

        return $payload;
    }

    /**
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        $headers = [
            'Content-Type'           => self::CONTENT_TYPE,
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control'          => 'no-store',
        ];

        $protected = ['content-type', 'x-content-type-options', 'cache-control'];
        foreach ($this->extraHeaders as $name => $value) {
            $cleanName = trim((string) $name);
            $cleanValue = trim((string) $value);
            if (
                $cleanName === ''
                || Security::hasUnsafeControlChars($cleanName)
                || Security::hasUnsafeControlChars($cleanValue)
                || in_array(strtolower($cleanName), $protected, true)
            ) {
                continue;
            }
            $headers[$cleanName] = $cleanValue;
        }

        return $headers;
    }

    public function toJson(): string
    {
        return json_encode(
            $this->toArray(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
    }

    /**
     * @return array{status:int, headers:array<string, string>, body:string, payload:array<string, mixed>}
     */
    public function toResponseArray(): array
    {
        return [
            'status'  => $this->status,
            'headers' => $this->getHeaders(),
            'body'    => $this->toJson(),
            'payload' => $this->toArray(),
        ];
    }
}
