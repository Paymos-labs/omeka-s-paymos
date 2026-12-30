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

namespace PaymosPayments\Controller;

use Laminas\EventManager\EventManagerInterface;
use Laminas\Http\PhpEnvironment\Request as PhpEnvironmentRequest;
use Laminas\Http\Response as HttpResponse;
use Laminas\Mvc\Controller\AbstractActionController;
use PaymosPayments\Paymos\FileDedupStore;
use PaymosPayments\Paymos\ProblemDetails;
use PaymosPayments\Paymos\WebhookVerifier;

/**
 * Stateless public Paymos webhook controller mounted at /paymos/webhook.
 *
 * Security & operational invariants:
 * - Strictly enforces POST (405 + Allow: POST), RFC 9112 framing (400/413),
 *   Content-Type: application/json (415), and <= 1 MiB bounded body reading BEFORE decoding.
 * - On live web requests (non-CLI PhpEnvironment\Request), collects raw headers directly via
 *   WebhookVerifier::collectRequestHeaders() so Nginx+PHP-FPM empty CGI hygiene and raw
 *   $_SERVER framing conflicts are never bypassed by Laminas header normalization.
 * - On synthetic/CLI Request objects, wraps header iteration in try/catch failing closed with
 *   RFC 9457 400 invalid_request_headers, and always promotes repeated security headers to lists.
 * - Verifies X-Webhook-Signature via constant-time HMAC-SHA256 with dual-secret rotation
 *   and fail-closed replay window before JSON decoding.
 * - Returns identical generic RFC 9457 401 responses on all signature/secret/window failures (zero oracle).
 * - Deduplicates event_id atomically via bounded FileDedupStore; releases dedup lock if any
 *   Laminas EventManager listener throws an exception so Paymos can retry cleanly.
 * - Never leaks raw exception messages, stack traces, or secrets in any HTTP response.
 */
class WebhookController extends AbstractActionController
{
    public const EVENT_WEBHOOK = 'paymos.webhook';
    public const EVENT_IDENTIFIER = 'PaymosPayments';

    private WebhookVerifier $verifier;
    private FileDedupStore $dedupStore;
    private string $apiKey;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock
     */
    public function __construct(
        WebhookVerifier $verifier,
        FileDedupStore $dedupStore,
        ?callable $clock = null,
        string $apiKey = ''
    ) {
        $this->verifier = $verifier;
        $this->dedupStore = $dedupStore;
        $this->clock = $clock ?? static fn(): int => time();
        $this->apiKey = trim($apiKey);
    }

    /**
     * Ensure shared event listeners attached to "PaymosPayments" or WebhookController::class both fire.
     */
    public function setEventManager(EventManagerInterface $events)
    {
        parent::setEventManager($events);
        $events->addIdentifiers([self::EVENT_IDENTIFIER, self::class]);

        return $this;
    }

    /**
     * Omeka S / Laminas MVC action mapped to /paymos/webhook.
     */
    public function receiveAction()
    {
        $request = $this->getRequest();
        $method = 'GET';
        if (is_object($request) && method_exists($request, 'getMethod')) {
            $method = (string) $request->getMethod();
        } elseif (isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])) {
            $method = $_SERVER['REQUEST_METHOD'];
        }

        // Fast-fail non-POST before inspecting headers or touching php://input.
        if (strtoupper(trim($method)) !== 'POST') {
            return $this->applyResultToResponse(
                $this->processRequest($method, '', [])
            );
        }

        try {
            $headers = $this->collectHeadersFromRequest($request);
        } catch (\Throwable) {
            $problem = ProblemDetails::create(
                400,
                'invalid_request_headers',
                'Malformed HTTP request headers.',
                'Bad Request'
            );

            return $this->applyResultToResponse($problem->toResponseArray());
        }

        // Pre-validate framing and Content-Type BEFORE reading php://input.
        $framingProblem = WebhookVerifier::validateRequestFraming($headers);
        if ($framingProblem !== null) {
            return $this->applyResultToResponse($framingProblem->toResponseArray());
        }

        if (!WebhookVerifier::hasValidJsonContentType($headers)) {
            $problem = ProblemDetails::create(
                415,
                'unsupported_media_type',
                'Webhook requests must use Content-Type: application/json.',
                'Unsupported Media Type'
            );

            return $this->applyResultToResponse($problem->toResponseArray());
        }

        $rawBody = $this->readRawBodyFromRequest($request);
        $result = $this->processRequest($method, $rawBody, $headers, ($this->clock)());

        return $this->applyResultToResponse($result);
    }

    /**
     * Deterministic, fail-closed webhook processor returning a structured HTTP response descriptor.
     *
     * @param array<string, string|list<string>> $headers
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public function processRequest(
        string $method,
        string $rawBody,
        array $headers,
        ?int $now = null
    ): array {
        if (strtoupper(trim($method)) !== 'POST') {
            $problem = ProblemDetails::create(
                405,
                'method_not_allowed',
                'Only POST requests are permitted for webhook deliveries.',
                'Method Not Allowed',
                ['Allow' => 'POST']
            );

            return self::stripPayload($problem->toResponseArray());
        }

        $framingProblem = WebhookVerifier::validateRequestFraming($headers);
        if ($framingProblem !== null) {
            return self::stripPayload($framingProblem->toResponseArray());
        }

        if (strlen($rawBody) > WebhookVerifier::MAX_BODY_BYTES) {
            $problem = ProblemDetails::create(
                413,
                'payload_too_large',
                'Webhook payload exceeds the 1 MiB limit.',
                'Payload Too Large'
            );

            return self::stripPayload($problem->toResponseArray());
        }

        if (!WebhookVerifier::hasValidJsonContentType($headers)) {
            $problem = ProblemDetails::create(
                415,
                'unsupported_media_type',
                'Webhook requests must use Content-Type: application/json.',
                'Unsupported Media Type'
            );

            return self::stripPayload($problem->toResponseArray());
        }

        $signatureHeader = WebhookVerifier::extractSignatureHeader($headers);
        if ($signatureHeader === null) {
            $problem = ProblemDetails::create(
                401,
                'invalid_signature',
                'Webhook signature verification failed.',
                'Unauthorized'
            );

            return self::stripPayload($problem->toResponseArray());
        }

        $effectiveNow = $now ?? ($this->clock)();

        try {
            $verified = $this->verifier->verifyAndDecodePayloadWithMatchedSecrets($rawBody, $signatureHeader, $effectiveNow);
            $event = $verified['event'];
            $this->verifier->assertEnvironmentParity($event, $verified['matched_secrets'], $this->apiKey);
        } catch (\Throwable $e) {
            if ($e->getCode() === 401) {
                $problem = ProblemDetails::create(
                    401,
                    'invalid_signature',
                    'Webhook signature verification failed.',
                    'Unauthorized'
                );
            } elseif ($e->getCode() === 403) {
                $problem = ProblemDetails::create(
                    403,
                    'environment_mismatch',
                    'Webhook payload environment does not match configured Paymos environment.',
                    'Forbidden'
                );
            } else {
                $problem = ProblemDetails::create(
                    400,
                    'invalid_payload',
                    'Webhook body must be a valid Paymos event JSON object.',
                    'Bad Request'
                );
            }

            return self::stripPayload($problem->toResponseArray());
        }

        $eventId = (string) $event['event_id'];
        $eventType = (string) $event['event_type'];

        try {
            $acquired = $this->dedupStore->acquire($eventId, $effectiveNow);
        } catch (\Throwable) {
            $this->logStaticError('Paymos Omeka S webhook deduplication store unavailable.');
            $problem = ProblemDetails::create(
                500,
                'webhook_processing_failed',
                'Unable to process webhook event.',
                'Internal Server Error'
            );

            return self::stripPayload($problem->toResponseArray());
        }

        if (!$acquired) {
            return self::jsonOkResponse([
                'received'   => true,
                'duplicate'  => true,
                'event_id'   => $eventId,
                'event_type' => $eventType,
            ]);
        }

        try {
            $events = $this->getEventManager();
            $events->addIdentifiers([self::EVENT_IDENTIFIER, self::class]);
            $eventParams = [
                'event'      => $event,
                'event_id'   => $eventId,
                'event_type' => $eventType,
            ];
            $events->trigger(self::EVENT_WEBHOOK, $this, $eventParams);
            $events->trigger(self::EVENT_WEBHOOK . '.' . $eventType, $this, $eventParams);
        } catch (\Throwable) {
            try {
                $this->dedupStore->release($eventId);
            } catch (\Throwable) {
                $this->logStaticError('Paymos Omeka S webhook deduplication release failed.');
            }
            $this->logStaticError('Paymos Omeka S webhook event listener threw an exception.');

            $problem = ProblemDetails::create(
                500,
                'webhook_processing_failed',
                'Unable to process webhook event.',
                'Internal Server Error'
            );

            return self::stripPayload($problem->toResponseArray());
        }

        return self::jsonOkResponse([
            'received'   => true,
            'duplicate'  => false,
            'event_id'   => $eventId,
            'event_type' => $eventType,
        ]);
    }

    /**
     * Collect incoming HTTP headers safely:
     * - Under non-CLI SAPIs with PhpEnvironment\Request, reads raw server/SAPI headers directly via
     *   WebhookVerifier::collectRequestHeaders() so Nginx+PHP-FPM empty CGI hygiene and raw framing
     *   conflicts (e.g. CONTENT_LENGTH vs HTTP_CONTENT_LENGTH, empty HTTP_TRANSFER_ENCODING) are preserved.
     * - Under synthetic/CLI Request objects, iterates $request->getHeaders() while ALWAYS promoting
     *   repeated same-source security headers to a list even when trimmed values match.
     *
     * @return array<string, string|list<string>>
     */
    protected function collectHeadersFromRequest(mixed $request): array
    {
        if (!$this->isCliSapi() && $request instanceof PhpEnvironmentRequest) {
            return $this->collectServerRequestHeaders();
        }

        if (!is_object($request) || !method_exists($request, 'getHeaders')) {
            return $this->collectServerRequestHeaders();
        }

        $headers = [];
        $lowerKeyMap = [];
        $securityHeaders = ['content-length', 'transfer-encoding', 'content-type', 'x-webhook-signature'];

        $headerContainer = $request->getHeaders();
        if (!is_iterable($headerContainer)) {
            return $headers;
        }

        foreach ($headerContainer as $headerObj) {
            if (!is_object($headerObj) || !method_exists($headerObj, 'getFieldName') || !method_exists($headerObj, 'getFieldValue')) {
                throw new \RuntimeException('Unsupported header object in request.');
            }
            $name = (string) $headerObj->getFieldName();
            $value = (string) $headerObj->getFieldValue();
            $lower = strtolower(trim($name));
            if ($lower === '') {
                continue;
            }

            if (!array_key_exists($lower, $lowerKeyMap)) {
                $headers[$name] = $value;
                $lowerKeyMap[$lower] = $name;
                continue;
            }

            if (!in_array($lower, $securityHeaders, true)) {
                continue;
            }

            // Always promote repeated same-source security headers to a list even if trimmed values match.
            $existingKey = $lowerKeyMap[$lower];
            $existingVal = $headers[$existingKey];
            if (is_array($existingVal)) {
                $existingVal[] = $value;
                $headers[$existingKey] = $existingVal;
            } else {
                $headers[$existingKey] = [$existingVal, $value];
            }
        }

        return $headers;
    }

    /**
     * Overridable SAPI check for deterministic testing of live PhpEnvironment\Request paths.
     */
    protected function isCliSapi(): bool
    {
        return \PHP_SAPI === 'cli';
    }

    /**
     * Overridable server header collection hook delegating to WebhookVerifier::collectRequestHeaders().
     *
     * @return array<string, string|list<string>>
     */
    protected function collectServerRequestHeaders(): array
    {
        return WebhookVerifier::collectRequestHeaders();
    }

    /**
     * Read the raw request body with a strict 1 MiB + 1 byte cap.
     */
    protected function readRawBodyFromRequest(mixed $request): string
    {
        if (is_object($request) && method_exists($request, 'getContent')) {
            if ($this->isCliSapi() || !($request instanceof PhpEnvironmentRequest)) {
                $content = $request->getContent();
                if (is_string($content)) {
                    return $content;
                }
            }
        }

        $stream = @fopen('php://input', 'rb');
        if ($stream === false) {
            return '';
        }

        try {
            return WebhookVerifier::readBoundedStream($stream, WebhookVerifier::MAX_BODY_BYTES);
        } finally {
            fclose($stream);
        }
    }

    /**
     * @param array{status:int, headers:array<string, string>, body:string} $result
     */
    private function applyResultToResponse(array $result): HttpResponse
    {
        $response = $this->getResponse();
        if (!$response instanceof HttpResponse) {
            $response = new HttpResponse();
        }

        $response->setStatusCode($result['status']);
        $headerCollection = $response->getHeaders();
        if (method_exists($headerCollection, 'clearHeaders')) {
            $headerCollection->clearHeaders();
        }
        foreach ($result['headers'] as $name => $value) {
            $headerCollection->addHeaderLine($name, $value);
        }
        $response->setContent($result['body']);

        return $response;
    }

    /**
     * @param array{status:int, headers:array<string, string>, body:string, payload?:array<string, mixed>} $response
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    private static function stripPayload(array $response): array
    {
        return [
            'status'  => $response['status'],
            'headers' => $response['headers'],
            'body'    => $response['body'],
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    private static function jsonOkResponse(array $payload): array
    {
        return [
            'status'  => 200,
            'headers' => [
                'Content-Type'           => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control'          => 'no-store',
            ],
            'body' => json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ];
    }

    private function logStaticError(string $message): void
    {
        if (!$this->isCliSapi()) {
            error_log($message);
        }
    }
}
