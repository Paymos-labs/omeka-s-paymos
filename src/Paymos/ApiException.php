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

use RuntimeException;
use Throwable;

/**
 * Exception carrying a sanitized RFC 9457 ProblemDetails object.
 */
final class ApiException extends RuntimeException
{
    private ProblemDetails $problemDetails;

    public function __construct(ProblemDetails $problemDetails, ?Throwable $previous = null)
    {
        $this->problemDetails = $problemDetails;
        parent::__construct($problemDetails->getDetail(), $problemDetails->getStatus(), $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->problemDetails->getStatus();
    }

    public function getErrorCode(): string
    {
        return $this->problemDetails->getCode();
    }

    public function getProblemDetails(): ProblemDetails
    {
        return $this->problemDetails;
    }

    /**
     * @return array<string, mixed>
     */
    public function getProblem(): array
    {
        return $this->problemDetails->toArray();
    }
}
