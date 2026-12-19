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
 * Bounded, concurrency-safe (flock) file-backed deduplication store for Paymos webhook event_id values.
 *
 * Security & operational invariants:
 * - Keys are SHA-256 hashes of event_id (never raw attacker-influenced paths or filenames).
 * - Default storage lives inside a per-install private 0700 directory (never a shared predictable file).
 * - Bounded by BOTH TTL (60..604800s, default 86400s) and max entries (10..100000, default 10000).
 * - Exclusive flock(LOCK_EX) guarantees atomic acquire() and release() across concurrent PHP workers.
 * - Clears stat cache, validates regular-file lstat() mode, and asserts fstat()/lstat() dev+ino match
 *   after flock(LOCK_EX) to defeat symlink TOCTOU races.
 * - Verifies ftruncate(), fwrite() byte count, and fflush() explicitly; skips disk rewrite on duplicate acquire().
 * - Releases the dedup lock via release() if a downstream EventManager listener throws an exception.
 */
final class FileDedupStore
{
    public const DEFAULT_TTL_SECONDS = 86400;
    public const MIN_TTL_SECONDS = 60;
    public const MAX_TTL_SECONDS = 604800; // 7 days
    public const DEFAULT_MAX_ENTRIES = 10000;
    public const MIN_MAX_ENTRIES = 10;
    public const MAX_MAX_ENTRIES = 100000;

    private string $filePath;
    private int $ttlSeconds;
    private int $maxEntries;

    public function __construct(
        ?string $filePath = null,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        int $maxEntries = self::DEFAULT_MAX_ENTRIES
    ) {
        $resolvedPath = ($filePath !== null && trim($filePath) !== '')
            ? trim($filePath)
            : self::defaultPrivateFilePath();

        if (str_contains($resolvedPath, "\0") || Security::hasUnsafeControlChars($resolvedPath)) {
            throw new InvalidArgumentException('Deduplication store path contains invalid characters.');
        }

        $this->filePath = $resolvedPath;
        $this->ttlSeconds = max(self::MIN_TTL_SECONDS, min(self::MAX_TTL_SECONDS, $ttlSeconds));
        $this->maxEntries = max(self::MIN_MAX_ENTRIES, min(self::MAX_MAX_ENTRIES, $maxEntries));
    }

    /**
     * Derive a deterministic per-install private directory under sys_get_temp_dir()
     * (never a shared predictable global filename).
     */
    public static function defaultPrivateDirectory(?string $installRoot = null): string
    {
        $root = $installRoot;
        if ($root === null || trim($root) === '') {
            $root = (defined('OMEKA_PATH') && is_string(OMEKA_PATH) && OMEKA_PATH !== '')
                ? OMEKA_PATH
                : dirname(__DIR__, 2);
        }

        return rtrim(sys_get_temp_dir(), '/\\')
            . DIRECTORY_SEPARATOR
            . 'paymos-omeka-s-'
            . substr(hash('sha256', $root), 0, 16);
    }

    /**
     * Ensure a per-install private directory exists with 0700 permissions, is a real non-symlink
     * directory, and is owned by the current effective UID when POSIX functions are available.
     *
     * @throws RuntimeException
     */
    public static function ensurePrivateDirectory(string $dir): string
    {
        if (str_contains($dir, "\0") || Security::hasUnsafeControlChars($dir)) {
            throw new InvalidArgumentException('Private deduplication directory path contains invalid characters.');
        }

        clearstatcache(true, $dir);
        $preStat = @lstat($dir);
        if ($preStat === false) {
            if (!@mkdir($dir, 0700, true)) {
                clearstatcache(true, $dir);
                $preStat = @lstat($dir);
                if ($preStat === false) {
                    throw new RuntimeException('Unable to create private deduplication store directory.');
                }
            } else {
                clearstatcache(true, $dir);
                $preStat = @lstat($dir);
            }
        }

        if (!is_array($preStat) || (($preStat['mode'] & 0170000) !== 0040000)) {
            throw new RuntimeException('Deduplication store directory must be a real directory, not a symbolic link.');
        }

        if (function_exists('posix_geteuid') && isset($preStat['uid']) && (int) $preStat['uid'] !== posix_geteuid()) {
            throw new RuntimeException('Private deduplication store directory is not owned by the current user.');
        }

        @chmod($dir, 0700);

        return $dir;
    }

    public static function defaultPrivateFilePath(?string $installRoot = null): string
    {
        return self::defaultPrivateDirectory($installRoot) . DIRECTORY_SEPARATOR . 'webhook-dedup.json';
    }

    public function getFilePath(): string
    {
        return $this->filePath;
    }

    public function getTtlSeconds(): int
    {
        return $this->ttlSeconds;
    }

    public function getMaxEntries(): int
    {
        return $this->maxEntries;
    }

    /**
     * Atomically claim $eventId if it has not been processed within the active TTL window.
     *
     * Returns true if newly claimed (caller should process the event), or false if duplicate.
     * Skips rewriting the backing file when the event is already active (unchanged duplicate).
     */
    public function acquire(string $eventId, ?int $now = null): bool
    {
        $key = self::hashEventId($eventId);
        $currentTime = $now ?? time();

        return $this->withLockedStore(function (array &$entries, bool &$dirty) use ($key, $currentTime): bool {
            if (isset($entries[$key]) && $entries[$key] > $currentTime) {
                $dirty = false;

                return false;
            }

            $this->pruneEntries($entries, $currentTime);
            $entries[$key] = $currentTime + $this->ttlSeconds;
            $this->enforceMaxEntries($entries);
            $dirty = true;

            return true;
        });
    }

    /**
     * Release a previously acquired $eventId (e.g. when a downstream listener throws an exception
     * so Paymos can retry webhook delivery cleanly).
     */
    public function release(string $eventId): void
    {
        $key = self::hashEventId($eventId);

        $this->withLockedStore(static function (array &$entries, bool &$dirty) use ($key): bool {
            if (array_key_exists($key, $entries)) {
                unset($entries[$key]);
                $dirty = true;
            } else {
                $dirty = false;
            }

            return true;
        });
    }

    /**
     * Check whether $eventId is currently recorded and unexpired.
     */
    public function has(string $eventId, ?int $now = null): bool
    {
        $key = self::hashEventId($eventId);
        $currentTime = $now ?? time();

        return $this->withLockedStore(function (array &$entries, bool &$dirty) use ($key, $currentTime): bool {
            $dirty = false;
            $this->pruneEntries($entries, $currentTime);

            return isset($entries[$key]) && $entries[$key] > $currentTime;
        }, false);
    }

    /**
     * Remove all stored deduplication entries.
     */
    public function clear(): void
    {
        $this->withLockedStore(static function (array &$entries, bool &$dirty): bool {
            $entries = [];
            $dirty = true;

            return true;
        });
    }

    /**
     * Count active (unexpired) entries in the store.
     */
    public function count(?int $now = null): int
    {
        $currentTime = $now ?? time();

        return $this->withLockedStore(function (array &$entries, bool &$dirty) use ($currentTime): int {
            $dirty = false;
            $this->pruneEntries($entries, $currentTime);

            return count($entries);
        }, false);
    }

    private static function hashEventId(string $eventId): string
    {
        $clean = trim($eventId);
        if ($clean === '' || Security::hasUnsafeControlChars($clean)) {
            throw new InvalidArgumentException('Webhook event_id must be a non-empty string without control characters.');
        }

        return hash('sha256', $clean);
    }

    /**
     * @template T
     * @param callable(array<string, int>&, bool&): T $operation
     * @return T
     */
    private function withLockedStore(callable $operation, bool $allowPersist = true): mixed
    {
        $dir = dirname($this->filePath);
        clearstatcache(true, $dir);
        $dirStat = @lstat($dir);
        if ($dirStat === false) {
            if (!@mkdir($dir, 0700, true)) {
                clearstatcache(true, $dir);
                $dirStat = @lstat($dir);
                if ($dirStat === false) {
                    throw new RuntimeException('Unable to create deduplication store directory.');
                }
            } else {
                clearstatcache(true, $dir);
                $dirStat = @lstat($dir);
            }
        }
        if (!is_array($dirStat) || (($dirStat['mode'] & 0170000) !== 0040000)) {
            throw new RuntimeException('Deduplication store parent path must be a real directory, not a symbolic link.');
        }

        clearstatcache(true, $this->filePath);
        $preStat = @lstat($this->filePath);
        if (is_array($preStat) && (($preStat['mode'] & 0170000) !== 0100000)) {
            throw new RuntimeException('Deduplication store path must be a regular file, not a symbolic link or special file.');
        }

        $handle = @fopen($this->filePath, 'c+b');
        if ($handle === false) {
            throw new RuntimeException('Unable to open deduplication store file.');
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new RuntimeException('Unable to acquire lock on deduplication store.');
            }

            // Re-stat AFTER flock(LOCK_EX) with cleared stat cache to defeat symlink/rename TOCTOU.
            clearstatcache(true, $this->filePath);
            $st = @lstat($this->filePath);
            $fst = fstat($handle);
            if (
                !is_array($st)
                || !is_array($fst)
                || (($st['mode'] & 0170000) !== 0100000)
                || (($fst['mode'] & 0170000) !== 0100000)
                || $fst['dev'] !== $st['dev']
                || $fst['ino'] !== $st['ino']
            ) {
                throw new RuntimeException('Deduplication store file failed regular-file/inode verification after lock.');
            }

            @chmod($this->filePath, 0600);
            if (rewind($handle) !== true) {
                throw new RuntimeException('Unable to rewind deduplication store file.');
            }
            $raw = stream_get_contents($handle);
            $entries = self::decodeEntries(is_string($raw) ? $raw : '');

            $dirty = false;
            $result = $operation($entries, $dirty);

            if ($allowPersist && $dirty) {
                $encoded = json_encode($entries, JSON_THROW_ON_ERROR);
                if (rewind($handle) !== true) {
                    throw new RuntimeException('Failed to rewind deduplication store before write.');
                }
                if (ftruncate($handle, 0) !== true) {
                    throw new RuntimeException('Failed to truncate deduplication store file.');
                }
                $expectedLen = strlen($encoded);
                $written = fwrite($handle, $encoded);
                if ($written !== $expectedLen) {
                    throw new RuntimeException('Failed to write complete deduplication store payload.');
                }
                if (fflush($handle) !== true) {
                    throw new RuntimeException('Failed to flush deduplication store file.');
                }
            }

            return $result;
        } finally {
            @flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /**
     * @return array<string, int>
     */
    private static function decodeEntries(string $raw): array
    {
        if (trim($raw) === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        $entries = [];
        foreach ($decoded as $k => $expiresAt) {
            if (is_string($k) && preg_match('/\A[0-9a-f]{64}\z/', $k) === 1 && is_int($expiresAt) && $expiresAt > 0) {
                $entries[$k] = $expiresAt;
            }
        }

        return $entries;
    }

    /**
     * @param array<string, int> $entries
     */
    private function pruneEntries(array &$entries, int $now): void
    {
        foreach ($entries as $key => $expiresAt) {
            if ($expiresAt <= $now) {
                unset($entries[$key]);
            }
        }
    }

    /**
     * @param array<string, int> $entries
     */
    private function enforceMaxEntries(array &$entries): void
    {
        $overflow = count($entries) - $this->maxEntries;
        if ($overflow <= 0) {
            return;
        }

        asort($entries, SORT_NUMERIC);
        $keysToEvict = array_slice(array_keys($entries), 0, $overflow);
        foreach ($keysToEvict as $key) {
            unset($entries[$key]);
        }
    }
}
