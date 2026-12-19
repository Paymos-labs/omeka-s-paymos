<?php

/**
 * Deterministic Omeka S release ZIP builder for PaymosPayments.
 *
 * Produces dist/PaymosPayments-{version}.zip with a single top-level PaymosPayments/
 * directory containing PaymosPayments/config/module.ini and PaymosPayments/Module.php,
 * excluding tests/, scripts/, dist/, .github/, and .git/.
 *
 * Uses ext-zip (ZipArchive) when available and falls back to a standard PKZIP 2.0
 * writer/reader built on core PHP crc32() + gzdeflate()/gzinflate() so the script
 * runs zero-dependency on every PHP 8.1-8.4 environment.
 *
 * Usage: php scripts/build_release_zip.php
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

$rootDir = realpath(dirname(__DIR__));
if ($rootDir === false) {
    fwrite(STDERR, "Failed to resolve module root directory.\n");
    exit(1);
}

$moduleIniPath = $rootDir . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'module.ini';
if (!is_file($moduleIniPath)) {
    fwrite(STDERR, "Missing config/module.ini.\n");
    exit(1);
}

$parsedIni = parse_ini_file($moduleIniPath, true, INI_SCANNER_TYPED);
if (!is_array($parsedIni) || !isset($parsedIni['info']) || !is_array($parsedIni['info'])) {
    fwrite(STDERR, "Invalid config/module.ini: missing [info] section.\n");
    exit(1);
}

$info = $parsedIni['info'];
$requiredIniKeys = [
    'name',
    'version',
    'author',
    'author_link',
    'module_link',
    'support_link',
    'configurable',
    'description',
    'omeka_version_constraint',
    'license',
];
foreach ($requiredIniKeys as $key) {
    if (!array_key_exists($key, $info) || $info[$key] === '' || $info[$key] === null) {
        fwrite(STDERR, "config/module.ini is missing required [info] key: {$key}\n");
        exit(1);
    }
}

$version = (string) $info['version'];
if (preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\z/', $version) !== 1) {
    fwrite(STDERR, "Invalid SemVer version in config/module.ini: {$version}\n");
    exit(1);
}

$moduleDirName = 'PaymosPayments';
$distDir = $rootDir . DIRECTORY_SEPARATOR . 'dist';
if (!is_dir($distDir) && !mkdir($distDir, 0755, true) && !is_dir($distDir)) {
    fwrite(STDERR, "Failed to create dist/ directory.\n");
    exit(1);
}

$zipPath = $distDir . DIRECTORY_SEPARATOR . $moduleDirName . '-' . $version . '.zip';
if (is_file($zipPath) && !unlink($zipPath)) {
    fwrite(STDERR, "Failed to overwrite existing archive: {$zipPath}\n");
    exit(1);
}

$includedRootFiles = [
    'Module.php',
    'composer.json',
    'LICENSE',
    'README.md',
    'SECURITY.md',
    'CHANGELOG.md',
];

$includedDirs = [
    'asset',
    'config',
    'src',
    'view',
];

/** @var list<string> $relativeFiles */
$relativeFiles = [];
foreach ($includedRootFiles as $file) {
    $full = $rootDir . DIRECTORY_SEPARATOR . $file;
    if (!is_file($full)) {
        fwrite(STDERR, "Missing required runtime file: {$file}\n");
        exit(1);
    }
    $relativeFiles[] = $file;
}

foreach ($includedDirs as $dir) {
    $dirFull = $rootDir . DIRECTORY_SEPARATOR . $dir;
    if (!is_dir($dirFull)) {
        fwrite(STDERR, "Missing required runtime directory: {$dir}\n");
        exit(1);
    }
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dirFull, FilesystemIterator::SKIP_DOTS)
    );
    /** @var SplFileInfo $item */
    foreach ($iterator as $item) {
        if (!$item->isFile()) {
            continue;
        }
        $name = $item->getFilename();
        if (str_starts_with($name, '.')) {
            continue;
        }
        $rel = str_replace('\\', '/', substr($item->getPathname(), strlen($rootDir) + 1));
        $relativeFiles[] = $rel;
    }
}

sort($relativeFiles, SORT_STRING);

/** @var array<string, string> $entries */
$entries = [];
foreach ($relativeFiles as $relPath) {
    $absPath = $rootDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relPath);
    $contents = file_get_contents($absPath);
    if (!is_string($contents)) {
        fwrite(STDERR, "Failed to read file: {$relPath}\n");
        exit(1);
    }
    $entries[$moduleDirName . '/' . $relPath] = $contents;
}

// Deterministic UTC timestamp: 2026-01-01 00:00:00 UTC
$fixedMtime = 1767225600;

if (class_exists(ZipArchive::class)) {
    $zip = new ZipArchive();
    if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        fwrite(STDERR, "Failed to create ZIP archive: {$zipPath}\n");
        exit(1);
    }
    foreach ($entries as $entryName => $contents) {
        if (!$zip->addFromString($entryName, $contents)) {
            $zip->close();
            fwrite(STDERR, "Failed to add ZIP entry: {$entryName}\n");
            exit(1);
        }
        if (method_exists($zip, 'setMtimeName')) {
            $zip->setMtimeName($entryName, $fixedMtime);
        }
    }
    if (!$zip->close()) {
        fwrite(STDERR, "Failed to finalize ZIP archive: {$zipPath}\n");
        exit(1);
    }
} else {
    writePurePhpZip($zipPath, $entries);
}

// Self-verify the generated Omeka S archive structure and config/module.ini inside the ZIP.
$extractedEntries = class_exists(ZipArchive::class)
    ? readZipViaZipArchive($zipPath)
    : readPurePhpZip($zipPath);

$requiredZipEntries = [
    $moduleDirName . '/Module.php',
    $moduleDirName . '/config/module.ini',
    $moduleDirName . '/config/module.config.php',
    $moduleDirName . '/LICENSE',
    $moduleDirName . '/README.md',
];
foreach ($requiredZipEntries as $requiredEntry) {
    if (!array_key_exists($requiredEntry, $extractedEntries)) {
        fwrite(STDERR, "Verification failed: missing entry {$requiredEntry}\n");
        exit(1);
    }
}

foreach (array_keys($extractedEntries) as $entryName) {
    if (!str_starts_with($entryName, $moduleDirName . '/')) {
        fwrite(STDERR, "Verification failed: unexpected top-level entry {$entryName}\n");
        exit(1);
    }
    if (preg_match('#^PaymosPayments/(tests|scripts|dist|\.github|\.git)(/|$)#', $entryName) === 1) {
        fwrite(STDERR, "Verification failed: excluded path found in archive: {$entryName}\n");
        exit(1);
    }
}

$zipIniRaw = $extractedEntries[$moduleDirName . '/config/module.ini'];
$zipParsedIni = parse_ini_string($zipIniRaw, true, INI_SCANNER_TYPED);
if (
    !is_array($zipParsedIni)
    || !isset($zipParsedIni['info']['name'], $zipParsedIni['info']['version'], $zipParsedIni['info']['omeka_version_constraint'])
    || $zipParsedIni['info']['version'] !== $version
) {
    fwrite(STDERR, "Verification failed: config/module.ini inside ZIP failed parse_ini_string validation.\n");
    exit(1);
}

$sha256 = hash_file('sha256', $zipPath);
echo sprintf(
    "Built and verified %s (%d files, %d bytes, sha256=%s)\n",
    basename($zipPath),
    count($extractedEntries),
    (int) filesize($zipPath),
    is_string($sha256) ? $sha256 : 'unknown'
);

/**
 * Pure-PHP standard PKZIP 2.0 writer (DEFLATE when zlib is loaded, STORE otherwise).
 * Fixed DOS date/time = 2026-01-01 00:00:00 for deterministic archives.
 *
 * @param array<string, string> $entries
 */
function writePurePhpZip(string $zipPath, array $entries): void
{
    $dosTime = 0x0000;
    // DOS date: ((2026 - 1980) << 9) | (1 << 5) | 1 = (46 << 9) | 32 | 1 = 0x5C21
    $dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;
    $useDeflate = function_exists('gzdeflate');

    $localData = '';
    $centralDir = '';
    $offset = 0;
    $count = 0;

    foreach ($entries as $name => $content) {
        $uncompressedSize = strlen($content);
        $crc = (int) sprintf('%u', crc32($content));
        $method = 0;
        $payload = $content;

        if ($useDeflate && $uncompressedSize > 0) {
            $deflated = gzdeflate($content, 6);
            if (is_string($deflated) && strlen($deflated) < $uncompressedSize) {
                $method = 8;
                $payload = $deflated;
            }
        }

        $compressedSize = strlen($payload);
        $nameLen = strlen($name);
        // UTF-8 filename flag (bit 11 = 0x0800)
        $flags = 0x0800;
        // Unix regular file 0644 in upper 16 bits of external attributes
        $externalAttr = (0100644 << 16);

        $localHeader = pack(
            'VvvvvvVVVvv',
            0x04034b50,
            20,
            $flags,
            $method,
            $dosTime,
            $dosDate,
            $crc,
            $compressedSize,
            $uncompressedSize,
            $nameLen,
            0
        ) . $name;

        $centralHeader = pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014b50,
            (3 << 8) | 20, // Unix + PKZIP 2.0
            20,
            $flags,
            $method,
            $dosTime,
            $dosDate,
            $crc,
            $compressedSize,
            $uncompressedSize,
            $nameLen,
            0,
            0,
            0,
            0,
            $externalAttr,
            $offset
        ) . $name;

        $localData .= $localHeader . $payload;
        $centralDir .= $centralHeader;
        $offset += strlen($localHeader) + $compressedSize;
        $count++;
    }

    $eocd = pack(
        'VvvvvVVv',
        0x06054b50,
        0,
        0,
        $count,
        $count,
        strlen($centralDir),
        $offset,
        0
    );

    if (file_put_contents($zipPath, $localData . $centralDir . $eocd) === false) {
        fwrite(STDERR, "Failed writing ZIP archive: {$zipPath}\n");
        exit(1);
    }
}

/**
 * @return array<string, string>
 */
function readZipViaZipArchive(string $zipPath): array
{
    $zip = new ZipArchive();
    if ($zip->open($zipPath) !== true) {
        fwrite(STDERR, "Verification failed: unable to open {$zipPath}\n");
        exit(1);
    }
    $entries = [];
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = $zip->getNameIndex($i);
        if (!is_string($name)) {
            continue;
        }
        $raw = $zip->getFromIndex($i);
        $entries[$name] = is_string($raw) ? $raw : '';
    }
    $zip->close();

    return $entries;
}

/**
 * Pure-PHP PKZIP reader validating local headers, compression, and CRC-32 checksums.
 *
 * @return array<string, string>
 */
function readPurePhpZip(string $zipPath): array
{
    $raw = file_get_contents($zipPath);
    if (!is_string($raw) || strlen($raw) < 22) {
        fwrite(STDERR, "Verification failed: archive is missing or truncated.\n");
        exit(1);
    }

    $eocdPos = strrpos($raw, "\x50\x4b\x05\x06");
    if ($eocdPos === false) {
        fwrite(STDERR, "Verification failed: missing ZIP end-of-central-directory record.\n");
        exit(1);
    }

    /** @var array{count:int, cd_size:int, cd_offset:int} $eocd */
    $eocd = unpack('Vsig/vdisk/vcd_disk/vcount/vtotal/Vcd_size/Vcd_offset/vcomment_len', substr($raw, $eocdPos, 22));
    $pos = $eocd['cd_offset'];
    $end = $pos + $eocd['cd_size'];
    $entries = [];

    for ($i = 0; $i < $eocd['count'] && $pos < $end; $i++) {
        $cd = unpack(
            'Vsig/vver_made/vver_need/vflags/vmethod/vtime/vdate/Vcrc/Vcomp_size/Vuncomp_size/vname_len/vextra_len/vcomment_len/vdisk/vinternal/Vexternal/Vlocal_offset',
            substr($raw, $pos, 46)
        );
        if (!is_array($cd) || $cd['sig'] !== 0x02014b50) {
            fwrite(STDERR, "Verification failed: invalid central directory header.\n");
            exit(1);
        }
        $name = substr($raw, $pos + 46, $cd['name_len']);
        $pos += 46 + $cd['name_len'] + $cd['extra_len'] + $cd['comment_len'];

        $lhOffset = $cd['local_offset'];
        $lh = unpack('Vsig/vver/vflags/vmethod/vtime/vdate/Vcrc/Vcomp_size/Vuncomp_size/vname_len/vextra_len', substr($raw, $lhOffset, 30));
        if (!is_array($lh) || $lh['sig'] !== 0x04034b50) {
            fwrite(STDERR, "Verification failed: invalid local file header for {$name}.\n");
            exit(1);
        }
        $dataStart = $lhOffset + 30 + $lh['name_len'] + $lh['extra_len'];
        $compressed = substr($raw, $dataStart, $cd['comp_size']);

        if ($cd['method'] === 0) {
            $content = $compressed;
        } elseif ($cd['method'] === 8) {
            $inflated = gzinflate($compressed);
            if (!is_string($inflated)) {
                fwrite(STDERR, "Verification failed: DEFLATE inflate failed for {$name}.\n");
                exit(1);
            }
            $content = $inflated;
        } else {
            fwrite(STDERR, "Verification failed: unsupported ZIP method {$cd['method']} for {$name}.\n");
            exit(1);
        }

        $actualCrc = (int) sprintf('%u', crc32($content));
        if ($actualCrc !== $cd['crc'] || strlen($content) !== $cd['uncomp_size']) {
            fwrite(STDERR, "Verification failed: CRC-32 or length mismatch for {$name}.\n");
            exit(1);
        }

        $entries[$name] = $content;
    }

    return $entries;
}
