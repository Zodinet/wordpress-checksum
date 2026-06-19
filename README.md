# wordpress-checksum

Tools and checksum files for WordPress security checks.

## Tools

### `tools/wp-scanner.php`

Browser-based WordPress malware scanner.

- Pattern scan for suspicious PHP/JS code.
- WordPress core MD5 verification.
- Plugin MD5 whitelist when WordPress.org checksums exist.

> **Important:** Upload to server only when needed, protect access, then delete after scan.

### `tools/make-md5.py`

Generate MD5 checksum JSON for any folder.

Output format matches existing files like `divi/5/checksum.json`:

```json
{
  "relative/path.php": "md5hash"
}
```

## Generate checksum for any folder

From repository root:

```bash
python3 tools/make-md5.py /path/to/source-folder /path/to/output/checksum.json
```

Example:

```bash
python3 tools/make-md5.py fusion-corefusion-core/5.15.5/checksum.json
```

If output path is omitted, script writes `checksum.json` inside source folder:

```bash
python3 tools/make-md5.py fusion-core
```

## Options

Include `vendor` and `node_modules` folders:

```bash
python3 tools/make-md5.py /path/to/source-folder /path/to/output/checksum.json --include-vendor
```

By default, script skips:

- `.git`
- `vendor`
- `node_modules`

## Current examples

- `divi/5/checksum.json`
- `fusion-core/5.15.5/checksum.json`
