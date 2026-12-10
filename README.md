# NASA PSG Cluster Manager - Unauthenticated Path Traversal to RCE

- **Program:** NASA VDP (Bugcrowd)
- **Target:** NASA Planetary Spectrum Generator (PSG) official Docker images (`nasapsg/psg-amd`, `nasapsg/psg`)
- **Component:** `/var/www/html/cluster.php`
- **Severity:** P1 (Critical)
- **Status:** Fixed and disclosed (October 2026)
- **Recognition:** [NASA VDP Letter of Recognition (PDF)](./VDP_20Letter_20of_20Recognition_20-_20ServerConnection-2.pdf)

## Overview

While looking at the official NASA PSG Docker image locally, I found an unauthenticated path traversal in the Cluster Manager upload handler (`/var/www/html/cluster.php`).

The upload handler ran before authentication and concatenated a user-controlled filename directly onto `results/`. Apache blocked web access to `/var/www/html/results/`, but traversing one directory up wrote a `.php` file into `/var/www/html/`, where Apache/PHP-FPM executed it as `apache`.

This was my first validated P1. Looking back, it was a pretty standard bug just auth ordering and missing path validation lining up in the same handler.

## Root Cause

In `cluster.php`, lines 141–164 handled multipart uploads before `session_start()` (line 167) and before the Cluster Manager password check (lines 486–515):

```php
if (!empty($_FILES)) {$filePath = "results/";
  if (!file_exists($filePath)) { /* mkdir omitted */ }
  $fileName = isset($_REQUEST["name"]) ? $_REQUEST["name"] : $_FILES["file"]["name"];
  $filePath = $filePath .$fileName;
  // uploaded bytes copied to "{$filePath}.part"
  rename("{$filePath}.part", $filePath);
  verbose(1, "Upload OK");
}
session_start();
