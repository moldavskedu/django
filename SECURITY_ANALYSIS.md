# Django ORM SQL Injection Security Analysis

**Date:** April 3, 2026
**Scope:** Django ORM query construction, GIS backends, admin changelist, column alias validation
**Django Version:** Main branch (post-6.0.2 security fixes)

---

## Executive Summary

This analysis investigated Django's ORM for SQL injection vulnerabilities, focusing on:
1. Column alias injection via `annotate()`, `values()`, `order_by()`, and `FilteredRelation`
2. GIS backend SQL generation (PostGIS, SpatiaLite, Oracle Spatial)
3. Admin changelist URL parameter → ORM query construction
4. Unicode normalization bypass attempts against `FORBIDDEN_ALIAS_PATTERN`
5. Database function SQL template injection

**Result:** No novel, exploitable SQL injection vulnerabilities were found. All previously reported CVEs (CVE-2026-1207, CVE-2026-1287, CVE-2026-1312) are properly fixed. Two defense-in-depth improvements are recommended.

---

## Detailed Findings

### 1. CONFIRMED FIXED: CVE-2026-1207 — PostGIS RasterField Band Index Injection

**File:** `django/contrib/gis/db/backends/postgis/operations.py:54-60`

The `check_raster()` method now validates band indices as integers:
```python
if not isinstance(lookup.band_lhs, int):
    raise TypeError(f"Band index must be an integer, but got {name!r}.")
```

**Status:** FIXED. Both `band_lhs` and `band_rhs` are type-checked before SQL interpolation.

### 2. CONFIRMED FIXED: CVE-2026-1287 — Control Characters in Column Aliases

**File:** `django/db/models/sql/query.py:62-64`

The `FORBIDDEN_ALIAS_PATTERN` regex now includes control character ranges `\x00-\x1F` and `\x7F-\x9F`:
```python
FORBIDDEN_ALIAS_PATTERN = _lazy_re_compile(
    r"['`\"\]\[;\s\x00-\x1F\x7F-\x9F]|#|--|/\*|\*/"
)
```

**Status:** FIXED. All ASCII control characters are blocked.

### 3. CONFIRMED FIXED: CVE-2026-1312 — Period in Alias Tricks order_by()

**File:** `django/db/models/sql/compiler.py:438`

The `_order_by_pairs()` method now requires both a period AND membership in `extra_order_by`:
```python
if "." in field and field in self.query.extra_order_by:
```

**Status:** FIXED. Aliases with periods are no longer misinterpreted as raw `table.column` references.

### 4. INVESTIGATED: Unicode Fullwidth Character Bypass Attempt

**Finding:** Fullwidth Unicode equivalents of dangerous ASCII characters pass through `FORBIDDEN_ALIAS_PATTERN`:

| Character | Unicode | NFKC Normalizes To | Blocked by Regex? |
|-----------|---------|--------------------|--------------------|
| ＂ | U+FF02 | `"` (double quote) | No |
| ＇ | U+FF07 | `'` (single quote) | No |
| ｀ | U+FF40 | `` ` `` (backtick) | No |
| ； | U+FF1B | `;` (semicolon) | No |
| ＃ | U+FF03 | `#` (hash) | No |

**Exploitation Assessment: NOT EXPLOITABLE**

1. UTF-8 encoding preserves the distinction: U+FF02 encodes as `0xEFBC82` (3 bytes) vs `"` as `0x22` (1 byte)
2. PostgreSQL, MySQL, and SQLite do NOT perform NFKC normalization on identifiers — they compare raw bytes
3. SQLite testing confirmed: fullwidth quotes inside `quote_name()` double-quote delimiters are treated as literal content, not as identifier delimiters
4. Django's `quote_name()` wraps identifiers in ASCII quotes — fullwidth characters cannot break out of this quoting

**Recommendation:** While not exploitable, adding fullwidth equivalents to `FORBIDDEN_ALIAS_PATTERN` would be a defense-in-depth improvement against hypothetical future database behavior changes. See recommendation section below.

### 5. INVESTIGATED: GIS Backend String Interpolation

**PostGIS:** `django/contrib/gis/db/backends/postgis/operations.py:341`
```python
cursor.execute("SELECT %s()" % func)
```

**SpatiaLite:** `django/contrib/gis/db/backends/spatialite/operations.py:161`
```python
cursor.execute("SELECT %s" % func)
```

Both `_get_postgis_func()` and `_get_spatialite_func()` use string interpolation instead of parameterized queries. However, they are only called internally with hardcoded function names (`postgis_geos_version`, `spatialite_version()`, etc.). No user input can reach these methods through any public API.

**Risk:** Low (internal-only), but violates defense-in-depth principles.

### 6. INVESTIGATED: Admin Changelist Query Construction

The admin changelist constructs ORM queries from URL parameters (`o`, `q`, filter params). Analysis confirmed:

- **Order (`o` param):** Index-based lookup into `list_display` — safe
- **Filters:** Validated by `lookup_allowed()` + Django ORM's Q() parser — safe
- **Search (`q` param):** Used as VALUE only, not as lookup key — safe
- **Date hierarchy:** Parsed to integers, converted to datetime — safe

All parameter keys and values are properly validated before reaching ORM methods.

### 7. INVESTIGATED: Database Function SQL Templates

- **Collate:** Validates with `r"^[\w-]+$"` AND quotes the collation name — safe
- **Cast:** Uses `output_field.cast_db_type()` from Django field definitions — safe
- **Func base class:** `function` attribute is set by class definition, not user input — safe
- **PostgreSQL contrib functions:** SearchVector, ArrayAgg, etc. all use parameterized queries — safe

### 8. INVESTIGATED: quote_name() Implementations

All four backends (PostgreSQL, MySQL, SQLite, Oracle) wrap identifiers in their respective quote characters without escaping internal quote characters. This is safe because:
1. Django controls what passes through `quote_name()` — user input is blocked by `FORBIDDEN_ALIAS_PATTERN` before reaching it
2. The pattern blocks all four quoting characters: `'`, `` ` ``, `"`, `[`, `]`

---

## Recommendations

### Defense-in-Depth Improvement 1: Whitelist for GIS Version Functions

Add explicit whitelists to `_get_postgis_func()` and `_get_spatialite_func()`:

```python
# postgis/operations.py
ALLOWED_POSTGIS_FUNCS = frozenset({
    'postgis_geos_version', 'postgis_lib_version',
    'postgis_proj_version', 'postgis_version', 'postgis_full_version',
})

def _get_postgis_func(self, func):
    if func not in self.ALLOWED_POSTGIS_FUNCS:
        raise ValueError(f"Invalid PostGIS function: {func}")
    with self.connection.temporary_connection() as cursor:
        cursor.execute("SELECT %s()" % func)
        return cursor.fetchone()[0]
```

### Defense-in-Depth Improvement 2: Fullwidth Unicode in FORBIDDEN_ALIAS_PATTERN

While not currently exploitable, adding fullwidth equivalents prevents any future risk:

```python
FORBIDDEN_ALIAS_PATTERN = _lazy_re_compile(
    r"['`\"\]\[;\s\x00-\x1F\x7F-\x9F"
    r"\uff02\uff07\uff40\uff1b\uff3b\uff3d"  # fullwidth equivalents
    r"]|#|--|/\*|\*/"
)
```

---

## Attack Surface Summary

| Area | User Input Path | Validation | Parameterized | Risk |
|------|----------------|------------|---------------|------|
| annotate() alias | `**kwargs` key | FORBIDDEN_ALIAS_PATTERN | Yes (quote_name) | LOW |
| values() field | `**kwargs` key | FORBIDDEN_ALIAS_PATTERN + check_alias | Yes | LOW |
| order_by() field | String argument | Field resolution + extra_order_by check | Yes | LOW |
| FilteredRelation alias | Constructor arg | FORBIDDEN_ALIAS_PATTERN | Yes (quote_name) | LOW |
| Admin filters | URL params | lookup_allowed() + ORM validation | Yes (Q objects) | LOW |
| Admin search | URL `q` param | Used as value only | Yes | VERY LOW |
| GIS raster band | Lookup parameter | isinstance(int) check | N/A (integer) | LOW |
| GIS version funcs | None (internal) | None (hardcoded callers) | No | LOW |

---

## CVE History Reference

| CVE | Date | Vector | Status in Codebase |
|-----|------|--------|--------------------|
| CVE-2022-28346 | Apr 2022 | `**kwargs` alias injection | Fixed |
| CVE-2024-42005 | Aug 2024 | JSONField key injection | Fixed |
| CVE-2025-57833 | Sep 2025 | FilteredRelation special chars | Fixed |
| CVE-2025-59681 | Dec 2025 | Hash `#` bypass on MySQL | Fixed |
| CVE-2026-1207 | Feb 2026 | PostGIS raster band index | Fixed |
| CVE-2026-1287 | Feb 2026 | Control characters in aliases | Fixed |
| CVE-2026-1312 | Feb 2026 | Period in alias + order_by() | Fixed |
