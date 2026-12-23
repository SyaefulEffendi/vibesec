-- Safe non-destructive migration from OWASP Top 10:2021 enum values to OWASP Top 10:2025 (A01-A10)
-- Step 1: Expand ENUM columns to hold both legacy 2021 values and all 10 official 2025 values
ALTER TABLE `scan_findings`
    MODIFY `owasp_category` ENUM(
        'A01_BROKEN_ACCESS_CONTROL',
        'A02_CRYPTOGRAPHIC_FAILURES',
        'A02_SECURITY_MISCONFIGURATION',
        'A03_INJECTION',
        'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES',
        'A04_CRYPTOGRAPHIC_FAILURES',
        'A05_SECURITY_MISCONFIGURATION',
        'A05_INJECTION',
        'A06_INSECURE_DESIGN',
        'A07_AUTH_FAILURES',
        'A08_DATA_INTEGRITY_FAILURES',
        'A09_LOGGING_ALERTING_FAILURES',
        'A10_EXCEPTIONAL_CONDITIONS'
    ) NOT NULL;

ALTER TABLE `accuracy_ground_truths`
    MODIFY `owasp_category` ENUM(
        'A01_BROKEN_ACCESS_CONTROL',
        'A02_CRYPTOGRAPHIC_FAILURES',
        'A02_SECURITY_MISCONFIGURATION',
        'A03_INJECTION',
        'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES',
        'A04_CRYPTOGRAPHIC_FAILURES',
        'A05_SECURITY_MISCONFIGURATION',
        'A05_INJECTION',
        'A06_INSECURE_DESIGN',
        'A07_AUTH_FAILURES',
        'A08_DATA_INTEGRITY_FAILURES',
        'A09_LOGGING_ALERTING_FAILURES',
        'A10_EXCEPTIONAL_CONDITIONS'
    ) NOT NULL;

-- Step 2: Remap existing historical rows cleanly to their official OWASP Top 10:2025 taxonomy
UPDATE `scan_findings`
SET `owasp_category` = 'A02_SECURITY_MISCONFIGURATION'
WHERE `owasp_category` = 'A05_SECURITY_MISCONFIGURATION';

UPDATE `scan_findings`
SET `owasp_category` = 'A04_CRYPTOGRAPHIC_FAILURES'
WHERE `owasp_category` = 'A02_CRYPTOGRAPHIC_FAILURES';

UPDATE `scan_findings`
SET `owasp_category` = 'A05_INJECTION'
WHERE `owasp_category` = 'A03_INJECTION';

UPDATE `accuracy_ground_truths`
SET `owasp_category` = 'A02_SECURITY_MISCONFIGURATION'
WHERE `owasp_category` = 'A05_SECURITY_MISCONFIGURATION';

UPDATE `accuracy_ground_truths`
SET `owasp_category` = 'A04_CRYPTOGRAPHIC_FAILURES'
WHERE `owasp_category` = 'A02_CRYPTOGRAPHIC_FAILURES';

UPDATE `accuracy_ground_truths`
SET `owasp_category` = 'A05_INJECTION'
WHERE `owasp_category` = 'A03_INJECTION';

-- Step 3: Narrow ENUM columns to the clean 10-category OWASP Top 10:2025 schema
ALTER TABLE `scan_findings`
    MODIFY `owasp_category` ENUM(
        'A01_BROKEN_ACCESS_CONTROL',
        'A02_SECURITY_MISCONFIGURATION',
        'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES',
        'A04_CRYPTOGRAPHIC_FAILURES',
        'A05_INJECTION',
        'A06_INSECURE_DESIGN',
        'A07_AUTH_FAILURES',
        'A08_DATA_INTEGRITY_FAILURES',
        'A09_LOGGING_ALERTING_FAILURES',
        'A10_EXCEPTIONAL_CONDITIONS'
    ) NOT NULL;

ALTER TABLE `accuracy_ground_truths`
    MODIFY `owasp_category` ENUM(
        'A01_BROKEN_ACCESS_CONTROL',
        'A02_SECURITY_MISCONFIGURATION',
        'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES',
        'A04_CRYPTOGRAPHIC_FAILURES',
        'A05_INJECTION',
        'A06_INSECURE_DESIGN',
        'A07_AUTH_FAILURES',
        'A08_DATA_INTEGRITY_FAILURES',
        'A09_LOGGING_ALERTING_FAILURES',
        'A10_EXCEPTIONAL_CONDITIONS'
    ) NOT NULL;
