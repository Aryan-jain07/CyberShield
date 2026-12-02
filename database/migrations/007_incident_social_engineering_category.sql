BEGIN;

ALTER TABLE incident
    DROP CONSTRAINT IF EXISTS incident_category_check;

ALTER TABLE incident
    ADD CONSTRAINT incident_category_check CHECK (
        category IN (
            'Malware',
            'Phishing',
            'Ransomware',
            'Unauthorized Access',
            'Data Breach',
            'Denial of Service',
            'Social Engineering',
            'Suspicious Network Activity',
            'Insider Threat',
            'Other'
        )
    );

COMMIT;
