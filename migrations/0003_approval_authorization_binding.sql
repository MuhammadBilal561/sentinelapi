-- Durable approval authorization-binding fingerprint. Apply manually.
ALTER TABLE public.approval_records
    ADD COLUMN IF NOT EXISTS binding_fingerprint text;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid = 'public.approval_records'::regclass
          AND conname = 'approval_records_binding_fingerprint_ck'
    ) THEN
        ALTER TABLE public.approval_records
            ADD CONSTRAINT approval_records_binding_fingerprint_ck
            CHECK (binding_fingerprint IS NULL
                   OR binding_fingerprint ~ '^sha256:[0-9a-f]{64}$');
    END IF;
END
$$;
