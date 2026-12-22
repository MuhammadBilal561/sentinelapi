-- Versioned audit records and tenant attribution metadata. Apply manually.
ALTER TABLE public.audit_events
    ADD COLUMN IF NOT EXISTS format_version smallint NOT NULL DEFAULT 2;
ALTER TABLE public.audit_events
    ADD COLUMN IF NOT EXISTS tenant_id text;

ALTER TABLE public.audit_chain_head
    ADD COLUMN IF NOT EXISTS format_version smallint NOT NULL DEFAULT 2;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = 'audit_events_format_version_ck') THEN
        ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_format_version_ck CHECK (format_version IN (2, 3));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = 'audit_events_tenant_id_ck') THEN
        ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_tenant_id_ck CHECK (tenant_id IS NULL OR tenant_id ~ '^t_[a-z0-9]{1,32}$');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = 'audit_events_v2_tenant_ck') THEN
        ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_v2_tenant_ck CHECK (format_version <> 2 OR tenant_id IS NULL);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid = 'public.audit_chain_head'::regclass AND conname = 'audit_chain_head_format_version_ck') THEN
        ALTER TABLE public.audit_chain_head ADD CONSTRAINT audit_chain_head_format_version_ck CHECK (format_version IN (2, 3));
    END IF;
END
$$;

UPDATE public.audit_chain_head h
SET format_version = GREATEST(
    h.format_version,
    COALESCE((SELECT e.format_version FROM public.audit_events e ORDER BY e.sequence DESC LIMIT 1), 2)
)
WHERE h.id = 1;

CREATE OR REPLACE FUNCTION public.audit_event_version_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    head_version smallint;
BEGIN
    SELECT format_version INTO head_version
    FROM public.audit_chain_head WHERE id = 1 FOR UPDATE;
    IF head_version IS NULL THEN
        RAISE EXCEPTION 'audit chain head is unavailable';
    END IF;
    IF NEW.format_version < head_version THEN
        RAISE EXCEPTION 'audit format version regression';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION public.audit_head_version_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.format_version < OLD.format_version THEN
        RAISE EXCEPTION 'audit head format version regression';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS audit_event_version_guard ON public.audit_events;
CREATE TRIGGER audit_event_version_guard
    BEFORE INSERT ON public.audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_event_version_guard();

DROP TRIGGER IF EXISTS audit_head_version_guard ON public.audit_chain_head;
CREATE TRIGGER audit_head_version_guard
    BEFORE UPDATE ON public.audit_chain_head
    FOR EACH ROW EXECUTE FUNCTION public.audit_head_version_guard();
