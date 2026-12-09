-- Paymos custodial crypto payments schema for Supabase Postgres.
-- Creates RLS-hardened `paymos_invoices` and `paymos_webhook_events` tables
-- where ONLY `service_role` may write payment state or webhook audit rows.

CREATE TABLE IF NOT EXISTS public.paymos_invoices (
  invoice_id text PRIMARY KEY,
  project_id text NOT NULL,
  external_order_id text NOT NULL,
  client_id text,
  status text NOT NULL CHECK (
    status IN (
      'awaiting_client',
      'awaiting_payment',
      'confirming',
      'underpaid_waiting',
      'paid',
      'paid_over',
      'underpaid',
      'expired',
      'cancelled'
    )
  ),
  is_final boolean NOT NULL DEFAULT false,
  is_test boolean NOT NULL DEFAULT false,
  amount text NOT NULL,
  currency text NOT NULL,
  network text,
  payment_url text,
  payment_currency text,
  payment_network text,
  payment_address text,
  payment_expected text,
  payment_paid text,
  payment_fee text,
  payment_net text,
  created_at_unix bigint,
  updated_at_unix bigint,
  expires_at_unix bigint,
  completed_at_unix bigint,
  paid_late_at_unix bigint,
  last_event_id text,
  last_event_type text,
  last_event_occurred_at bigint,
  raw_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT paymos_invoices_terminal_is_final_check CHECK (
    status NOT IN ('paid', 'paid_over', 'underpaid', 'expired', 'cancelled')
    OR is_final = true
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS paymos_invoices_project_env_external_order_uidx
  ON public.paymos_invoices (project_id, is_test, external_order_id)
  WHERE project_id <> '';

CREATE INDEX IF NOT EXISTS idx_paymos_invoices_external_order_id
  ON public.paymos_invoices (external_order_id);

CREATE INDEX IF NOT EXISTS idx_paymos_invoices_client_id
  ON public.paymos_invoices (client_id)
  WHERE client_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_paymos_invoices_status_updated
  ON public.paymos_invoices (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS public.paymos_webhook_events (
  event_id text PRIMARY KEY,
  event_type text NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  occurred_at bigint NOT NULL CHECK (occurred_at >= 0),
  invoice_id text,
  withdrawal_id text,
  payment_channel_deposit_id text,
  is_test boolean NOT NULL DEFAULT false,
  payload jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_paymos_webhook_events_type_occurred
  ON public.paymos_webhook_events (event_type, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_paymos_webhook_events_invoice_id
  ON public.paymos_webhook_events (invoice_id)
  WHERE invoice_id IS NOT NULL;

-- Defense-in-depth trigger preventing out-of-order overwrites or tampering on terminal invoices:
-- - Terminal `paid`, `paid_over`, and `cancelled` rows forbid mutating status, is_final, or core financial fields.
-- - Terminal `expired` and `underpaid` rows allow ONLY annotating late-payment metadata
--   (`paid_late_at_unix`, `last_event_id`, `last_event_type`, `last_event_occurred_at`, `raw_payload`, `updated_at`)
--   while preserving the immutable terminal `status` and `is_final = true`.
CREATE OR REPLACE FUNCTION public.paymos_invoices_guard_terminal_status()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  old_terminal boolean;
BEGIN
  old_terminal := OLD.is_final
    OR OLD.status IN ('paid', 'paid_over', 'underpaid', 'expired', 'cancelled');

  IF old_terminal THEN
    IF NEW.status IS DISTINCT FROM OLD.status OR NEW.is_final IS NOT TRUE THEN
      RAISE EXCEPTION 'Cannot overwrite terminal Paymos invoice status (%) on invoice %',
        OLD.status, OLD.invoice_id
        USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status IN ('paid', 'paid_over', 'cancelled') THEN
      IF NEW.project_id IS DISTINCT FROM OLD.project_id
        OR NEW.external_order_id IS DISTINCT FROM OLD.external_order_id
        OR NEW.is_test IS DISTINCT FROM OLD.is_test
        OR NEW.amount IS DISTINCT FROM OLD.amount
        OR NEW.currency IS DISTINCT FROM OLD.currency
        OR NEW.payment_paid IS DISTINCT FROM OLD.payment_paid
        OR NEW.paid_late_at_unix IS DISTINCT FROM OLD.paid_late_at_unix
      THEN
        RAISE EXCEPTION 'Cannot mutate immutable fields on terminal Paymos invoice % (%)',
          OLD.invoice_id, OLD.status
          USING ERRCODE = 'check_violation';
      END IF;
    ELSIF OLD.status IN ('expired', 'underpaid') THEN
      IF NEW.project_id IS DISTINCT FROM OLD.project_id
        OR NEW.external_order_id IS DISTINCT FROM OLD.external_order_id
        OR NEW.is_test IS DISTINCT FROM OLD.is_test
        OR NEW.client_id IS DISTINCT FROM OLD.client_id
        OR NEW.amount IS DISTINCT FROM OLD.amount
        OR NEW.currency IS DISTINCT FROM OLD.currency
        OR NEW.network IS DISTINCT FROM OLD.network
        OR NEW.payment_url IS DISTINCT FROM OLD.payment_url
        OR NEW.payment_currency IS DISTINCT FROM OLD.payment_currency
        OR NEW.payment_network IS DISTINCT FROM OLD.payment_network
        OR NEW.payment_address IS DISTINCT FROM OLD.payment_address
        OR NEW.payment_expected IS DISTINCT FROM OLD.payment_expected
        OR NEW.payment_paid IS DISTINCT FROM OLD.payment_paid
        OR NEW.payment_fee IS DISTINCT FROM OLD.payment_fee
        OR NEW.payment_net IS DISTINCT FROM OLD.payment_net
        OR NEW.created_at_unix IS DISTINCT FROM OLD.created_at_unix
        OR NEW.expires_at_unix IS DISTINCT FROM OLD.expires_at_unix
        OR NEW.completed_at_unix IS DISTINCT FROM OLD.completed_at_unix
      THEN
        RAISE EXCEPTION 'Only late-payment annotations may be updated on terminal Paymos invoice % (%)',
          OLD.invoice_id, OLD.status
          USING ERRCODE = 'check_violation';
      END IF;
    END IF;
  END IF;

  NEW.updated_at := pg_catalog.now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_paymos_invoices_guard_terminal_status ON public.paymos_invoices;

CREATE TRIGGER trg_paymos_invoices_guard_terminal_status
  BEFORE UPDATE ON public.paymos_invoices
  FOR EACH ROW
  EXECUTE FUNCTION public.paymos_invoices_guard_terminal_status();

-- Strict Row Level Security: enable AND force RLS on both tables, revoke all access from
-- PUBLIC, anon, and authenticated, and grant explicit service_role-only write/read policies.
ALTER TABLE public.paymos_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.paymos_invoices FORCE ROW LEVEL SECURITY;

ALTER TABLE public.paymos_webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.paymos_webhook_events FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.paymos_invoices FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.paymos_webhook_events FROM PUBLIC, anon, authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.paymos_invoices TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.paymos_webhook_events TO service_role;

DROP POLICY IF EXISTS service_role_all_paymos_invoices ON public.paymos_invoices;
CREATE POLICY service_role_all_paymos_invoices
  ON public.paymos_invoices
  FOR ALL
  TO service_role
  USING (true)
  WITH CHECK (true);

DROP POLICY IF EXISTS service_role_all_paymos_webhook_events ON public.paymos_webhook_events;
CREATE POLICY service_role_all_paymos_webhook_events
  ON public.paymos_webhook_events
  FOR ALL
  TO service_role
  USING (true)
  WITH CHECK (true);

-- Optional: If your frontend reads a signed-in user's own invoices directly via Supabase Realtime
-- or PostgREST, grant SELECT ONLY (never INSERT/UPDATE/DELETE) and bind client_id to auth.uid():
--
-- GRANT SELECT ON TABLE public.paymos_invoices TO authenticated;
-- CREATE POLICY authenticated_read_own_paymos_invoices
--   ON public.paymos_invoices
--   FOR SELECT
--   TO authenticated
--   USING (client_id = auth.uid()::text);
