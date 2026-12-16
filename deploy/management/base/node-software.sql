CREATE TABLE IF NOT EXISTS node_software_updates (
    node text PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    job text NOT NULL,
    digest text NOT NULL,
    state text NOT NULL CHECK (state IN ('queued','applying','installed','rolled_back','failed')),
    updated_at timestamptz NOT NULL DEFAULT now()
);
