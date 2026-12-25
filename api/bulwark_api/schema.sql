CREATE TABLE IF NOT EXISTS cases (
    id             bigserial PRIMARY KEY,
    key_field      text NOT NULL,
    key_value      text NOT NULL,
    status         text NOT NULL DEFAULT 'open',
    verdict        text NOT NULL DEFAULT 'log',
    score          int  NOT NULL DEFAULT 0,
    label          text,
    rules          text[] NOT NULL DEFAULT '{}',
    first_event_at timestamptz NOT NULL,
    last_seen      timestamptz NOT NULL,
    blocked_at     timestamptz,
    closed_at      timestamptz,
    country        text,
    network        text,
    asn            int
);
CREATE INDEX IF NOT EXISTS cases_key ON cases (key_field, key_value, last_seen DESC);
CREATE INDEX IF NOT EXISTS cases_recent ON cases (last_seen DESC);

CREATE TABLE IF NOT EXISTS detections (
    id          text PRIMARY KEY,
    case_id     bigint NOT NULL REFERENCES cases (id),
    rule_id     text NOT NULL,
    rule_name   text NOT NULL,
    base_score  int  NOT NULL,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    summary     text NOT NULL,
    body        jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS detections_case ON detections (case_id);

CREATE TABLE IF NOT EXISTS decisions (
    id             text PRIMARY KEY,
    case_id        bigint NOT NULL REFERENCES cases (id),
    detection_id   text NOT NULL,
    rule_id        text NOT NULL,
    score          int  NOT NULL,
    verdict        text NOT NULL,
    reasons        jsonb NOT NULL,
    actions        jsonb NOT NULL,
    summary        text NOT NULL,
    scorer_version text NOT NULL,
    created_at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS decisions_case ON decisions (case_id);
CREATE INDEX IF NOT EXISTS decisions_recent ON decisions (created_at DESC);

CREATE TABLE IF NOT EXISTS enrichments (
    ip         text PRIMARY KEY,
    intel      jsonb NOT NULL,
    fetched_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS actions (
    id          bigserial PRIMARY KEY,
    stream_id   text UNIQUE NOT NULL,
    case_id     bigint REFERENCES cases (id),
    decision_id text,
    at          timestamptz NOT NULL,
    type        text NOT NULL,
    target      text NOT NULL,
    ttl_s       int,
    result      text NOT NULL,
    detail      text NOT NULL DEFAULT '',
    actor       text NOT NULL
);
CREATE INDEX IF NOT EXISTS actions_case ON actions (case_id);
CREATE INDEX IF NOT EXISTS actions_recent ON actions (at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id        bigserial PRIMARY KEY,
    stream_id text UNIQUE NOT NULL,
    at        timestamptz NOT NULL,
    actor     text NOT NULL,
    kind      text NOT NULL,
    target    text NOT NULL,
    detail    jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS sync_offsets (
    stream  text PRIMARY KEY,
    last_id text NOT NULL
);
