-- kmerScan Database Schema
-- PostgreSQL 16+ with optimized indexing

CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Threats table with hashed URL index
CREATE TABLE IF NOT EXISTS threats (
    id          BIGSERIAL PRIMARY KEY,
    url         TEXT NOT NULL,
    url_hash    BYTEA NOT NULL GENERATED ALWAYS AS (digest(url, 'sha256')) STORED,
    domain      TEXT NOT NULL,
    risk_level  SMALLINT NOT NULL CHECK (risk_level BETWEEN 1 AND 3),
    -- 1=Low, 2=Medium, 3=High
    category    TEXT NOT NULL DEFAULT 'unknown',
    -- Categories: momo_scam, fake_recruitment, phishing, malware,
    --             fake_govt, pyramid_scheme, fake_promo, unknown
    source      TEXT NOT NULL DEFAULT 'manual',
    -- Sources: manual, google_safebrowsing, crawler, ai_model, user_report
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_checked TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    hit_count   INTEGER NOT NULL DEFAULT 1,
    metadata    JSONB DEFAULT '{}'::jsonb,
    CONSTRAINT threats_url_unique UNIQUE (url_hash)
);

-- Hashed index for O(1) URL lookups
CREATE INDEX IF NOT EXISTS idx_threats_url_hash
    ON threats USING HASH (url_hash);

-- Domain index for bulk domain checks
CREATE INDEX IF NOT EXISTS idx_threats_domain
    ON threats (domain);

-- Risk level index for filtered queries
CREATE INDEX IF NOT EXISTS idx_threats_risk_level
    ON threats (risk_level DESC);

-- GIN index on metadata for flexible querying
CREATE INDEX IF NOT EXISTS idx_threats_metadata
    ON threats USING GIN (metadata);

-- Composite for time-based queries on high-risk items
CREATE INDEX IF NOT EXISTS idx_threats_high_risk_recent
    ON threats (risk_level, last_checked DESC)
    WHERE risk_level = 3;

-- URL reports from users
CREATE TABLE IF NOT EXISTS url_reports (
    id          BIGSERIAL PRIMARY KEY,
    url         TEXT NOT NULL,
    reporter_ip INET,
    reason      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed    BOOLEAN DEFAULT FALSE
);

-- Safe-listed URLs (user-bypassed or verified safe)
CREATE TABLE IF NOT EXISTS safe_list (
    id          BIGSERIAL PRIMARY KEY,
    url_hash    BYTEA NOT NULL GENERATED ALWAYS AS (digest(url, 'sha256')) STORED,
    url         TEXT NOT NULL,
    added_by    TEXT DEFAULT 'user',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT safe_list_url_unique UNIQUE (url_hash)
);

CREATE INDEX IF NOT EXISTS idx_safe_list_url_hash
    ON safe_list USING HASH (url_hash);

-- Seed with known Cameroonian scam domains
INSERT INTO threats (url, domain, risk_level, category, source, metadata)
VALUES
    ('http://mtn-cameroon-bonus.top', 'mtn-cameroon-bonus.top', 3, 'fake_promo', 'manual',
     '{"brand_impersonated": "MTN", "country": "CM"}'::jsonb),
    ('http://orange-cameroun-offre.xyz', 'orange-cameroun-offre.xyz', 3, 'fake_promo', 'manual',
     '{"brand_impersonated": "Orange", "country": "CM"}'::jsonb),
    ('http://concours-enam-2024.top', 'concours-enam-2024.top', 3, 'fake_recruitment', 'manual',
     '{"institution_impersonated": "ENAM", "country": "CM"}'::jsonb),
    ('http://recrutement-gendarmerie-cm.xyz', 'recrutement-gendarmerie-cm.xyz', 3, 'fake_recruitment', 'manual',
     '{"institution_impersonated": "Gendarmerie Nationale", "country": "CM"}'::jsonb)
ON CONFLICT (url_hash) DO NOTHING;
