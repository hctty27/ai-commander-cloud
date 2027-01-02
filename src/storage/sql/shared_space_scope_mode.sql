-- Durable scoped-authority compatibility marker. Empty by default.
-- Setting it requires a separately reviewed offline activation.
CREATE TABLE IF NOT EXISTS shared_space_scope_mode(
    id BIGINT PRIMARY KEY CHECK(id=1),
    activated BIGINT NOT NULL CHECK(activated>0)
);
