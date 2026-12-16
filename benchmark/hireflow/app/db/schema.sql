-- HireFlow: a made-up recruitment platform used as the evidex benchmark. Not a real system.
-- Postgres schema for the main database (store id: hireflow_db).

CREATE TABLE candidates (
    id              BIGSERIAL PRIMARY KEY,
    first_name      VARCHAR(100) NOT NULL,
    last_name       VARCHAR(100) NOT NULL,
    email           VARCHAR(255) UNIQUE NOT NULL,
    phone_number    VARCHAR(40),
    date_of_birth   DATE,
    nationality     CHAR(2),
    linkedin_url    TEXT,
    created_at      TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE cv_files (
    id              BIGSERIAL PRIMARY KEY,
    candidate_id    BIGINT REFERENCES candidates(id),
    cv_path         TEXT NOT NULL,          -- object key in the CV bucket
    uploaded_at     TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE jobs (
    id              BIGSERIAL PRIMARY KEY,
    title           VARCHAR(200) NOT NULL,
    country         CHAR(2) NOT NULL
);

CREATE TABLE applications (
    id              BIGSERIAL PRIMARY KEY,
    candidate_id    BIGINT REFERENCES candidates(id),
    job_id          BIGINT REFERENCES jobs(id),
    fit_score       NUMERIC(4,3),           -- written by the screening service
    rejection_reason TEXT,
    status          VARCHAR(20) NOT NULL,   -- applied, screened_out, interview, offer, hired
    applied_at      TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE interviews (
    id              BIGSERIAL PRIMARY KEY,
    application_id  BIGINT REFERENCES applications(id),
    interviewer     VARCHAR(100),
    interview_notes TEXT
);

CREATE TABLE health_declarations (
    id              BIGSERIAL PRIMARY KEY,
    candidate_id    BIGINT REFERENCES candidates(id),
    disability      BOOLEAN,
    adjustments_needed TEXT
);
