-- Synthetic HR recruitment schema for tests. Not a real system.
CREATE TABLE IF NOT EXISTS public.candidates (
    id            BIGSERIAL PRIMARY KEY,
    first_name    VARCHAR(100) NOT NULL,
    "lastName"    VARCHAR(100),
    email         VARCHAR(255) UNIQUE,  -- login e-mail
    phone_number  VARCHAR(40),
    date_of_birth DATE,
    national_id   VARCHAR(32),
    nationality   CHAR(2),
    cv_path       TEXT DEFAULT 'uploads/cv/',
    created_at    TIMESTAMPTZ DEFAULT now(),
    CONSTRAINT uq_national UNIQUE (national_id)
);

/* applications and their outcome
   (one row per job applied for) */
CREATE TABLE applications (
    id              BIGSERIAL PRIMARY KEY,
    candidate_id    BIGINT REFERENCES candidates(id),
    job_id          BIGINT,
    fit_score       NUMERIC(4,3),
    rejection_reason TEXT,
    interview_notes TEXT,
    status          VARCHAR(20),
    FOREIGN KEY (job_id) REFERENCES jobs(id)
);

CREATE TABLE `health_declarations` (
    `id` INT AUTO_INCREMENT,
    `candidate_id` INT,
    `disability` TINYINT(1),
    `medical_notes` TEXT,
    PRIMARY KEY (`id`)
);

ALTER TABLE candidates ADD COLUMN background_check_result TEXT;
ALTER TABLE candidates ADD tax_id VARCHAR(20);
