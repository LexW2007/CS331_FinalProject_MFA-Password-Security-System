-- Run in phpMyAdmin against users_db (after init_table.sql).

ALTER TABLE allusers
    ADD COLUMN mfa_enabled     TINYINT(1)   NOT NULL DEFAULT 0,
    ADD COLUMN totp_secret     VARCHAR(255) NULL,            -- AES-256-GCM encrypted, base64
    ADD COLUMN totp_last_step  BIGINT       NOT NULL DEFAULT 0, -- replay protection
    ADD COLUMN failed_attempts INT          NOT NULL DEFAULT 0,
    ADD COLUMN locked_until    DATETIME     NULL;

-- Single-use backup codes (stored as HMAC hashes, never plaintext)
CREATE TABLE recovery_codes (
    id        INT AUTO_INCREMENT PRIMARY KEY,
    user_id   INT      NOT NULL,
    code_hash CHAR(64) NOT NULL,
    used_at   DATETIME NULL,
    INDEX (user_id, code_hash),
    FOREIGN KEY (user_id) REFERENCES allusers(id) ON DELETE CASCADE
);

-- Simulated "SMS/email" one-time codes (one active code per user)
CREATE TABLE otp_codes (
    user_id    INT PRIMARY KEY,
    code_hash  CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    FOREIGN KEY (user_id) REFERENCES allusers(id) ON DELETE CASCADE
);
