-- CreateTable
CREATE TABLE `users` (
    `id` CHAR(36) NOT NULL,
    `full_name` VARCHAR(100) NOT NULL,
    `email` VARCHAR(150) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `role` ENUM('USER', 'ADMIN') NOT NULL DEFAULT 'USER',
    `is_verified` BOOLEAN NOT NULL DEFAULT false,
    `token_version` INTEGER NOT NULL DEFAULT 0,
    `daily_scan_count` INTEGER NOT NULL DEFAULT 0,
    `last_scan_date` DATE NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    UNIQUE INDEX `users_email_key`(`email`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `otp_verifications` (
    `id` INTEGER NOT NULL AUTO_INCREMENT,
    `email` VARCHAR(150) NOT NULL,
    `purpose` ENUM('REGISTER', 'RESET_PASSWORD') NOT NULL DEFAULT 'REGISTER',
    `otp_hash` CHAR(64) NOT NULL,
    `pending_full_name` VARCHAR(100) NULL,
    `verified_token` CHAR(64) NULL,
    `is_used` BOOLEAN NOT NULL DEFAULT false,
    `attempt_count` INTEGER NOT NULL DEFAULT 0,
    `expires_at` DATETIME(3) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    UNIQUE INDEX `otp_verifications_verified_token_key`(`verified_token`),
    INDEX `otp_verifications_email_purpose_idx`(`email`, `purpose`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `projects` (
    `id` CHAR(36) NOT NULL,
    `user_id` CHAR(36) NOT NULL,
    `project_name` VARCHAR(120) NOT NULL,
    `target_url` VARCHAR(255) NOT NULL,
    `primary_port` INTEGER NOT NULL,
    `backend_port` INTEGER NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `projects_user_id_idx`(`user_id`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `scan_sessions` (
    `id` CHAR(36) NOT NULL,
    `project_id` CHAR(36) NOT NULL,
    `session_token` VARCHAR(32) NOT NULL,
    `token_expires_at` DATETIME(3) NOT NULL,
    `agent_connected` BOOLEAN NOT NULL DEFAULT false,
    `scan_number` INTEGER NOT NULL,
    `status` ENUM('WAITING_AGENT', 'SCANNING_PRE_AUTH', 'WAITING_USER_LOGIN', 'SCANNING_POST_AUTH', 'GENERATING_REPORT', 'COMPLETED', 'FAILED', 'CANCELLED') NOT NULL DEFAULT 'WAITING_AGENT',
    `security_score` INTEGER NOT NULL DEFAULT 0,
    `security_grade` CHAR(1) NOT NULL DEFAULT 'F',
    `warning_count` INTEGER NOT NULL DEFAULT 0,
    `info_count` INTEGER NOT NULL DEFAULT 0,
    `pass_count` INTEGER NOT NULL DEFAULT 0,
    `duration_seconds` INTEGER NULL,
    `llm_model_used` VARCHAR(80) NULL,
    `llm_source` ENUM('GEMINI', 'CACHE', 'FALLBACK') NULL,
    `cache_hit_count` INTEGER NOT NULL DEFAULT 0,
    `gemini_call_count` INTEGER NOT NULL DEFAULT 0,
    `fallback_count` INTEGER NOT NULL DEFAULT 0,
    `ai_prompt_copied` INTEGER NOT NULL DEFAULT 0,
    `error_message` TEXT NULL,
    `started_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `completed_at` DATETIME(3) NULL,

    UNIQUE INDEX `scan_sessions_session_token_key`(`session_token`),
    INDEX `scan_sessions_project_id_idx`(`project_id`),
    INDEX `scan_sessions_status_idx`(`status`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `scan_findings` (
    `id` CHAR(36) NOT NULL,
    `scan_session_id` CHAR(36) NOT NULL,
    `rule_code` VARCHAR(50) NOT NULL,
    `owasp_category` ENUM('A01_BROKEN_ACCESS_CONTROL', 'A02_CRYPTOGRAPHIC_FAILURES', 'A03_INJECTION', 'A05_SECURITY_MISCONFIGURATION', 'A07_AUTH_FAILURES') NOT NULL,
    `status_badge` ENUM('PERINGATAN', 'INFO', 'LULUS') NOT NULL,
    `severity` ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE') NOT NULL,
    `check_title` VARCHAR(200) NOT NULL,
    `technical_detail` TEXT NOT NULL,
    `target_origin` VARCHAR(120) NULL,
    `target_url` VARCHAR(255) NULL,
    `element_selector` VARCHAR(300) NULL,
    `evidence_payload` TEXT NULL,
    `plain_explanation` TEXT NOT NULL,
    `recommendation` TEXT NOT NULL,
    `ai_fix_prompt` TEXT NULL,
    `llm_source` ENUM('GEMINI', 'CACHE', 'FALLBACK') NOT NULL DEFAULT 'FALLBACK',

    INDEX `scan_findings_scan_session_id_idx`(`scan_session_id`),
    INDEX `scan_findings_rule_code_idx`(`rule_code`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `remediation_caches` (
    `id` INTEGER NOT NULL AUTO_INCREMENT,
    `cache_key` VARCHAR(150) NOT NULL,
    `plain_explanation` TEXT NOT NULL,
    `recommendation` TEXT NOT NULL,
    `ai_fix_prompt` TEXT NULL,
    `model_used` VARCHAR(80) NULL,
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    UNIQUE INDEX `remediation_caches_cache_key_key`(`cache_key`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `accuracy_ground_truths` (
    `id` INTEGER NOT NULL AUTO_INCREMENT,
    `rule_code` VARCHAR(50) NOT NULL,
    `owasp_category` ENUM('A01_BROKEN_ACCESS_CONTROL', 'A02_CRYPTOGRAPHIC_FAILURES', 'A03_INJECTION', 'A05_SECURITY_MISCONFIGURATION', 'A07_AUTH_FAILURES') NOT NULL,
    `scenario_title` VARCHAR(200) NOT NULL,
    `target_endpoint` VARCHAR(255) NOT NULL,
    `expected_warning` BOOLEAN NOT NULL DEFAULT true,
    `notes` TEXT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    UNIQUE INDEX `accuracy_ground_truths_rule_code_key`(`rule_code`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- AddForeignKey
ALTER TABLE `projects` ADD CONSTRAINT `projects_user_id_fkey` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE `scan_sessions` ADD CONSTRAINT `scan_sessions_project_id_fkey` FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE `scan_findings` ADD CONSTRAINT `scan_findings_scan_session_id_fkey` FOREIGN KEY (`scan_session_id`) REFERENCES `scan_sessions`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;
