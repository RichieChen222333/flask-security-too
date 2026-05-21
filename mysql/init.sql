CREATE DATABASE IF NOT EXISTS security_db
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE security_db;

CREATE TABLE IF NOT EXISTS test_connection (
    id INT AUTO_INCREMENT PRIMARY KEY,
    message VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO test_connection (message)
VALUES ('MySQL Docker environment is ready.');