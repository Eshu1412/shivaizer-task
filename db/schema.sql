-- =============================================================================
-- Shivaizer ERP AI Copilot - Multi-Tenant MySQL 8.0 Schema
-- Control Plane + Isolated Per-Tenant Databases + Least-Privilege RO Users
-- =============================================================================

CREATE DATABASE IF NOT EXISTS shivaizer_control
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE DATABASE IF NOT EXISTS shivaizer_tenant_alpha
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE DATABASE IF NOT EXISTS shivaizer_tenant_beta
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 1. Control Plane: shivaizer_control
-- -----------------------------------------------------------------------------
USE shivaizer_control;

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id VARCHAR(64) PRIMARY KEY,
    tenant_name VARCHAR(128) NOT NULL,
    schema_name VARCHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(128) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    role ENUM('ADMIN', 'SALES', 'PURCHASE', 'VIEWER') NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_users_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    username VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    role VARCHAR(32) NOT NULL,
    question TEXT NOT NULL,
    decision ENUM('ALLOWED', 'DENIED') NOT NULL,
    denial_reason VARCHAR(512) NULL,
    planner_mode VARCHAR(32) NOT NULL,
    tool_name VARCHAR(128) NULL,
    executed_sql TEXT NULL,
    row_count INT NOT NULL DEFAULT 0,
    latency_ms INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_tenant_created (tenant_id, created_at),
    INDEX idx_audit_user (username)
);

-- -----------------------------------------------------------------------------
-- 2. Tenant Alpha Schema: shivaizer_tenant_alpha
-- -----------------------------------------------------------------------------
USE shivaizer_tenant_alpha;

CREATE TABLE IF NOT EXISTS vendors (
    id INT AUTO_INCREMENT PRIMARY KEY,
    vendor_code VARCHAR(32) NOT NULL UNIQUE,
    vendor_name VARCHAR(128) NOT NULL,
    contact_email VARCHAR(128) NOT NULL,
    country VARCHAR(64) NOT NULL,
    payment_terms VARCHAR(32) NOT NULL,
    rating DECIMAL(3, 2) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS inventory_items (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sku VARCHAR(32) NOT NULL UNIQUE,
    item_name VARCHAR(128) NOT NULL,
    category VARCHAR(64) NOT NULL,
    quantity_on_hand INT NOT NULL,
    reorder_level INT NOT NULL,
    unit_cost DECIMAL(12, 2) NOT NULL,
    unit_price DECIMAL(12, 2) NOT NULL,
    warehouse_location VARCHAR(64) NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sales_orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    order_number VARCHAR(32) NOT NULL UNIQUE,
    customer_name VARCHAR(128) NOT NULL,
    sku VARCHAR(32) NOT NULL,
    quantity INT NOT NULL,
    unit_price DECIMAL(12, 2) NOT NULL,
    total_amount DECIMAL(14, 2) NOT NULL,
    status ENUM('PENDING', 'CONFIRMED', 'SHIPPED', 'DELIVERED', 'CANCELLED') NOT NULL,
    order_date DATE NOT NULL,
    INDEX idx_sales_sku (sku),
    INDEX idx_sales_date (order_date)
);

CREATE TABLE IF NOT EXISTS purchase_orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    po_number VARCHAR(32) NOT NULL UNIQUE,
    vendor_id INT NOT NULL,
    sku VARCHAR(32) NOT NULL,
    quantity INT NOT NULL,
    unit_cost DECIMAL(12, 2) NOT NULL,
    total_cost DECIMAL(14, 2) NOT NULL,
    status ENUM('DRAFT', 'APPROVED', 'ORDERED', 'RECEIVED', 'CANCELLED') NOT NULL,
    expected_date DATE NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alpha_po_vendor FOREIGN KEY (vendor_id) REFERENCES vendors(id),
    INDEX idx_po_sku (sku),
    INDEX idx_po_vendor (vendor_id)
);

-- -----------------------------------------------------------------------------
-- 3. Tenant Beta Schema: shivaizer_tenant_beta
-- -----------------------------------------------------------------------------
USE shivaizer_tenant_beta;

CREATE TABLE IF NOT EXISTS vendors (
    id INT AUTO_INCREMENT PRIMARY KEY,
    vendor_code VARCHAR(32) NOT NULL UNIQUE,
    vendor_name VARCHAR(128) NOT NULL,
    contact_email VARCHAR(128) NOT NULL,
    country VARCHAR(64) NOT NULL,
    payment_terms VARCHAR(32) NOT NULL,
    rating DECIMAL(3, 2) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS inventory_items (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sku VARCHAR(32) NOT NULL UNIQUE,
    item_name VARCHAR(128) NOT NULL,
    category VARCHAR(64) NOT NULL,
    quantity_on_hand INT NOT NULL,
    reorder_level INT NOT NULL,
    unit_cost DECIMAL(12, 2) NOT NULL,
    unit_price DECIMAL(12, 2) NOT NULL,
    warehouse_location VARCHAR(64) NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sales_orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    order_number VARCHAR(32) NOT NULL UNIQUE,
    customer_name VARCHAR(128) NOT NULL,
    sku VARCHAR(32) NOT NULL,
    quantity INT NOT NULL,
    unit_price DECIMAL(12, 2) NOT NULL,
    total_amount DECIMAL(14, 2) NOT NULL,
    status ENUM('PENDING', 'CONFIRMED', 'SHIPPED', 'DELIVERED', 'CANCELLED') NOT NULL,
    order_date DATE NOT NULL,
    INDEX idx_sales_sku (sku),
    INDEX idx_sales_date (order_date)
);

CREATE TABLE IF NOT EXISTS purchase_orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    po_number VARCHAR(32) NOT NULL UNIQUE,
    vendor_id INT NOT NULL,
    sku VARCHAR(32) NOT NULL,
    quantity INT NOT NULL,
    unit_cost DECIMAL(12, 2) NOT NULL,
    total_cost DECIMAL(14, 2) NOT NULL,
    status ENUM('DRAFT', 'APPROVED', 'ORDERED', 'RECEIVED', 'CANCELLED') NOT NULL,
    expected_date DATE NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_beta_po_vendor FOREIGN KEY (vendor_id) REFERENCES vendors(id),
    INDEX idx_po_sku (sku),
    INDEX idx_po_vendor (vendor_id)
);

-- -----------------------------------------------------------------------------
-- 4. Least-Privilege Per-Tenant Read-Only MySQL Users
-- Each user can ONLY SELECT from its own assigned tenant database.
-- -----------------------------------------------------------------------------
CREATE USER IF NOT EXISTS 'copilot_ro_alpha'@'%' IDENTIFIED BY 'alpha_ro_pw_2026';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'copilot_ro_alpha'@'%';
GRANT SELECT ON shivaizer_tenant_alpha.* TO 'copilot_ro_alpha'@'%';

CREATE USER IF NOT EXISTS 'copilot_ro_beta'@'%' IDENTIFIED BY 'beta_ro_pw_2026';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'copilot_ro_beta'@'%';
GRANT SELECT ON shivaizer_tenant_beta.* TO 'copilot_ro_beta'@'%';

FLUSH PRIVILEGES;
