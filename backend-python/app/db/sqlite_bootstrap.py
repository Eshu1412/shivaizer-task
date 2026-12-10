"""Isolated local SQLite bootstrapper mirroring the MySQL schema and seed dataset."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

DEMO_PASSWORD_HASH = "$2b$12$lBYNz9TE1ivYs2f0piSQHuK68KmDGkdzYtCjtJF6I3QbNXXxJMOeW"

_CONTROL_DDL = """
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    tenant_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'SALES', 'PURCHASE', 'VIEWER')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    question TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('ALLOWED', 'DENIED')),
    denial_reason TEXT,
    planner_mode TEXT NOT NULL,
    tool_name TEXT,
    executed_sql TEXT,
    row_count INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs (tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs (username);
"""

_TENANT_DDL = """
CREATE TABLE IF NOT EXISTS vendors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_code TEXT NOT NULL UNIQUE,
    vendor_name TEXT NOT NULL,
    contact_email TEXT NOT NULL,
    country TEXT NOT NULL,
    payment_terms TEXT NOT NULL,
    rating REAL NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS inventory_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    item_name TEXT NOT NULL,
    category TEXT NOT NULL,
    quantity_on_hand INTEGER NOT NULL,
    reorder_level INTEGER NOT NULL,
    unit_cost REAL NOT NULL,
    unit_price REAL NOT NULL,
    warehouse_location TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sales_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_number TEXT NOT NULL UNIQUE,
    customer_name TEXT NOT NULL,
    sku TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    unit_price REAL NOT NULL,
    total_amount REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING', 'CONFIRMED', 'SHIPPED', 'DELIVERED', 'CANCELLED')),
    order_date TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sales_sku ON sales_orders (sku);
CREATE INDEX IF NOT EXISTS idx_sales_date ON sales_orders (order_date);

CREATE TABLE IF NOT EXISTS purchase_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    po_number TEXT NOT NULL UNIQUE,
    vendor_id INTEGER NOT NULL,
    sku TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    unit_cost REAL NOT NULL,
    total_cost REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('DRAFT', 'APPROVED', 'ORDERED', 'RECEIVED', 'CANCELLED')),
    expected_date TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (vendor_id) REFERENCES vendors(id)
);

CREATE INDEX IF NOT EXISTS idx_po_sku ON purchase_orders (sku);
CREATE INDEX IF NOT EXISTS idx_po_vendor ON purchase_orders (vendor_id);
"""


def _seed_control(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(_CONTROL_DDL)
        conn.execute("PRAGMA foreign_keys = ON")
        with conn:
            conn.executemany(
                "INSERT OR IGNORE INTO tenants (tenant_id, tenant_name, schema_name) VALUES (?, ?, ?)",
                [
                    ("tenant_alpha", "Acme Manufacturing", "shivaizer_tenant_alpha"),
                    ("tenant_beta", "Beacon Logistics", "shivaizer_tenant_beta"),
                ],
            )
            users = [
                ("alpha_admin", DEMO_PASSWORD_HASH, "Aarav Mehta (Alpha Admin)", "tenant_alpha", "ADMIN", 1),
                ("alpha_sales", DEMO_PASSWORD_HASH, "Priya Nair (Alpha Sales)", "tenant_alpha", "SALES", 1),
                ("alpha_purchase", DEMO_PASSWORD_HASH, "Rohan Kulkarni (Alpha Purchase)", "tenant_alpha", "PURCHASE", 1),
                ("alpha_viewer", DEMO_PASSWORD_HASH, "Neha Kapoor (Alpha Viewer)", "tenant_alpha", "VIEWER", 1),
                ("beta_admin", DEMO_PASSWORD_HASH, "Elena Brooks (Beta Admin)", "tenant_beta", "ADMIN", 1),
                ("beta_sales", DEMO_PASSWORD_HASH, "Marcus Vance (Beta Sales)", "tenant_beta", "SALES", 1),
                ("beta_purchase", DEMO_PASSWORD_HASH, "Sophia Chen (Beta Purchase)", "tenant_beta", "PURCHASE", 1),
                ("beta_viewer", DEMO_PASSWORD_HASH, "Liam OConnor (Beta Viewer)", "tenant_beta", "VIEWER", 1),
            ]
            conn.executemany(
                """
                INSERT OR IGNORE INTO users (username, password_hash, full_name, tenant_id, role, is_active)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                users,
            )


def _seed_tenant(
    path: Path,
    vendors: list[tuple[Any, ...]],
    inventory: list[tuple[Any, ...]],
    sales: list[tuple[Any, ...]],
    purchases: list[tuple[Any, ...]],
) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(_TENANT_DDL)
        conn.execute("PRAGMA foreign_keys = ON")
        with conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO vendors
                (id, vendor_code, vendor_name, contact_email, country, payment_terms, rating)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                vendors,
            )
            conn.executemany(
                """
                INSERT OR IGNORE INTO inventory_items
                (id, sku, item_name, category, quantity_on_hand, reorder_level, unit_cost, unit_price, warehouse_location)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                inventory,
            )
            conn.executemany(
                """
                INSERT OR IGNORE INTO sales_orders
                (id, order_number, customer_name, sku, quantity, unit_price, total_amount, status, order_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sales,
            )
            conn.executemany(
                """
                INSERT OR IGNORE INTO purchase_orders
                (id, po_number, vendor_id, sku, quantity, unit_cost, total_cost, status, expected_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                purchases,
            )


def ensure_sqlite_databases(control_path: Path, alpha_path: Path, beta_path: Path) -> None:
    """Create and idempotently seed the 3 isolated SQLite database files (25 rows/table/tenant)."""
    _seed_control(control_path)

    alpha_vendors = [
        (1, "V-ALPHA-01", "Vendor Alpha Precision Metals", "ap@alphametals.example", "India", "NET-30", 4.85),
        (2, "V-ALPHA-02", "Vendor Alpha Servo Systems", "orders@alphaservo.example", "Germany", "NET-45", 4.70),
        (3, "V-ALPHA-03", "Vendor Alpha Polymer Works", "sales@alphapolymer.example", "India", "NET-30", 4.55),
        (4, "V-ALPHA-04", "Vendor Alpha Optics & Sensors", "supply@alphaoptics.example", "Japan", "NET-60", 4.92),
        (5, "V-ALPHA-05", "Vendor Alpha Industrial Valves", "quotes@alphavalves.example", "USA", "NET-30", 4.40),
        (6, "V-ALPHA-06", "Vendor Alpha Fasteners Corp", "billing@alphafast.example", "India", "NET-15", 4.65),
        (7, "V-ALPHA-07", "Vendor Alpha Thermal Controls", "desk@alphathermal.example", "Germany", "NET-45", 4.78),
        (8, "V-ALPHA-08", "Vendor Alpha Alloy Foundries", "foundry@alphaalloy.example", "India", "NET-30", 4.50),
        (9, "V-ALPHA-09", "Vendor Alpha Wiring Harnesses", "harness@alphawire.example", "Taiwan", "NET-30", 4.60),
        (10, "V-ALPHA-10", "Vendor Alpha Packaging Co", "pack@alphapack.example", "India", "NET-15", 4.35),
        (11, "V-ALPHA-11", "Vendor Alpha Linear Motion", "motion@alphalinear.example", "Switzerland", "NET-45", 4.89),
        (12, "V-ALPHA-12", "Vendor Alpha Hydraulic Pumps", "hydro@alphapumps.example", "Italy", "NET-30", 4.63),
        (13, "V-ALPHA-13", "Vendor Alpha Carbon Composites", "sales@alphacarbon.example", "India", "NET-30", 4.74),
        (14, "V-ALPHA-14", "Vendor Alpha Microcontrollers", "chips@alphamcu.example", "South Korea", "NET-60", 4.81),
        (15, "V-ALPHA-15", "Vendor Alpha Bearing Works", "bearings@alphabear.example", "Sweden", "NET-45", 4.86),
        (16, "V-ALPHA-16", "Vendor Alpha Sheet Stamping", "stamp@alphastamp.example", "India", "NET-30", 4.48),
        (17, "V-ALPHA-17", "Vendor Alpha Pneumatic Actuators", "air@alphaactuate.example", "Germany", "NET-30", 4.69),
        (18, "V-ALPHA-18", "Vendor Alpha Surface Coatings", "coat@alphacoat.example", "India", "NET-15", 4.44),
        (19, "V-ALPHA-19", "Vendor Alpha Power Supplies", "psu@alphapower.example", "Taiwan", "NET-30", 4.71),
        (20, "V-ALPHA-20", "Vendor Alpha Calibration Labs", "cal@alphalab.example", "UK", "NET-30", 4.88),
        (21, "V-ALPHA-21", "Vendor Alpha Tooling Carbide", "carbide@alphatools.example", "Japan", "NET-45", 4.79),
        (22, "V-ALPHA-22", "Vendor Alpha Cooling Fans", "fans@alphacool.example", "China", "NET-30", 4.38),
        (23, "V-ALPHA-23", "Vendor Alpha Gearboxes Ltd", "gears@alphagear.example", "Germany", "NET-60", 4.84),
        (24, "V-ALPHA-24", "Vendor Alpha Safety Relays", "relay@alphasafety.example", "France", "NET-30", 4.66),
        (25, "V-ALPHA-25", "Vendor Alpha Forged Flanges", "flange@alphaforge.example", "India", "NET-15", 4.52),
    ]
    alpha_inventory = [
        (1, "SKU-A-101", "CNC Titanium Spindle Shaft", "Machining", 14, 25, 185.0, 295.0, "Alpha-Pune-W1"),
        (2, "SKU-A-102", "Brushless 48V Servo Motor", "Automation", 42, 20, 210.0, 340.0, "Alpha-Pune-W1"),
        (3, "SKU-A-103", "High-Temp PEEK Gasket Set", "Seals", 18, 30, 24.5, 49.0, "Alpha-Pune-W2"),
        (4, "SKU-A-104", "Laser Optical Proximity Sensor", "Sensors", 9, 15, 92.0, 158.0, "Alpha-Chennai-W1"),
        (5, "SKU-A-105", "Pneumatic Solenoid Valve 3/2", "Hydraulics", 65, 25, 44.0, 79.0, "Alpha-Chennai-W1"),
        (6, "SKU-A-106", "M8 Grade-12.9 Hex Bolt Pack", "Fasteners", 240, 80, 11.0, 22.5, "Alpha-Pune-W2"),
        (7, "SKU-A-107", "PID Digital Thermal Controller", "Controls", 12, 18, 128.0, 215.0, "Alpha-Pune-W1"),
        (8, "SKU-A-108", "6061-T6 Extruded Rail 2m", "Structural", 54, 20, 58.0, 96.0, "Alpha-Chennai-W2"),
        (9, "SKU-A-109", "Shielded CAN-Bus Harness 5m", "Electrical", 29, 30, 31.0, 59.0, "Alpha-Pune-W2"),
        (10, "SKU-A-110", "Anti-Static Export Crate Kit", "Packaging", 110, 40, 16.5, 32.0, "Alpha-Chennai-W2"),
        (11, "SKU-A-111", "Precision Ball Screw 800mm", "Machining", 11, 20, 240.0, 390.0, "Alpha-Pune-W1"),
        (12, "SKU-A-112", "Variable Displacement Vane Pump", "Hydraulics", 8, 14, 315.0, 510.0, "Alpha-Chennai-W1"),
        (13, "SKU-A-113", "Woven Carbon Gantry Plate 12mm", "Structural", 26, 15, 145.0, 245.0, "Alpha-Pune-W1"),
        (14, "SKU-A-114", "Industrial ARM PLC Core Module", "Controls", 15, 22, 175.0, 290.0, "Alpha-Bangalore-W1"),
        (15, "SKU-A-115", "Ceramic Hybrid Angular Bearing", "Machining", 38, 25, 64.0, 112.0, "Alpha-Pune-W2"),
        (16, "SKU-A-116", "Laser-Cut SS316 Enclosure Shell", "Structural", 19, 16, 88.0, 150.0, "Alpha-Chennai-W2"),
        (17, "SKU-A-117", "Double-Acting Air Cylinder 50mm", "Hydraulics", 44, 20, 76.0, 134.0, "Alpha-Chennai-W1"),
        (18, "SKU-A-118", "Anodized Heat Sink Extrusion", "Controls", 95, 35, 19.0, 36.0, "Alpha-Bangalore-W1"),
        (19, "SKU-A-119", "24V 20A DIN-Rail Power Supply", "Electrical", 21, 24, 68.0, 118.0, "Alpha-Bangalore-W1"),
        (20, "SKU-A-120", "Absolute Magnetic Rotary Encoder", "Sensors", 13, 18, 114.0, 195.0, "Alpha-Pune-W1"),
        (21, "SKU-A-121", "Solid Carbide 4-Flute Endmill", "Machining", 72, 30, 34.0, 62.0, "Alpha-Pune-W2"),
        (22, "SKU-A-122", "IP67 Brushless Cabinet Blower", "Controls", 48, 20, 29.0, 54.0, "Alpha-Bangalore-W1"),
        (23, "SKU-A-123", "Planetary Reducer Gearbox 10:1", "Automation", 6, 12, 265.0, 435.0, "Alpha-Pune-W1"),
        (24, "SKU-A-124", "Dual-Channel E-Stop Safety Relay", "Electrical", 33, 20, 52.0, 92.0, "Alpha-Bangalore-W1"),
        (25, "SKU-A-125", "Forged Stainless DN50 Flange", "Fasteners", 85, 40, 27.0, 51.0, "Alpha-Chennai-W2"),
    ]
    alpha_sales = [
        (1, "SO-A-2001", "Alpha Customer Bharat Robotics", "SKU-A-102", 12, 340.0, 4080.0, "DELIVERED", "2026-11-03"),
        (2, "SO-A-2002", "Alpha Customer Apex Turbines", "SKU-A-101", 18, 295.0, 5310.0, "SHIPPED", "2026-11-08"),
        (3, "SO-A-2003", "Alpha Customer Tata Automation", "SKU-A-104", 25, 158.0, 3950.0, "DELIVERED", "2026-11-12"),
        (4, "SO-A-2004", "Alpha Customer Kalyani Forge", "SKU-A-107", 15, 215.0, 3225.0, "CONFIRMED", "2026-11-16"),
        (5, "SO-A-2005", "Alpha Customer Deccan Mobility", "SKU-A-105", 30, 79.0, 2370.0, "SHIPPED", "2026-11-19"),
        (6, "SO-A-2006", "Alpha Customer Bharat Robotics", "SKU-A-101", 20, 295.0, 5900.0, "CONFIRMED", "2026-11-22"),
        (7, "SO-A-2007", "Alpha Customer Hindalco Systems", "SKU-A-108", 40, 96.0, 3840.0, "PENDING", "2026-11-26"),
        (8, "SO-A-2008", "Alpha Customer Apex Turbines", "SKU-A-103", 50, 49.0, 2450.0, "DELIVERED", "2026-11-29"),
        (9, "SO-A-2009", "Alpha Customer Kirloskar Drives", "SKU-A-109", 35, 59.0, 2065.0, "PENDING", "2026-12-02"),
        (10, "SO-A-2010", "Alpha Customer Tata Automation", "SKU-A-106", 60, 22.5, 1350.0, "CANCELLED", "2026-12-04"),
        (11, "SO-A-2011", "Alpha Customer Godrej Aerospace", "SKU-A-111", 14, 390.0, 5460.0, "DELIVERED", "2026-09-14"),
        (12, "SO-A-2012", "Alpha Customer Mahindra Controls", "SKU-A-114", 16, 290.0, 4640.0, "DELIVERED", "2026-09-23"),
        (13, "SO-A-2013", "Alpha Customer Bharat Robotics", "SKU-A-123", 10, 435.0, 4350.0, "SHIPPED", "2026-10-04"),
        (14, "SO-A-2014", "Alpha Customer Larsen Precision", "SKU-A-112", 9, 510.0, 4590.0, "DELIVERED", "2026-10-11"),
        (15, "SO-A-2015", "Alpha Customer Kalyani Forge", "SKU-A-115", 28, 112.0, 3136.0, "CONFIRMED", "2026-10-19"),
        (16, "SO-A-2016", "Alpha Customer Deccan Mobility", "SKU-A-117", 22, 134.0, 2948.0, "DELIVERED", "2026-10-27"),
        (17, "SO-A-2017", "Alpha Customer Godrej Aerospace", "SKU-A-113", 18, 245.0, 4410.0, "SHIPPED", "2026-11-05"),
        (18, "SO-A-2018", "Alpha Customer Kirloskar Drives", "SKU-A-119", 24, 118.0, 2832.0, "DELIVERED", "2026-11-14"),
        (19, "SO-A-2019", "Alpha Customer Hindalco Systems", "SKU-A-116", 20, 150.0, 3000.0, "CONFIRMED", "2026-11-24"),
        (20, "SO-A-2020", "Alpha Customer Larsen Precision", "SKU-A-120", 12, 195.0, 2340.0, "SHIPPED", "2026-11-28"),
        (21, "SO-A-2021", "Alpha Customer Mahindra Controls", "SKU-A-124", 30, 92.0, 2760.0, "DELIVERED", "2026-12-01"),
        (22, "SO-A-2022", "Alpha Customer Apex Turbines", "SKU-A-121", 45, 62.0, 2790.0, "PENDING", "2026-12-03"),
        (23, "SO-A-2023", "Alpha Customer Bharat Robotics", "SKU-A-118", 50, 36.0, 1800.0, "CONFIRMED", "2026-12-05"),
        (24, "SO-A-2024", "Alpha Customer Tata Automation", "SKU-A-122", 35, 54.0, 1890.0, "PENDING", "2026-12-06"),
        (25, "SO-A-2025", "Alpha Customer Deccan Mobility", "SKU-A-125", 40, 51.0, 2040.0, "CANCELLED", "2026-12-07"),
    ]
    alpha_purchases = [
        (1, "PO-A-3001", 1, "SKU-A-101", 30, 185.0, 5550.0, "ORDERED", "2026-12-15"),
        (2, "PO-A-3002", 2, "SKU-A-102", 25, 210.0, 5250.0, "RECEIVED", "2026-11-20"),
        (3, "PO-A-3003", 3, "SKU-A-103", 80, 24.5, 1960.0, "APPROVED", "2026-12-18"),
        (4, "PO-A-3004", 4, "SKU-A-104", 40, 92.0, 3680.0, "ORDERED", "2026-12-14"),
        (5, "PO-A-3005", 5, "SKU-A-105", 50, 44.0, 2200.0, "RECEIVED", "2026-11-25"),
        (6, "PO-A-3006", 6, "SKU-A-106", 150, 11.0, 1650.0, "RECEIVED", "2026-11-28"),
        (7, "PO-A-3007", 7, "SKU-A-107", 25, 128.0, 3200.0, "ORDERED", "2026-12-19"),
        (8, "PO-A-3008", 8, "SKU-A-108", 45, 58.0, 2610.0, "APPROVED", "2026-12-22"),
        (9, "PO-A-3009", 9, "SKU-A-109", 60, 31.0, 1860.0, "DRAFT", "2026-12-27"),
        (10, "PO-A-3010", 10, "SKU-A-110", 90, 16.5, 1485.0, "CANCELLED", "2026-12-10"),
        (11, "PO-A-3011", 11, "SKU-A-111", 20, 240.0, 4800.0, "ORDERED", "2026-12-16"),
        (12, "PO-A-3012", 12, "SKU-A-112", 15, 315.0, 4725.0, "ORDERED", "2026-12-21"),
        (13, "PO-A-3013", 13, "SKU-A-113", 30, 145.0, 4350.0, "RECEIVED", "2026-10-30"),
        (14, "PO-A-3014", 14, "SKU-A-114", 35, 175.0, 6125.0, "APPROVED", "2026-12-24"),
        (15, "PO-A-3015", 15, "SKU-A-115", 50, 64.0, 3200.0, "RECEIVED", "2026-11-12"),
        (16, "PO-A-3016", 16, "SKU-A-116", 40, 88.0, 3520.0, "RECEIVED", "2026-11-18"),
        (17, "PO-A-3017", 17, "SKU-A-117", 35, 76.0, 2660.0, "ORDERED", "2026-12-20"),
        (18, "PO-A-3018", 18, "SKU-A-118", 100, 19.0, 1900.0, "RECEIVED", "2026-11-05"),
        (19, "PO-A-3019", 19, "SKU-A-119", 40, 68.0, 2720.0, "APPROVED", "2026-12-23"),
        (20, "PO-A-3020", 20, "SKU-A-120", 25, 114.0, 2850.0, "ORDERED", "2026-12-17"),
        (21, "PO-A-3021", 21, "SKU-A-121", 70, 34.0, 2380.0, "RECEIVED", "2026-11-29"),
        (22, "PO-A-3022", 22, "SKU-A-122", 60, 29.0, 1740.0, "DRAFT", "2026-12-29"),
        (23, "PO-A-3023", 23, "SKU-A-123", 18, 265.0, 4770.0, "ORDERED", "2026-12-18"),
        (24, "PO-A-3024", 24, "SKU-A-124", 45, 52.0, 2340.0, "APPROVED", "2026-12-26"),
        (25, "PO-A-3025", 25, "SKU-A-125", 80, 27.0, 2160.0, "CANCELLED", "2026-12-09"),
    ]
    _seed_tenant(alpha_path, alpha_vendors, alpha_inventory, alpha_sales, alpha_purchases)

    beta_vendors = [
        (1, "V-BETA-01", "Vendor Beta Freight Packaging", "ap@betapack.example", "USA", "NET-30", 4.75),
        (2, "V-BETA-02", "Vendor Beta RFID & Barcodes", "orders@betarfid.example", "USA", "NET-45", 4.88),
        (3, "V-BETA-03", "Vendor Beta ColdChain Units", "supply@betacold.example", "Canada", "NET-60", 4.62),
        (4, "V-BETA-04", "Vendor Beta Pallet Robotics", "sales@betarobots.example", "Netherlands", "NET-45", 4.91),
        (5, "V-BETA-05", "Vendor Beta Fleet Telematics", "ops@betatelematics.example", "UK", "NET-30", 4.55),
        (6, "V-BETA-06", "Vendor Beta Dock Levelers", "dock@betadock.example", "USA", "NET-30", 4.42),
        (7, "V-BETA-07", "Vendor Beta Thermal Labels", "labels@betalabels.example", "Mexico", "NET-15", 4.68),
        (8, "V-BETA-08", "Vendor Beta Lithium Batteries", "power@betabattery.example", "South Korea", "NET-45", 4.80),
        (9, "V-BETA-09", "Vendor Beta Security Seals", "seals@betaseals.example", "USA", "NET-15", 4.49),
        (10, "V-BETA-10", "Vendor Beta Conveyor Rollers", "parts@betaconvey.example", "Germany", "NET-30", 4.72),
        (11, "V-BETA-11", "Vendor Beta Sortation Belts", "belts@betasort.example", "Germany", "NET-45", 4.83),
        (12, "V-BETA-12", "Vendor Beta Smart Scales", "scales@betascale.example", "USA", "NET-30", 4.64),
        (13, "V-BETA-13", "Vendor Beta Air Freight Containers", "uld@betaair.example", "Singapore", "NET-60", 4.77),
        (14, "V-BETA-14", "Vendor Beta Handheld Scanners", "scan@betahandheld.example", "Japan", "NET-30", 4.90),
        (15, "V-BETA-15", "Vendor Beta Cryo Data Loggers", "cryo@betacryo.example", "Switzerland", "NET-45", 4.86),
        (16, "V-BETA-16", "Vendor Beta Forklift Attachments", "lift@betalift.example", "USA", "NET-30", 4.51),
        (17, "V-BETA-17", "Vendor Beta Racking Steelworks", "rack@betarack.example", "Canada", "NET-30", 4.58),
        (18, "V-BETA-18", "Vendor Beta Fleet Dashcams", "cam@betacam.example", "UK", "NET-30", 4.67),
        (19, "V-BETA-19", "Vendor Beta Eco Pallets", "pallet@betapallets.example", "Mexico", "NET-15", 4.46),
        (20, "V-BETA-20", "Vendor Beta Automated Strappers", "strap@betastrap.example", "Italy", "NET-45", 4.74),
        (21, "V-BETA-21", "Vendor Beta Yard Gate Readers", "gate@betagate.example", "USA", "NET-30", 4.79),
        (22, "V-BETA-22", "Vendor Beta Cushion Dunnage", "dunnage@betacushion.example", "USA", "NET-15", 4.41),
        (23, "V-BETA-23", "Vendor Beta Warehouse Lighting", "led@betalight.example", "Netherlands", "NET-30", 4.65),
        (24, "V-BETA-24", "Vendor Beta Dock Restraints", "safety@betadocklock.example", "Canada", "NET-30", 4.71),
        (25, "V-BETA-25", "Vendor Beta Fleet Tire Sensors", "tpms@betatire.example", "Germany", "NET-30", 4.60),
    ]
    beta_inventory = [
        (1, "SKU-B-201", "UHF RFID Pallet Scanner Gate", "Tracking", 7, 12, 420.0, 690.0, "Beta-Chicago-H1"),
        (2, "SKU-B-202", "Insulated Pharma Shipping Pod", "ColdChain", 22, 15, 165.0, 275.0, "Beta-Newark-H2"),
        (3, "SKU-B-203", "Autonomous Forklift LiDAR Kit", "Robotics", 5, 10, 610.0, 980.0, "Beta-Chicago-H1"),
        (4, "SKU-B-204", "GPS Cargo Container Tracker", "Telematics", 38, 20, 72.0, 129.0, "Beta-Dallas-H1"),
        (5, "SKU-B-205", "4x6 Direct Thermal Label Roll", "Consumables", 190, 60, 8.5, 16.0, "Beta-Dallas-H2"),
        (6, "SKU-B-206", "48V LiFePO4 Pallet Jack Pack", "Power", 11, 16, 310.0, 515.0, "Beta-Newark-H1"),
        (7, "SKU-B-207", "Tamper-Evident Bolt Seal Pack", "Security", 310, 100, 14.0, 28.0, "Beta-Dallas-H2"),
        (8, "SKU-B-208", "Gravity Roller Conveyor 3m", "Handling", 16, 14, 145.0, 240.0, "Beta-Chicago-H2"),
        (9, "SKU-B-209", "Heavy-Duty Stretch Film Case", "Packaging", 28, 35, 36.0, 64.0, "Beta-Newark-H2"),
        (10, "SKU-B-210", "Hydraulic Dock Bumper Guard", "Dock", 44, 15, 52.0, 94.0, "Beta-Chicago-H2"),
        (11, "SKU-B-211", "High-Speed Cross-Belt Module", "Handling", 9, 14, 480.0, 790.0, "Beta-Chicago-H1"),
        (12, "SKU-B-212", "Digital Pallet Floor Scale 2T", "Handling", 14, 10, 290.0, 475.0, "Beta-Dallas-H1"),
        (13, "SKU-B-213", "Collapsible Air ULD Container", "Packaging", 6, 10, 540.0, 880.0, "Beta-Newark-H1"),
        (14, "SKU-B-214", "Rugged 2D Ring Barcode Scanner", "Tracking", 19, 24, 135.0, 225.0, "Beta-Chicago-H2"),
        (15, "SKU-B-215", "USB-C Cryo Temp Data Logger", "ColdChain", 62, 30, 28.0, 52.0, "Beta-Newark-H2"),
        (16, "SKU-B-216", "Hydraulic Drum Clamp Attachment", "Handling", 12, 10, 230.0, 385.0, "Beta-Dallas-H1"),
        (17, "SKU-B-217", "Teardrop Pallet Rack Upright 4m", "Dock", 48, 20, 115.0, 192.0, "Beta-Chicago-H2"),
        (18, "SKU-B-218", "Dual-Lens AI Fleet Dashcam Kit", "Telematics", 17, 20, 155.0, 265.0, "Beta-Dallas-H1"),
        (19, "SKU-B-219", "Recycled HDPE Export Pallet", "Packaging", 140, 50, 22.0, 41.0, "Beta-Dallas-H2"),
        (20, "SKU-B-220", "Automatic PET Strapping Head", "Packaging", 8, 12, 340.0, 560.0, "Beta-Newark-H1"),
        (21, "SKU-B-221", "ANPR Yard Gate Camera Terminal", "Security", 10, 12, 380.0, 625.0, "Beta-Chicago-H1"),
        (22, "SKU-B-222", "Inflatable Air Dunnage Bag Pack", "Packaging", 115, 45, 18.0, 34.0, "Beta-Dallas-H2"),
        (23, "SKU-B-223", "Motion-Sensing Highbay LED 150W", "Dock", 52, 25, 64.0, 110.0, "Beta-Newark-H2"),
        (24, "SKU-B-224", "Automatic Trailer Wheel Chock", "Dock", 13, 16, 275.0, 450.0, "Beta-Chicago-H2"),
        (25, "SKU-B-225", "BLE Trailer Tire Pressure Kit", "Telematics", 34, 20, 86.0, 148.0, "Beta-Dallas-H1"),
    ]
    beta_sales = [
        (1, "SO-B-4001", "Beta Customer NorthStar Freight", "SKU-B-201", 6, 690.0, 4140.0, "DELIVERED", "2026-11-04"),
        (2, "SO-B-4002", "Beta Customer MedLine ColdHub", "SKU-B-202", 24, 275.0, 6600.0, "SHIPPED", "2026-11-09"),
        (3, "SO-B-4003", "Beta Customer HarborPort Ops", "SKU-B-203", 5, 980.0, 4900.0, "CONFIRMED", "2026-11-14"),
        (4, "SO-B-4004", "Beta Customer SwiftParcel Inc", "SKU-B-204", 45, 129.0, 5805.0, "DELIVERED", "2026-11-18"),
        (5, "SO-B-4005", "Beta Customer Atlantic Cargo", "SKU-B-206", 10, 515.0, 5150.0, "SHIPPED", "2026-11-21"),
        (6, "SO-B-4006", "Beta Customer MedLine ColdHub", "SKU-B-205", 80, 16.0, 1280.0, "DELIVERED", "2026-11-24"),
        (7, "SO-B-4007", "Beta Customer NorthStar Freight", "SKU-B-208", 12, 240.0, 2880.0, "PENDING", "2026-11-28"),
        (8, "SO-B-4008", "Beta Customer HarborPort Ops", "SKU-B-207", 90, 28.0, 2520.0, "CONFIRMED", "2026-12-01"),
        (9, "SO-B-4009", "Beta Customer SwiftParcel Inc", "SKU-B-209", 40, 64.0, 2560.0, "PENDING", "2026-12-03"),
        (10, "SO-B-4010", "Beta Customer Atlantic Cargo", "SKU-B-210", 15, 94.0, 1410.0, "CANCELLED", "2026-12-05"),
        (11, "SO-B-4011", "Beta Customer Glacier Pharma", "SKU-B-215", 50, 52.0, 2600.0, "DELIVERED", "2026-09-12"),
        (12, "SO-B-4012", "Beta Customer Summit Fulfillment", "SKU-B-211", 8, 790.0, 6320.0, "DELIVERED", "2026-09-21"),
        (13, "SO-B-4013", "Beta Customer Pacific Intermodal", "SKU-B-213", 6, 880.0, 5280.0, "SHIPPED", "2026-10-02"),
        (14, "SO-B-4014", "Beta Customer NorthStar Freight", "SKU-B-214", 18, 225.0, 4050.0, "DELIVERED", "2026-10-14"),
        (15, "SO-B-4015", "Beta Customer Summit Fulfillment", "SKU-B-212", 10, 475.0, 4750.0, "CONFIRMED", "2026-10-22"),
        (16, "SO-B-4016", "Beta Customer SwiftParcel Inc", "SKU-B-218", 14, 265.0, 3710.0, "DELIVERED", "2026-10-29"),
        (17, "SO-B-4017", "Beta Customer HarborPort Ops", "SKU-B-221", 7, 625.0, 4375.0, "SHIPPED", "2026-11-06"),
        (18, "SO-B-4018", "Beta Customer Glacier Pharma", "SKU-B-219", 80, 41.0, 3280.0, "DELIVERED", "2026-11-15"),
        (19, "SO-B-4019", "Beta Customer Pacific Intermodal", "SKU-B-220", 9, 560.0, 5040.0, "CONFIRMED", "2026-11-23"),
        (20, "SO-B-4020", "Beta Customer Atlantic Cargo", "SKU-B-224", 10, 450.0, 4500.0, "SHIPPED", "2026-11-27"),
        (21, "SO-B-4021", "Beta Customer Summit Fulfillment", "SKU-B-217", 20, 192.0, 3840.0, "DELIVERED", "2026-12-01"),
        (22, "SO-B-4022", "Beta Customer MedLine ColdHub", "SKU-B-222", 65, 34.0, 2210.0, "PENDING", "2026-12-03"),
        (23, "SO-B-4023", "Beta Customer NorthStar Freight", "SKU-B-225", 22, 148.0, 3256.0, "CONFIRMED", "2026-12-04"),
        (24, "SO-B-4024", "Beta Customer Glacier Pharma", "SKU-B-223", 30, 110.0, 3300.0, "PENDING", "2026-12-06"),
        (25, "SO-B-4025", "Beta Customer Pacific Intermodal", "SKU-B-216", 10, 385.0, 3850.0, "CANCELLED", "2026-12-07"),
    ]
    beta_purchases = [
        (1, "PO-B-5001", 2, "SKU-B-201", 15, 420.0, 6300.0, "ORDERED", "2026-12-16"),
        (2, "PO-B-5002", 3, "SKU-B-202", 30, 165.0, 4950.0, "RECEIVED", "2026-11-22"),
        (3, "PO-B-5003", 4, "SKU-B-203", 8, 610.0, 4880.0, "APPROVED", "2026-12-20"),
        (4, "PO-B-5004", 5, "SKU-B-204", 50, 72.0, 3600.0, "RECEIVED", "2026-11-26"),
        (5, "PO-B-5005", 7, "SKU-B-205", 120, 8.5, 1020.0, "RECEIVED", "2026-11-29"),
        (6, "PO-B-5006", 8, "SKU-B-206", 20, 310.0, 6200.0, "ORDERED", "2026-12-17"),
        (7, "PO-B-5007", 9, "SKU-B-207", 160, 14.0, 2240.0, "APPROVED", "2026-12-21"),
        (8, "PO-B-5008", 10, "SKU-B-208", 25, 145.0, 3625.0, "ORDERED", "2026-12-23"),
        (9, "PO-B-5009", 1, "SKU-B-209", 60, 36.0, 2160.0, "DRAFT", "2026-12-28"),
        (10, "PO-B-5010", 6, "SKU-B-210", 20, 52.0, 1040.0, "CANCELLED", "2026-12-11"),
        (11, "PO-B-5011", 11, "SKU-B-211", 14, 480.0, 6720.0, "ORDERED", "2026-12-18"),
        (12, "PO-B-5012", 12, "SKU-B-212", 12, 290.0, 3480.0, "RECEIVED", "2026-11-08"),
        (13, "PO-B-5013", 13, "SKU-B-213", 10, 540.0, 5400.0, "ORDERED", "2026-12-19"),
        (14, "PO-B-5014", 14, "SKU-B-214", 30, 135.0, 4050.0, "APPROVED", "2026-12-22"),
        (15, "PO-B-5015", 15, "SKU-B-215", 80, 28.0, 2240.0, "RECEIVED", "2026-11-15"),
        (16, "PO-B-5016", 16, "SKU-B-216", 15, 230.0, 3450.0, "RECEIVED", "2026-11-24"),
        (17, "PO-B-5017", 17, "SKU-B-217", 40, 115.0, 4600.0, "ORDERED", "2026-12-24"),
        (18, "PO-B-5018", 18, "SKU-B-218", 25, 155.0, 3875.0, "APPROVED", "2026-12-25"),
        (19, "PO-B-5019", 19, "SKU-B-219", 110, 22.0, 2420.0, "RECEIVED", "2026-11-19"),
        (20, "PO-B-5020", 20, "SKU-B-220", 12, 340.0, 4080.0, "ORDERED", "2026-12-21"),
        (21, "PO-B-5021", 21, "SKU-B-221", 14, 380.0, 5320.0, "APPROVED", "2026-12-26"),
        (22, "PO-B-5022", 22, "SKU-B-222", 90, 18.0, 1620.0, "RECEIVED", "2026-11-27"),
        (23, "PO-B-5023", 23, "SKU-B-223", 45, 64.0, 2880.0, "DRAFT", "2026-12-30"),
        (24, "PO-B-5024", 24, "SKU-B-224", 16, 275.0, 4400.0, "ORDERED", "2026-12-20"),
        (25, "PO-B-5025", 25, "SKU-B-225", 30, 86.0, 2580.0, "CANCELLED", "2026-12-10"),
    ]
    _seed_tenant(beta_path, beta_vendors, beta_inventory, beta_sales, beta_purchases)
