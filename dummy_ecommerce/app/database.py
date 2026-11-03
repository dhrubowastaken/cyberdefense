"""
ApexMart SQLite Database & Data Seeder
=====================================
Manages persistent storage for users, products, orders, and sensitive customer records.
Automatically pre-seeds with sample business data on startup.
"""

import sqlite3
from typing import Any
from pathlib import Path
from dummy_ecommerce.app.config import DB_PATH


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize database tables and pre-seed initial dummy data."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Users Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'customer',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 2. Products Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL,
            description TEXT NOT NULL,
            stock INTEGER NOT NULL DEFAULT 50,
            image_url TEXT NOT NULL
        )
    """)

    # 3. Orders Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            product_name TEXT NOT NULL,
            amount REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'DELIVERED',
            shipping_address TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # 4. Sensitive Customer PII Table (Target for Data Exfiltration attack demo)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sensitive_customer_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            credit_card_mask TEXT NOT NULL,
            ssn_last4 TEXT NOT NULL,
            billing_address TEXT NOT NULL,
            account_balance REAL NOT NULL
        )
    """)

    # Check if already seeded
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        _seed_data(cursor)

    conn.commit()
    conn.close()


def _seed_data(cursor: sqlite3.Cursor) -> None:
    # Seed Users (Realistic usernames for brute force)
    users = [
        ("admin", "AdminPass2026!", "Apex Administrator", "admin@apexmart.internal", "admin"),
        ("security_officer", "SecOps#99", "Sarah Connor", "secops@apexmart.internal", "admin"),
        ("john_doe", "password123", "Johnathan Doe", "john@example.com", "customer"),
        ("alice_smith", "secret999", "Alice Smith", "alice@example.com", "customer"),
        ("dev_test", "developer1", "Demo Developer", "dev@apexmart.internal", "customer"),
    ]
    cursor.executemany(
        "INSERT INTO users (username, password, full_name, email, role) VALUES (?, ?, ?, ?, ?)",
        users,
    )

    # Seed Products
    products = [
        ("Quantum-X Neural Processor", "Hardware", 899.99, "Next-generation 128-core neuromorphic processing unit for local AI inference.", 14, "https://images.unsplash.com/photo-1591488320449-011701bb6704?w=500&q=80"),
        ("CyberShield Hardware Key 4K", "Security", 129.50, "FIDO2 / U2F biometric encrypted security key with zero-day hardware tamper resistance.", 42, "https://images.unsplash.com/photo-1614064641938-3bbee52942c7?w=500&q=80"),
        ("Titanium Stealth Router AXE", "Networking", 349.00, "Enterprise-grade tri-band WiFi 7 stealth router with wireguard hardware acceleration.", 28, "https://images.unsplash.com/photo-1544716278-ca5e3f4abd8c?w=500&q=80"),
        ("AeroGlow Mechanical Keyboard", "Peripherals", 189.95, "Custom gasket-mounted RGB mechanical keyboard with hot-swappable tactile switches.", 65, "https://images.unsplash.com/photo-1587829741301-dc798b83add3?w=500&q=80"),
        ("ZeroLatency Wireless Mouse", "Peripherals", 89.00, "Ultra-lightweight 49g esports gaming mouse with 32,000 DPI optical sensor.", 80, "https://images.unsplash.com/photo-1615663245857-ac93bb7c39e7?w=500&q=80"),
        ("ApexCore Server Blade V3", "Hardware", 2499.00, "Dual-socket high-density server blade for virtualization and high-throughput workloads.", 8, "https://images.unsplash.com/photo-1558494949-ef010cbdcc31?w=500&q=80"),
    ]
    cursor.executemany(
        "INSERT INTO products (name, category, price, description, stock, image_url) VALUES (?, ?, ?, ?, ?, ?)",
        products,
    )

    # Seed Orders
    orders = [
        (3, "Quantum-X Neural Processor", 899.99, "SHIPPED", "742 Evergreen Terrace, Springfield, OR"),
        (3, "CyberShield Hardware Key 4K", 129.50, "DELIVERED", "742 Evergreen Terrace, Springfield, OR"),
        (4, "AeroGlow Mechanical Keyboard", 189.95, "DELIVERED", "10880 Wilshire Blvd, Los Angeles, CA"),
        (4, "ZeroLatency Wireless Mouse", 89.00, "DELIVERED", "10880 Wilshire Blvd, Los Angeles, CA"),
    ]
    cursor.executemany(
        "INSERT INTO orders (user_id, product_name, amount, status, shipping_address) VALUES (?, ?, ?, ?, ?)",
        orders,
    )

    # Seed Sensitive Customer PII Records (50 realistic records for exfiltration demo)
    first_names = ["James", "Emma", "Liam", "Olivia", "Noah", "Ava", "William", "Sophia", "Lucas", "Mia"]
    last_names = ["Carter", "Johnson", "Vance", "Kowalski", "Chen", "Dubois", "Nakamura", "Morales", "O'Connor", "Schmidt"]
    cities = ["New York, NY", "Austin, TX", "Seattle, WA", "Chicago, IL", "San Francisco, CA"]

    sensitive_records = []
    idx = 1
    for f in first_names:
        for l in last_names[:5]:
            full = f"{f} {l}"
            email = f"{f.lower()}.{l.lower()}@corpmail.com"
            phone = f"+1 (555) {100 + idx:03d}-{2000 + idx:04d}"
            cc = f"4111-XXXX-XXXX-{1000 + idx:04d}"
            ssn = f"{idx % 90 + 10:02d}-{idx % 900 + 100:03d}"
            addr = f"{100 + idx} Market Street, {cities[idx % len(cities)]}"
            bal = round(1500.0 + (idx * 273.45), 2)
            sensitive_records.append((full, email, phone, cc, ssn, addr, bal))
            idx += 1

    cursor.executemany(
        """INSERT INTO sensitive_customer_records 
           (full_name, email, phone, credit_card_mask, ssn_last4, billing_address, account_balance) 
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        sensitive_records,
    )

