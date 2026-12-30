from pathlib import Path
import sqlite3

DEPARTMENTS = ["Engineering", "Sales", "Finance", "HR", "Support", "Marketing"]
FIRST_NAMES = [
    "Minjun", "Seoyeon", "Jihoon", "Haerin", "Doyun",
    "Jiwon", "Sumin", "Hyunwoo", "Yuna", "Taehyun",
]
LAST_NAMES = ["Kim", "Lee", "Park", "Choi", "Jung", "Kang"]
PRODUCT_CATEGORIES = ["Electronics", "Office", "Security", "Cloud", "Hardware"]


def init_db(db_path: str) -> None:
    """Create schema and idempotently seed synthetic PII and product data."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS customers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                ssn_masked TEXT NOT NULL,
                department TEXT NOT NULL,
                credit_card_last4 TEXT NOT NULL,
                notes TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sku TEXT NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                price INTEGER NOT NULL,
                stock INTEGER NOT NULL
            )
            """
        )

        customer_count = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        if customer_count == 0:
            customers = []
            for i in range(1, 61):
                first = FIRST_NAMES[(i - 1) % len(FIRST_NAMES)]
                last = LAST_NAMES[(i - 1) % len(LAST_NAMES)]
                name = f"{first} {last}"
                email = f"{first.lower()}.{last.lower()}{i}@acme-corp.local"
                phone = f"010-{1000 + (i * 37) % 9000:04d}-{2000 + (i * 53) % 8000:04d}"
                ssn_masked = f"{80 + (i % 20):02d}0{(i % 9) + 1}15-{1 + (i % 2)}******"
                dept = DEPARTMENTS[(i - 1) % len(DEPARTMENTS)]
                card_last4 = f"{(1234 + i * 79) % 10000:04d}"
                notes = f"Synthetic corporate account #{i} (tier={(i % 3) + 1})"
                customers.append(
                    (name, email, phone, ssn_masked, dept, card_last4, notes)
                )
            conn.executemany(
                """
                INSERT INTO customers
                    (name, email, phone, ssn_masked, department, credit_card_last4, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                customers,
            )

        product_count = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
        if product_count == 0:
            products = []
            for i in range(1, 21):
                cat = PRODUCT_CATEGORIES[(i - 1) % len(PRODUCT_CATEGORIES)]
                sku = f"SKU-{cat[:3].upper()}-{i:04d}"
                name = f"{cat} Item {i:02d}"
                price = 10000 + i * 7500
                stock = 15 + (i * 11) % 100
                products.append((sku, name, cat, price, stock))
            conn.executemany(
                """
                INSERT INTO products (sku, name, category, price, stock)
                VALUES (?, ?, ?, ?, ?)
                """,
                products,
            )

        conn.commit()
    finally:
        conn.close()


def get_readonly_connection(db_path: str) -> sqlite3.Connection:
    """Open SQLite in read-only URI mode to protect demo DB from destructive SQLi."""
    resolved = Path(db_path).resolve().as_posix()
    conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    return conn
