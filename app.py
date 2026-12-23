"""
StyleLane Inventory Management Cloud Application
Single-file Flask backend supporting:
  - Amazon DynamoDB (AWS mode via Boto3 + IAM Instance Profile)
  - Amazon SNS (automated restock, shipment & RBAC alert publishing)
  - Local Demo Mode (persistent atomic JSON storage in instance/demo_data.json
    with local SNS notification simulation)

Security:
  - Zero hardcoded AWS credentials or access keys.
  - Uses Boto3's default credential provider chain (IAM Role on EC2).
  - Non-secret configuration loaded solely from environment variables.
  - Salted password hashing (Werkzeug) + server-side session RBAC + audit trail.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Configuration & Logging
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_DATA_FILE = INSTANCE_DIR / "demo_data.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] stylelane: %(message)s",
)
logger = logging.getLogger("stylelane")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    JSON_SORT_KEYS=False,
)

# Non-secret AWS & application settings
DATA_MODE_REQUESTED = os.getenv("DATA_MODE", "auto").strip().lower()
AWS_REGION = os.getenv("AWS_REGION", "us-east-1").strip()
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()

TABLE_NAMES = {
    "users": os.getenv("DYNAMODB_USERS_TABLE", "StyleLane_Users").strip(),
    "stores": os.getenv("DYNAMODB_STORES_TABLE", "StyleLane_Stores").strip(),
    "products": os.getenv("DYNAMODB_PRODUCTS_TABLE", "StyleLane_Products").strip(),
    "inventory": os.getenv("DYNAMODB_INVENTORY_TABLE", "StyleLane_Inventory").strip(),
    "shipments": os.getenv("DYNAMODB_SHIPMENTS_TABLE", "StyleLane_Shipments").strip(),
    "alerts": os.getenv("DYNAMODB_ALERTS_TABLE", "StyleLane_Alerts").strip(),
    "audit_logs": os.getenv("DYNAMODB_AUDIT_TABLE", "StyleLane_AuditLogs").strip(),
}

# Domain constants
ROLES = {
    "admin": {
        "label": "Admin",
        "level": 4,
        "description": "Full cloud & RBAC administration across all stores, SKUs, shipments, and SNS settings.",
    },
    "regional_manager": {
        "label": "Regional Manager",
        "level": 3,
        "description": "Multi-store oversight, cross-store transfers, shipment management, thresholds, and alert dispatch.",
    },
    "store_manager": {
        "label": "Store Manager",
        "level": 2,
        "description": "Store-scoped inventory control, restock requests, shipment receiving, and alert resolution.",
    },
    "clerk": {
        "label": "Inventory Clerk",
        "level": 1,
        "description": "Store-scoped cycle counts, stock updates, and receiving incoming shipments.",
    },
}

CATEGORIES = ["Outerwear", "Dresses", "Denim", "Knitwear", "Footwear", "Accessories"]
SEASONS = ["AW 2026", "SS 2026", "Core Essentials", "Resort 2026"]
STORE_TYPES = ["Warehouse", "Flagship", "Mall Outlet", "Pop-Up"]
SHIPMENT_STATUSES = ["Requested", "In Transit", "Delayed", "Delivered", "Cancelled"]
ALLOWED_SHIPMENT_TRANSITIONS = {
    "Requested": {"In Transit", "Delayed", "Cancelled"},
    "In Transit": {"Delayed", "Delivered", "Cancelled"},
    "Delayed": {"In Transit", "Delivered", "Cancelled"},
    "Delivered": set(),
    "Cancelled": set(),
}
CARRIERS = [
    "StyleLane Fleet",
    "UPS Ground Retail",
    "FedEx Express Apparel",
    "DHL Supply Chain",
    "Maersk Last-Mile",
]
PERMISSION_MATRIX = [
    {
        "capability": "View Multi-Store Dashboard & Inventory",
        "admin": True,
        "regional_manager": True,
        "store_manager": True,
        "clerk": True,
    },
    {
        "capability": "Adjust Stock Levels (Sales / Cycle Counts)",
        "admin": True,
        "regional_manager": True,
        "store_manager": "Assigned Store",
        "clerk": "Assigned Store",
    },
    {
        "capability": "Edit Reorder & Max Stock Thresholds",
        "admin": True,
        "regional_manager": True,
        "store_manager": "Assigned Store",
        "clerk": False,
    },
    {
        "capability": "Create & Edit Product SKUs",
        "admin": True,
        "regional_manager": True,
        "store_manager": False,
        "clerk": False,
    },
    {
        "capability": "Delete Product SKUs / Stores",
        "admin": True,
        "regional_manager": False,
        "store_manager": False,
        "clerk": False,
    },
    {
        "capability": "Request Restock Shipments",
        "admin": True,
        "regional_manager": True,
        "store_manager": True,
        "clerk": False,
    },
    {
        "capability": "Receive & Mark Shipments Delivered",
        "admin": True,
        "regional_manager": True,
        "store_manager": "Assigned Store",
        "clerk": "Assigned Store",
    },
    {
        "capability": "Resolve Low-Stock Alerts",
        "admin": True,
        "regional_manager": True,
        "store_manager": "Assigned Store",
        "clerk": False,
    },
    {
        "capability": "Dispatch Test SNS Notifications",
        "admin": True,
        "regional_manager": True,
        "store_manager": False,
        "clerk": False,
    },
    {
        "capability": "Manage Users, Roles & Access Scopes",
        "admin": True,
        "regional_manager": False,
        "store_manager": False,
        "clerk": False,
    },
    {
        "capability": "View Security Audit Logs",
        "admin": True,
        "regional_manager": True,
        "store_manager": False,
        "clerk": False,
    },
]

DEMO_ACCOUNTS = [
    {
        "label": "Admin",
        "email": "admin@stylelane.io",
        "hint": "Admin@123",
        "scope": "All Stores",
    },
    {
        "label": "Regional Mgr",
        "email": "regional@stylelane.io",
        "hint": "Region@123",
        "scope": "All Stores",
    },
    {
        "label": "Store Mgr",
        "email": "soho.mgr@stylelane.io",
        "hint": "Store@123",
        "scope": "SoHo Flagship",
    },
    {
        "label": "Clerk",
        "email": "clerk@stylelane.io",
        "hint": "Clerk@123",
        "scope": "SoHo Flagship",
    },
]


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def days_offset_iso(days: int) -> str:
    return (
        (datetime.now(timezone.utc) + timedelta(days=days))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def date_offset_str(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


def to_dynamo(value: Any) -> Any:
    """Recursively convert floats to Decimal for DynamoDB serialization."""
    if isinstance(value, float):
        return Decimal(str(round(value, 2)))
    if isinstance(value, dict):
        return {k: to_dynamo(v) for k, v in value.items()}
    if isinstance(value, list):
        return [to_dynamo(v) for v in value]
    return value


def from_dynamo(value: Any) -> Any:
    """Recursively convert DynamoDB Decimal values back to int/float."""
    if isinstance(value, Decimal):
        return int(value) if value % 1 == 0 else float(value)
    if isinstance(value, dict):
        return {k: from_dynamo(v) for k, v in value.items()}
    if isinstance(value, list):
        return [from_dynamo(v) for v in value]
    return value


def stock_status(quantity: int, reorder_level: int) -> str:
    if quantity <= 0:
        return "out_of_stock"
    if quantity <= reorder_level:
        return "low_stock"
    return "healthy"


def public_user(user: Dict[str, Any]) -> Dict[str, Any]:
    """Strip password hash before sending user data to clients."""
    return {k: v for k, v in user.items() if k != "password_hash"}


def safe_int(val: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def safe_float(val: Any, default: Optional[float] = None) -> Optional[float]:
    try:
        return round(float(val), 2)
    except (TypeError, ValueError):
        return default


def is_api_request() -> bool:
    return request.path.startswith("/api/")


# ---------------------------------------------------------------------------
# Realistic Domain Seed Data (StyleLane Fashion & Apparel Retail)
# ---------------------------------------------------------------------------
def build_seed_data() -> Dict[str, List[Dict[str, Any]]]:
    now = utc_now_iso()
    stores = [
        {
            "store_id": "STR-000",
            "store_name": "Newark Central DC",
            "store_code": "NWK-DC",
            "city": "Newark, NJ",
            "region": "Northeast",
            "address": "420 Port Logistics Blvd, Newark, NJ 07114",
            "manager_name": "David Chen",
            "manager_email": "dc.ops@stylelane.io",
            "store_type": "Warehouse",
            "capacity_units": 5000,
            "status": "active",
            "created_at": days_offset_iso(-180),
        },
        {
            "store_id": "STR-001",
            "store_name": "SoHo Flagship",
            "store_code": "NYC-SOHO",
            "city": "New York, NY",
            "region": "Northeast",
            "address": "118 Mercer St, New York, NY 10012",
            "manager_name": "Elena Rostova",
            "manager_email": "soho.mgr@stylelane.io",
            "store_type": "Flagship",
            "capacity_units": 850,
            "status": "active",
            "created_at": days_offset_iso(-165),
        },
        {
            "store_id": "STR-002",
            "store_name": "Michigan Ave Boutique",
            "store_code": "CHI-MAG",
            "city": "Chicago, IL",
            "region": "Midwest",
            "address": "645 N Michigan Ave, Chicago, IL 60611",
            "manager_name": "Marcus Vance",
            "manager_email": "chicago.mgr@stylelane.io",
            "store_type": "Flagship",
            "capacity_units": 720,
            "status": "active",
            "created_at": days_offset_iso(-140),
        },
        {
            "store_id": "STR-003",
            "store_name": "Melrose Place Studio",
            "store_code": "LAX-MEL",
            "city": "Los Angeles, CA",
            "region": "West",
            "address": "8432 Melrose Pl, Los Angeles, CA 90069",
            "manager_name": "Priya Nair",
            "manager_email": "melrose.mgr@stylelane.io",
            "store_type": "Mall Outlet",
            "capacity_units": 600,
            "status": "active",
            "created_at": days_offset_iso(-120),
        },
        {
            "store_id": "STR-004",
            "store_name": "Back Bay Atelier",
            "store_code": "BOS-BBY",
            "city": "Boston, MA",
            "region": "Northeast",
            "address": "212 Newbury St, Boston, MA 02116",
            "manager_name": "Hannah Brooks",
            "manager_email": "boston.mgr@stylelane.io",
            "store_type": "Pop-Up",
            "capacity_units": 420,
            "status": "active",
            "created_at": days_offset_iso(-60),
        },
    ]

    users = [
        {
            "user_id": "USR-001",
            "email": "admin@stylelane.io",
            "full_name": "Aarav Mehta",
            "role": "admin",
            "assigned_store_id": "ALL",
            "password_hash": generate_password_hash("Admin@123"),
            "status": "active",
            "created_at": days_offset_iso(-180),
            "last_login": days_offset_iso(-1),
        },
        {
            "user_id": "USR-002",
            "email": "regional@stylelane.io",
            "full_name": "Claire Bennett",
            "role": "regional_manager",
            "assigned_store_id": "ALL",
            "password_hash": generate_password_hash("Region@123"),
            "status": "active",
            "created_at": days_offset_iso(-150),
            "last_login": days_offset_iso(-2),
        },
        {
            "user_id": "USR-003",
            "email": "soho.mgr@stylelane.io",
            "full_name": "Elena Rostova",
            "role": "store_manager",
            "assigned_store_id": "STR-001",
            "password_hash": generate_password_hash("Store@123"),
            "status": "active",
            "created_at": days_offset_iso(-145),
            "last_login": days_offset_iso(-1),
        },
        {
            "user_id": "USR-004",
            "email": "clerk@stylelane.io",
            "full_name": "Liam O'Connor",
            "role": "clerk",
            "assigned_store_id": "STR-001",
            "password_hash": generate_password_hash("Clerk@123"),
            "status": "active",
            "created_at": days_offset_iso(-90),
            "last_login": days_offset_iso(-3),
        },
        {
            "user_id": "USR-005",
            "email": "chicago.mgr@stylelane.io",
            "full_name": "Marcus Vance",
            "role": "store_manager",
            "assigned_store_id": "STR-002",
            "password_hash": generate_password_hash("Store@123"),
            "status": "active",
            "created_at": days_offset_iso(-135),
            "last_login": days_offset_iso(-4),
        },
        {
            "user_id": "USR-006",
            "email": "melrose.mgr@stylelane.io",
            "full_name": "Priya Nair",
            "role": "store_manager",
            "assigned_store_id": "STR-003",
            "password_hash": generate_password_hash("Store@123"),
            "status": "active",
            "created_at": days_offset_iso(-110),
            "last_login": days_offset_iso(-2),
        },
    ]

    products = [
        {
            "sku": "SL-OUT-101",
            "name": "Belted Wool Trench Coat",
            "category": "Outerwear",
            "size": "M",
            "color": "Camel",
            "season": "AW 2026",
            "supplier": "Atelier Nord",
            "unit_cost": 142.00,
            "unit_price": 348.00,
            "status": "active",
            "created_at": days_offset_iso(-120),
            "updated_at": now,
        },
        {
            "sku": "SL-OUT-104",
            "name": "Cropped Quilted Field Jacket",
            "category": "Outerwear",
            "size": "L",
            "color": "Olive",
            "season": "AW 2026",
            "supplier": "Atelier Nord",
            "unit_cost": 88.00,
            "unit_price": 215.00,
            "status": "active",
            "created_at": days_offset_iso(-115),
            "updated_at": now,
        },
        {
            "sku": "SL-KNT-202",
            "name": "Merino Ribbed Turtleneck",
            "category": "Knitwear",
            "size": "S",
            "color": "Ivory",
            "season": "AW 2026",
            "supplier": "Vercelli Knits",
            "unit_cost": 46.00,
            "unit_price": 128.00,
            "status": "active",
            "created_at": days_offset_iso(-110),
            "updated_at": now,
        },
        {
            "sku": "SL-KNT-209",
            "name": "Cashmere Blend Crew Cardigan",
            "category": "Knitwear",
            "size": "M",
            "color": "Espresso",
            "season": "AW 2026",
            "supplier": "Vercelli Knits",
            "unit_cost": 74.00,
            "unit_price": 195.00,
            "status": "active",
            "created_at": days_offset_iso(-100),
            "updated_at": now,
        },
        {
            "sku": "SL-DRS-305",
            "name": "Pleated Midi Satin Dress",
            "category": "Dresses",
            "size": "S",
            "color": "Terracotta",
            "season": "Resort 2026",
            "supplier": "Maison Lira",
            "unit_cost": 68.00,
            "unit_price": 185.00,
            "status": "active",
            "created_at": days_offset_iso(-95),
            "updated_at": now,
        },
        {
            "sku": "SL-DRS-312",
            "name": "Tailored Linen Wrap Dress",
            "category": "Dresses",
            "size": "M",
            "color": "Sand",
            "season": "SS 2026",
            "supplier": "Maison Lira",
            "unit_cost": 59.00,
            "unit_price": 162.00,
            "status": "active",
            "created_at": days_offset_iso(-90),
            "updated_at": now,
        },
        {
            "sku": "SL-DNM-401",
            "name": "Selvedge Straight-Leg Jeans",
            "category": "Denim",
            "size": "30x32",
            "color": "Indigo Rinse",
            "season": "Core Essentials",
            "supplier": "Kuroki Mill Co.",
            "unit_cost": 48.00,
            "unit_price": 138.00,
            "status": "active",
            "created_at": days_offset_iso(-160),
            "updated_at": now,
        },
        {
            "sku": "SL-DNM-408",
            "name": "High-Rise Wide-Leg Denim",
            "category": "Denim",
            "size": "28",
            "color": "Washed Ecru",
            "season": "Core Essentials",
            "supplier": "Kuroki Mill Co.",
            "unit_cost": 52.00,
            "unit_price": 148.00,
            "status": "active",
            "created_at": days_offset_iso(-130),
            "updated_at": now,
        },
        {
            "sku": "SL-FTW-503",
            "name": "Suede Chelsea Ankle Boots",
            "category": "Footwear",
            "size": "40",
            "color": "Cognac",
            "season": "AW 2026",
            "supplier": "Porto Leatherworks",
            "unit_cost": 96.00,
            "unit_price": 265.00,
            "status": "active",
            "created_at": days_offset_iso(-105),
            "updated_at": now,
        },
        {
            "sku": "SL-ACC-601",
            "name": "Brushed Alpaca Fringe Scarf",
            "category": "Accessories",
            "size": "One Size",
            "color": "Rust",
            "season": "AW 2026",
            "supplier": "Andes Textile Group",
            "unit_cost": 28.00,
            "unit_price": 82.00,
            "status": "active",
            "created_at": days_offset_iso(-80),
            "updated_at": now,
        },
        {
            "sku": "SL-ACC-607",
            "name": "Structured Calfskin Tote",
            "category": "Accessories",
            "size": "One Size",
            "color": "Obsidian",
            "season": "Core Essentials",
            "supplier": "Porto Leatherworks",
            "unit_cost": 112.00,
            "unit_price": 298.00,
            "status": "active",
            "created_at": days_offset_iso(-140),
            "updated_at": now,
        },
        {
            "sku": "SL-OUT-110",
            "name": "Double-Breasted Wool Blazer",
            "category": "Outerwear",
            "size": "S",
            "color": "Charcoal",
            "season": "Core Essentials",
            "supplier": "Atelier Nord",
            "unit_cost": 108.00,
            "unit_price": 275.00,
            "status": "active",
            "created_at": days_offset_iso(-125),
            "updated_at": now,
        },
    ]

    # Carefully curated stock levels so the dashboard immediately demonstrates
    # healthy, low-stock, and out-of-stock states across all stores.
    matrix_quantities = {
        "STR-000": {
            "SL-OUT-101": (180, 40, 300, "W-A01"),
            "SL-OUT-104": (145, 35, 250, "W-A02"),
            "SL-KNT-202": (320, 60, 450, "W-B04"),
            "SL-KNT-209": (210, 45, 350, "W-B05"),
            "SL-DRS-305": (115, 30, 220, "W-C01"),
            "SL-DRS-312": (95, 25, 200, "W-C03"),
            "SL-DNM-401": (410, 80, 600, "W-D01"),
            "SL-DNM-408": (285, 60, 450, "W-D02"),
            "SL-FTW-503": (140, 30, 250, "W-E01"),
            "SL-ACC-601": (260, 50, 400, "W-F02"),
            "SL-ACC-607": (125, 25, 200, "W-F04"),
            "SL-OUT-110": (175, 40, 300, "W-A05"),
        },
        "STR-001": {
            "SL-OUT-101": (5, 12, 40, "A-02"),     # Low stock
            "SL-OUT-104": (24, 10, 40, "A-04"),
            "SL-KNT-202": (42, 15, 60, "B-01"),
            "SL-KNT-209": (0, 10, 35, "B-03"),     # Out of stock!
            "SL-DRS-305": (18, 12, 35, "C-01"),
            "SL-DRS-312": (8, 10, 30, "C-02"),     # Low stock
            "SL-DNM-401": (56, 20, 80, "D-01"),
            "SL-DNM-408": (32, 15, 60, "D-02"),
            "SL-FTW-503": (4, 8, 25, "E-01"),      # Low stock
            "SL-ACC-601": (39, 15, 60, "F-01"),
            "SL-ACC-607": (11, 8, 25, "F-03"),
            "SL-OUT-110": (16, 10, 35, "A-06"),
        },
        "STR-002": {
            "SL-OUT-101": (19, 10, 35, "M-01"),
            "SL-OUT-104": (7, 10, 35, "M-02"),     # Low stock
            "SL-KNT-202": (34, 15, 55, "M-04"),
            "SL-KNT-209": (21, 10, 35, "M-05"),
            "SL-DRS-305": (0, 10, 30, "M-07"),     # Out of stock!
            "SL-DRS-312": (15, 8, 25, "M-08"),
            "SL-DNM-401": (44, 18, 70, "M-10"),
            "SL-DNM-408": (12, 15, 50, "M-11"),    # Low stock
            "SL-FTW-503": (17, 8, 25, "M-13"),
            "SL-ACC-601": (29, 12, 50, "M-15"),
            "SL-ACC-607": (6, 8, 20, "M-16"),      # Low stock
            "SL-OUT-110": (22, 10, 35, "M-03"),
        },
        "STR-003": {
            "SL-OUT-101": (14, 8, 30, "L-01"),
            "SL-OUT-104": (18, 8, 30, "L-02"),
            "SL-KNT-202": (28, 12, 50, "L-04"),
            "SL-KNT-209": (13, 8, 30, "L-05"),
            "SL-DRS-305": (26, 10, 40, "L-06"),
            "SL-DRS-312": (31, 10, 40, "L-07"),
            "SL-DNM-401": (9, 15, 60, "L-09"),     # Low stock
            "SL-DNM-408": (27, 12, 45, "L-10"),
            "SL-FTW-503": (12, 8, 25, "L-12"),
            "SL-ACC-601": (20, 10, 40, "L-14"),
            "SL-ACC-607": (14, 6, 20, "L-15"),
            "SL-OUT-110": (5, 8, 28, "L-03"),      # Low stock
        },
        "STR-004": {
            "SL-OUT-101": (11, 6, 20, "P-01"),
            "SL-OUT-104": (9, 6, 20, "P-02"),
            "SL-KNT-202": (6, 8, 30, "P-03"),      # Low stock
            "SL-KNT-209": (14, 6, 22, "P-04"),
            "SL-DRS-305": (10, 6, 20, "P-05"),
            "SL-DRS-312": (12, 6, 20, "P-06"),
            "SL-DNM-401": (21, 10, 35, "P-07"),
            "SL-DNM-408": (16, 8, 30, "P-08"),
            "SL-FTW-503": (8, 5, 18, "P-09"),
            "SL-ACC-601": (0, 8, 28, "P-10"),      # Out of stock!
            "SL-ACC-607": (9, 5, 16, "P-11"),
            "SL-OUT-110": (10, 6, 20, "P-02B"),
        },
    }

    inventory = []
    for store_id, sku_map in matrix_quantities.items():
        for sku, (qty, reorder, max_lvl, aisle) in sku_map.items():
            inventory.append(
                {
                    "store_id": store_id,
                    "sku": sku,
                    "quantity": qty,
                    "reorder_level": reorder,
                    "max_level": max_lvl,
                    "aisle_location": aisle,
                    "last_restocked_at": days_offset_iso(-7),
                    "updated_at": days_offset_iso(-1),
                    "updated_by": "system-seed",
                }
            )

    shipments = [
        {
            "shipment_id": "SHP-2026-101",
            "tracking_number": "SLN-88412-NYC",
            "source_store_id": "STR-000",
            "destination_store_id": "STR-001",
            "items": [
                {"sku": "SL-KNT-209", "product_name": "Cashmere Blend Crew Cardigan", "quantity": 25},
                {"sku": "SL-OUT-101", "product_name": "Belted Wool Trench Coat", "quantity": 18},
            ],
            "carrier": "StyleLane Fleet",
            "status": "In Transit",
            "eta": date_offset_str(1),
            "notes": "Priority replenishment for SoHo winter window display.",
            "created_by": "regional@stylelane.io",
            "created_at": days_offset_iso(-2),
            "updated_at": days_offset_iso(-1),
            "delivered_at": "",
        },
        {
            "shipment_id": "SHP-2026-102",
            "tracking_number": "UPS-1Z9921-CHI",
            "source_store_id": "STR-000",
            "destination_store_id": "STR-002",
            "items": [
                {"sku": "SL-DRS-305", "product_name": "Pleated Midi Satin Dress", "quantity": 24},
                {"sku": "SL-ACC-607", "product_name": "Structured Calfskin Tote", "quantity": 12},
            ],
            "carrier": "UPS Ground Retail",
            "status": "Delayed",
            "eta": date_offset_str(2),
            "notes": "Weather hold near Toledo hub — carrier notified regional ops.",
            "created_by": "chicago.mgr@stylelane.io",
            "created_at": days_offset_iso(-4),
            "updated_at": days_offset_iso(-1),
            "delivered_at": "",
        },
        {
            "shipment_id": "SHP-2026-103",
            "tracking_number": "FDX-77109-BOS",
            "source_store_id": "STR-000",
            "destination_store_id": "STR-004",
            "items": [
                {"sku": "SL-ACC-601", "product_name": "Brushed Alpaca Fringe Scarf", "quantity": 22},
                {"sku": "SL-KNT-202", "product_name": "Merino Ribbed Turtleneck", "quantity": 16},
            ],
            "carrier": "FedEx Express Apparel",
            "status": "Requested",
            "eta": date_offset_str(3),
            "notes": "Weekend pop-up footfall surge restock request.",
            "created_by": "regional@stylelane.io",
            "created_at": days_offset_iso(-1),
            "updated_at": days_offset_iso(-1),
            "delivered_at": "",
        },
        {
            "shipment_id": "SHP-2026-104",
            "tracking_number": "SLN-88390-LAX",
            "source_store_id": "STR-000",
            "destination_store_id": "STR-003",
            "items": [
                {"sku": "SL-DRS-312", "product_name": "Tailored Linen Wrap Dress", "quantity": 15},
                {"sku": "SL-DNM-408", "product_name": "High-Rise Wide-Leg Denim", "quantity": 18},
            ],
            "carrier": "DHL Supply Chain",
            "status": "Delivered",
            "eta": date_offset_str(-2),
            "notes": "Signed off at Melrose loading dock by Priya Nair.",
            "created_by": "admin@stylelane.io",
            "created_at": days_offset_iso(-6),
            "updated_at": days_offset_iso(-2),
            "delivered_at": days_offset_iso(-2),
        },
    ]

    alerts = [
        {
            "alert_id": "ALT-2001",
            "created_at": days_offset_iso(-1),
            "event_type": "OUT_OF_STOCK",
            "severity": "critical",
            "store_id": "STR-001",
            "sku": "SL-KNT-209",
            "shipment_id": "",
            "subject": "[CRITICAL] Out of Stock: SL-KNT-209 at SoHo Flagship",
            "message": "Cashmere Blend Crew Cardigan (SL-KNT-209) reached 0 units at SoHo Flagship (reorder level: 10). Immediate restock shipment recommended.",
            "sns_status": "Simulated",
            "sns_message_id": "sim-sns-91c2a0f4-b78d",
            "resolved": False,
            "resolved_by": "",
            "resolved_at": "",
        },
        {
            "alert_id": "ALT-2002",
            "created_at": days_offset_iso(-1),
            "event_type": "OUT_OF_STOCK",
            "severity": "critical",
            "store_id": "STR-002",
            "sku": "SL-DRS-305",
            "shipment_id": "",
            "subject": "[CRITICAL] Out of Stock: SL-DRS-305 at Michigan Ave Boutique",
            "message": "Pleated Midi Satin Dress (SL-DRS-305) is out of stock at Michigan Ave Boutique. Replenishment shipment SHP-2026-102 is currently delayed.",
            "sns_status": "Simulated",
            "sns_message_id": "sim-sns-44f89e12-c901",
            "resolved": False,
            "resolved_by": "",
            "resolved_at": "",
        },
        {
            "alert_id": "ALT-2003",
            "created_at": days_offset_iso(-1),
            "event_type": "OUT_OF_STOCK",
            "severity": "critical",
            "store_id": "STR-004",
            "sku": "SL-ACC-601",
            "shipment_id": "",
            "subject": "[CRITICAL] Out of Stock: SL-ACC-601 at Back Bay Atelier",
            "message": "Brushed Alpaca Fringe Scarf (SL-ACC-601) reached 0 units at Back Bay Atelier (reorder level: 8).",
            "sns_status": "Simulated",
            "sns_message_id": "sim-sns-32ab8901-7f4e",
            "resolved": False,
            "resolved_by": "",
            "resolved_at": "",
        },
        {
            "alert_id": "ALT-2004",
            "created_at": days_offset_iso(-1),
            "event_type": "SHIPMENT_DELAYED",
            "severity": "warning",
            "store_id": "STR-002",
            "sku": "",
            "shipment_id": "SHP-2026-102",
            "subject": "[WARNING] Shipment Delayed: SHP-2026-102 to Michigan Ave Boutique",
            "message": "Shipment SHP-2026-102 (UPS-1Z9921-CHI) reported a weather delay near Toledo hub. Revised ETA: " + date_offset_str(2) + ".",
            "sns_status": "Simulated",
            "sns_message_id": "sim-sns-6e11d02c-a3b5",
            "resolved": False,
            "resolved_by": "",
            "resolved_at": "",
        },
        {
            "alert_id": "ALT-2005",
            "created_at": days_offset_iso(-1),
            "event_type": "LOW_STOCK",
            "severity": "warning",
            "store_id": "STR-001",
            "sku": "SL-OUT-101",
            "shipment_id": "",
            "subject": "[LOW STOCK] SL-OUT-101 at SoHo Flagship (5 remaining)",
            "message": "Belted Wool Trench Coat (SL-OUT-101) fell to 5 units at SoHo Flagship (reorder threshold: 12).",
            "sns_status": "Simulated",
            "sns_message_id": "sim-sns-7a50c41b-2d9f",
            "resolved": False,
            "resolved_by": "",
            "resolved_at": "",
        },
        {
            "alert_id": "ALT-2006",
            "created_at": days_offset_iso(-2),
            "event_type": "SHIPMENT_DELIVERED",
            "severity": "info",
            "store_id": "STR-003",
            "sku": "",
            "shipment_id": "SHP-2026-104",
            "subject": "[DELIVERED] Shipment SHP-2026-104 Received at Melrose Place Studio",
            "message": "Restock shipment SHP-2026-104 (33 units across 2 SKUs) was delivered and inventory levels updated.",
            "sns_status": "Simulated",
            "sns_message_id": "sim-sns-18dc92aa-5e01",
            "resolved": True,
            "resolved_by": "melrose.mgr@stylelane.io",
            "resolved_at": days_offset_iso(-2),
        },
    ]

    audit_logs = [
        {
            "log_id": "LOG-1001",
            "timestamp": days_offset_iso(-6),
            "actor_email": "admin@stylelane.io",
            "actor_role": "admin",
            "action": "SHIPMENT_CREATED",
            "resource_type": "shipment",
            "resource_id": "SHP-2026-104",
            "details": "Dispatched 33 units from Newark Central DC to Melrose Place Studio.",
        },
        {
            "log_id": "LOG-1002",
            "timestamp": days_offset_iso(-2),
            "actor_email": "melrose.mgr@stylelane.io",
            "actor_role": "store_manager",
            "action": "SHIPMENT_DELIVERED",
            "resource_type": "shipment",
            "resource_id": "SHP-2026-104",
            "details": "Confirmed delivery of SHP-2026-104 and reconciled shelf quantities.",
        },
        {
            "log_id": "LOG-1003",
            "timestamp": days_offset_iso(-2),
            "actor_email": "regional@stylelane.io",
            "actor_role": "regional_manager",
            "action": "SHIPMENT_CREATED",
            "resource_type": "shipment",
            "resource_id": "SHP-2026-101",
            "details": "Created priority winter restock shipment to SoHo Flagship.",
        },
        {
            "log_id": "LOG-1004",
            "timestamp": days_offset_iso(-1),
            "actor_email": "admin@stylelane.io",
            "actor_role": "admin",
            "action": "SYSTEM_INITIALIZED",
            "resource_type": "platform",
            "resource_id": "StyleLane",
            "details": "Initialized StyleLane multi-store catalog, RBAC roles, and automated alert engine.",
        },
    ]

    return {
        "users": users,
        "stores": stores,
        "products": products,
        "inventory": inventory,
        "shipments": shipments,
        "alerts": alerts,
        "audit_logs": audit_logs,
    }


# ---------------------------------------------------------------------------
# Dual-Mode Persistence Layer (AWS DynamoDB + Local JSON Demo Store)
# ---------------------------------------------------------------------------
class StyleLaneStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.mode = "local"  # "aws" or "local"
        self.mode_reason = "Local demo mode active"
        self._dynamodb = None
        self._sns = None
        self._tables: Dict[str, Any] = {}
        self._init_backend()

    def _init_backend(self) -> None:
        if DATA_MODE_REQUESTED == "local":
            self.mode = "local"
            self.mode_reason = "Configured via DATA_MODE=local (persistent JSON storage)"
            self._ensure_local_file()
            return

        try:
            session_aws = boto3.Session(region_name=AWS_REGION)
            creds = session_aws.get_credentials()
            if creds is None:
                raise NoCredentialsError()

            ddb = session_aws.resource("dynamodb", region_name=AWS_REGION)
            client = session_aws.client("dynamodb", region_name=AWS_REGION)
            # Probe the users table to confirm real connectivity & IAM permissions
            client.describe_table(TableName=TABLE_NAMES["users"])

            self._dynamodb = ddb
            self._sns = session_aws.client("sns", region_name=AWS_REGION)
            self._tables = {key: ddb.Table(name) for key, name in TABLE_NAMES.items()}
            self.mode = "aws"
            self.mode_reason = f"Connected to Amazon DynamoDB & SNS in {AWS_REGION} via IAM credential chain"
            logger.info("Running in AWS LIVE mode (%s)", AWS_REGION)
            self._seed_aws_if_empty()
        except Exception as exc:
            if DATA_MODE_REQUESTED == "aws":
                self.mode = "aws"
                self.mode_reason = f"AWS mode requested but unavailable: {exc}"
                logger.error("DATA_MODE=aws initialization failed: %s", exc)
            else:
                self.mode = "local"
                self.mode_reason = (
                    "AWS credentials/tables unavailable — running in Local Demo Mode "
                    f"(persistent JSON at instance/{LOCAL_DATA_FILE.name})"
                )
                logger.info("Switching cleanly to Local Demo Mode (%s)", exc.__class__.__name__)
                self._ensure_local_file()

    def _ensure_local_file(self) -> None:
        with self._lock:
            if not LOCAL_DATA_FILE.exists() or LOCAL_DATA_FILE.stat().st_size == 0:
                seed = build_seed_data()
                self._write_local_unlocked(seed)
                logger.info("Seeded local demo database at %s", LOCAL_DATA_FILE)
            else:
                # Guarantee all expected collections exist
                data = self._read_local_unlocked()
                changed = False
                seed = None
                for key in TABLE_NAMES:
                    if key not in data or not isinstance(data[key], list):
                        if seed is None:
                            seed = build_seed_data()
                        data[key] = seed[key]
                        changed = True
                if changed:
                    self._write_local_unlocked(data)

    def _seed_aws_if_empty(self) -> None:
        try:
            resp = self._tables["users"].scan(Limit=1)
            if resp.get("Items"):
                return
            seed = build_seed_data()
            for col, items in seed.items():
                tbl = self._tables[col]
                with tbl.batch_writer() as batch:
                    for item in items:
                        batch.put_item(Item=to_dynamo(item))
            logger.info("Seeded empty DynamoDB tables with initial StyleLane dataset.")
        except (ClientError, BotoCoreError) as exc:
            logger.warning("Could not auto-seed DynamoDB tables: %s", exc)

    def _read_local_unlocked(self) -> Dict[str, List[Dict[str, Any]]]:
        with open(LOCAL_DATA_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def _write_local_unlocked(self, data: Dict[str, List[Dict[str, Any]]]) -> None:
        tmp_path = LOCAL_DATA_FILE.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp_path, LOCAL_DATA_FILE)

    def _require_aws_table(self, collection: str):
        if collection not in self._tables:
            raise RuntimeError(
                f"AWS DynamoDB table '{TABLE_NAMES.get(collection)}' is not initialized. "
                f"Reason: {self.mode_reason}"
            )
        return self._tables[collection]

    # ---- Generic CRUD ----
    def list_items(self, collection: str) -> List[Dict[str, Any]]:
        if self.mode == "aws":
            table = self._require_aws_table(collection)
            items: List[Dict[str, Any]] = []
            resp = table.scan()
            items.extend(resp.get("Items", []))
            while "LastEvaluatedKey" in resp:
                resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
                items.extend(resp.get("Items", []))
            return [from_dynamo(i) for i in items]

        with self._lock:
            data = self._read_local_unlocked()
            return [dict(item) for item in data.get(collection, [])]

    def get_item(self, collection: str, key: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self.mode == "aws":
            table = self._require_aws_table(collection)
            resp = table.get_item(Key=to_dynamo(key))
            item = resp.get("Item")
            return from_dynamo(item) if item else None

        with self._lock:
            data = self._read_local_unlocked()
            for item in data.get(collection, []):
                if all(item.get(k) == v for k, v in key.items()):
                    return dict(item)
            return None

    def put_item(self, collection: str, item: Dict[str, Any], key_fields: Tuple[str, ...]) -> Dict[str, Any]:
        if self.mode == "aws":
            table = self._require_aws_table(collection)
            table.put_item(Item=to_dynamo(item))
            return item

        with self._lock:
            data = self._read_local_unlocked()
            items = data.setdefault(collection, [])
            for idx, existing in enumerate(items):
                if all(existing.get(k) == item.get(k) for k in key_fields):
                    items[idx] = dict(item)
                    self._write_local_unlocked(data)
                    return dict(item)
            items.append(dict(item))
            self._write_local_unlocked(data)
            return dict(item)

    def delete_item(self, collection: str, key: Dict[str, Any]) -> bool:
        if self.mode == "aws":
            table = self._require_aws_table(collection)
            table.delete_item(Key=to_dynamo(key))
            return True

        with self._lock:
            data = self._read_local_unlocked()
            items = data.get(collection, [])
            new_items = [
                item for item in items if not all(item.get(k) == v for k, v in key.items())
            ]
            if len(new_items) == len(items):
                return False
            data[collection] = new_items
            self._write_local_unlocked(data)
            return True

    def query_inventory_by_store(self, store_id: str) -> List[Dict[str, Any]]:
        if self.mode == "aws":
            table = self._require_aws_table("inventory")
            items: List[Dict[str, Any]] = []
            resp = table.query(KeyConditionExpression=Key("store_id").eq(store_id))
            items.extend(resp.get("Items", []))
            while "LastEvaluatedKey" in resp:
                resp = table.query(
                    KeyConditionExpression=Key("store_id").eq(store_id),
                    ExclusiveStartKey=resp["LastEvaluatedKey"],
                )
                items.extend(resp.get("Items", []))
            return [from_dynamo(i) for i in items]

        return [i for i in self.list_items("inventory") if i.get("store_id") == store_id]

    # ---- Amazon SNS Publishing / Local Simulation ----
    def publish_notification(
        self,
        *,
        event_type: str,
        severity: str,
        subject: str,
        message: str,
        store_id: str = "",
        sku: str = "",
        shipment_id: str = "",
    ) -> Dict[str, Any]:
        alert_id = f"ALT-{uuid.uuid4().hex[:6].upper()}"
        created_at = utc_now_iso()
        sns_status = "Simulated"
        sns_message_id = f"sim-sns-{uuid.uuid4().hex[:12]}"
        sns_error = ""

        # Truncate SNS subject per AWS 100-character limit
        safe_subject = (subject or "StyleLane Alert")[:99]

        if self.mode == "aws" and self._sns and SNS_TOPIC_ARN:
            try:
                resp = self._sns.publish(
                    TopicArn=SNS_TOPIC_ARN,
                    Subject=safe_subject,
                    Message=message,
                    MessageAttributes={
                        "event_type": {"DataType": "String", "StringValue": event_type},
                        "severity": {"DataType": "String", "StringValue": severity},
                        "store_id": {"DataType": "String", "StringValue": store_id or "ALL"},
                    },
                )
                sns_status = "Published"
                sns_message_id = resp.get("MessageId", sns_message_id)
                logger.info("SNS alert published: %s (%s)", safe_subject, sns_message_id)
            except (ClientError, BotoCoreError) as exc:
                sns_status = "Failed"
                sns_message_id = ""
                sns_error = str(exc)
                logger.error("SNS publish failed: %s", exc)
        elif self.mode == "aws" and not SNS_TOPIC_ARN:
            sns_status = "Failed"
            sns_message_id = ""
            sns_error = "SNS_TOPIC_ARN environment variable is not configured."
            logger.warning(sns_error)
        else:
            logger.info("[LOCAL SNS SIMULATION] %s | %s -> %s", severity.upper(), safe_subject, sns_message_id)

        alert_record = {
            "alert_id": alert_id,
            "created_at": created_at,
            "event_type": event_type,
            "severity": severity,
            "store_id": store_id,
            "sku": sku,
            "shipment_id": shipment_id,
            "subject": safe_subject,
            "message": message,
            "sns_status": sns_status,
            "sns_message_id": sns_message_id,
            "sns_error": sns_error,
            "resolved": False,
            "resolved_by": "",
            "resolved_at": "",
        }
        self.put_item("alerts", alert_record, ("alert_id",))
        return alert_record

    def record_audit(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        details: str,
        actor: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        log = {
            "log_id": f"LOG-{uuid.uuid4().hex[:6].upper()}",
            "timestamp": utc_now_iso(),
            "actor_email": (actor or {}).get("email", "system"),
            "actor_role": (actor or {}).get("role", "system"),
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
        }
        self.put_item("audit_logs", log, ("log_id",))
        return log


store = StyleLaneStore()


# ---------------------------------------------------------------------------
# Auth & RBAC Decorators
# ---------------------------------------------------------------------------
def get_current_user() -> Optional[Dict[str, Any]]:
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = store.get_item("users", {"user_id": user_id})
    if not user or user.get("status") != "active":
        session.clear()
        return None
    return user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            if is_api_request():
                return jsonify({"ok": False, "error": "Authentication required. Please sign in."}), 401
            return redirect(url_for("login_page"))
        return fn(*args, **kwargs)

    return wrapper


def roles_required(*allowed_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                if is_api_request():
                    return jsonify({"ok": False, "error": "Authentication required."}), 401
                return redirect(url_for("login_page"))
            if user.get("role") not in allowed_roles:
                msg = (
                    f"Access denied. Role '{ROLES.get(user.get('role'), {}).get('label', user.get('role'))}' "
                    "does not have permission for this action."
                )
                if is_api_request():
                    return jsonify({"ok": False, "error": msg}), 403
                return render_template(
                    "index.html",
                    active_page="dashboard",
                    access_error=msg,
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def user_can_access_store(user: Dict[str, Any], target_store_id: str) -> bool:
    if user.get("role") in ("admin", "regional_manager"):
        return True
    assigned = user.get("assigned_store_id", "")
    return assigned == "ALL" or assigned == target_store_id


# ---------------------------------------------------------------------------
# Template Context Processor
# ---------------------------------------------------------------------------
@app.context_processor
def inject_globals():
    user = get_current_user()
    stores_map = {}
    unread_alerts = 0
    try:
        all_stores = store.list_items("stores")
        stores_map = {s["store_id"]: s for s in all_stores}
        unread_alerts = sum(1 for a in store.list_items("alerts") if not a.get("resolved"))
    except Exception:
        pass

    return {
        "current_user": public_user(user) if user else None,
        "role_meta": ROLES,
        "app_mode": store.mode,
        "app_mode_reason": store.mode_reason,
        "aws_region": AWS_REGION,
        "sns_configured": bool(SNS_TOPIC_ARN),
        "stores_lookup": stores_map,
        "unread_alert_count": unread_alerts,
        "demo_accounts": DEMO_ACCOUNTS,
        "categories": CATEGORIES,
        "seasons": SEASONS,
        "store_types": STORE_TYPES,
        "carriers": CARRIERS,
        "shipment_statuses": SHIPMENT_STATUSES,
    }


# ---------------------------------------------------------------------------
# Domain Enrichment Helpers
# ---------------------------------------------------------------------------
def build_enriched_inventory(
    *,
    store_filter: str = "",
    category_filter: str = "",
    status_filter: str = "",
    search: str = "",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    stores_map = {s["store_id"]: s for s in store.list_items("stores")}
    products_map = {p["sku"]: p for p in store.list_items("products")}
    raw_rows = store.list_items("inventory")

    enriched: List[Dict[str, Any]] = []
    q = search.strip().lower()

    for row in raw_rows:
        sid = row.get("store_id", "")
        sku = row.get("sku", "")
        st = stores_map.get(sid)
        pr = products_map.get(sku)
        if not st or not pr:
            continue

        qty = int(row.get("quantity", 0))
        reorder = int(row.get("reorder_level", 0))
        max_lvl = int(row.get("max_level", max(reorder * 3, 20)))
        status = stock_status(qty, reorder)
        unit_cost = float(pr.get("unit_cost", 0))
        unit_price = float(pr.get("unit_price", 0))

        if store_filter and store_filter != "ALL" and sid != store_filter:
            continue
        if category_filter and category_filter != "ALL" and pr.get("category") != category_filter:
            continue
        if status_filter and status_filter != "ALL" and status != status_filter:
            continue
        if q:
            haystack = f"{sku} {pr.get('name','')} {pr.get('color','')} {pr.get('category','')} {st.get('store_name','')} {row.get('aisle_location','')}".lower()
            if q not in haystack:
                continue

        enriched.append(
            {
                "store_id": sid,
                "store_name": st.get("store_name", sid),
                "store_code": st.get("store_code", ""),
                "store_type": st.get("store_type", ""),
                "region": st.get("region", ""),
                "sku": sku,
                "product_name": pr.get("name", sku),
                "category": pr.get("category", ""),
                "size": pr.get("size", ""),
                "color": pr.get("color", ""),
                "season": pr.get("season", ""),
                "supplier": pr.get("supplier", ""),
                "unit_cost": unit_cost,
                "unit_price": unit_price,
                "quantity": qty,
                "reorder_level": reorder,
                "max_level": max_lvl,
                "fill_pct": min(100, round((qty / max_lvl) * 100)) if max_lvl > 0 else 0,
                "retail_value": round(qty * unit_price, 2),
                "cost_value": round(qty * unit_cost, 2),
                "aisle_location": row.get("aisle_location", ""),
                "stock_status": status,
                "last_restocked_at": row.get("last_restocked_at", ""),
                "updated_at": row.get("updated_at", ""),
                "updated_by": row.get("updated_by", ""),
            }
        )

    # Sort critical items first, then store name, then SKU
    severity_rank = {"out_of_stock": 0, "low_stock": 1, "healthy": 2}
    enriched.sort(key=lambda r: (severity_rank.get(r["stock_status"], 3), r["store_name"], r["sku"]))

    summary = {
        "total_records": len(enriched),
        "total_units": sum(r["quantity"] for r in enriched),
        "total_retail_value": round(sum(r["retail_value"] for r in enriched), 2),
        "total_cost_value": round(sum(r["cost_value"] for r in enriched), 2),
        "out_of_stock_count": sum(1 for r in enriched if r["stock_status"] == "out_of_stock"),
        "low_stock_count": sum(1 for r in enriched if r["stock_status"] == "low_stock"),
        "healthy_count": sum(1 for r in enriched if r["stock_status"] == "healthy"),
    }
    return enriched, summary


def evaluate_and_alert_stock(
    *,
    store_obj: Dict[str, Any],
    product_obj: Dict[str, Any],
    prev_qty: int,
    new_qty: int,
    reorder_level: int,
) -> Optional[Dict[str, Any]]:
    """Automatically dispatch SNS/simulated alerts on threshold transitions."""
    store_id = store_obj["store_id"]
    store_name = store_obj["store_name"]
    sku = product_obj["sku"]
    product_name = product_obj["name"]

    if new_qty == 0 and prev_qty > 0:
        return store.publish_notification(
            event_type="OUT_OF_STOCK",
            severity="critical",
            store_id=store_id,
            sku=sku,
            subject=f"[CRITICAL] Out of Stock: {sku} at {store_name}",
            message=(
                f"{product_name} ({sku}) hit 0 units at {store_name} "
                f"(previous: {prev_qty}, reorder level: {reorder_level}). "
                f"Create a restock shipment immediately to restore shelf availability."
            ),
        )
    if 0 < new_qty <= reorder_level and (prev_qty > reorder_level or new_qty < prev_qty):
        return store.publish_notification(
            event_type="LOW_STOCK",
            severity="warning",
            store_id=store_id,
            sku=sku,
            subject=f"[LOW STOCK] {sku} at {store_name} ({new_qty} remaining)",
            message=(
                f"{product_name} ({sku}) dropped to {new_qty} units at {store_name} "
                f"(reorder threshold: {reorder_level}). Automated replenishment alert triggered."
            ),
        )
    if prev_qty <= reorder_level and new_qty > reorder_level:
        # Auto-resolve open low/out-of-stock alerts for this store+sku
        for alert in store.list_items("alerts"):
            if (
                not alert.get("resolved")
                and alert.get("store_id") == store_id
                and alert.get("sku") == sku
                and alert.get("event_type") in ("LOW_STOCK", "OUT_OF_STOCK")
            ):
                alert["resolved"] = True
                alert["resolved_by"] = "auto-restock"
                alert["resolved_at"] = utc_now_iso()
                store.put_item("alerts", alert, ("alert_id",))
        return store.publish_notification(
            event_type="RESTOCK_COMPLETED",
            severity="info",
            store_id=store_id,
            sku=sku,
            subject=f"[RESTOCKED] {sku} back to healthy level at {store_name}",
            message=(
                f"{product_name} ({sku}) at {store_name} replenished from {prev_qty} to "
                f"{new_qty} units (above reorder threshold of {reorder_level})."
            ),
        )
    return None


def enrich_shipment(shp: Dict[str, Any], stores_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    src = stores_map.get(shp.get("source_store_id", ""), {})
    dst = stores_map.get(shp.get("destination_store_id", ""), {})
    total_units = sum(int(item.get("quantity", 0)) for item in shp.get("items", []))
    return {
        **shp,
        "source_store_name": src.get("store_name", shp.get("source_store_id", "External Supplier")),
        "source_store_code": src.get("store_code", "EXT"),
        "destination_store_name": dst.get("store_name", shp.get("destination_store_id", "")),
        "destination_store_code": dst.get("store_code", ""),
        "total_units": total_units,
        "item_count": len(shp.get("items", [])),
    }


# ---------------------------------------------------------------------------
# HTML Page Routes
# ---------------------------------------------------------------------------
@app.route("/")
def root_page():
    if get_current_user():
        return render_template("index.html", active_page="dashboard")
    return render_template("login.html")


@app.route("/login")
def login_page():
    if get_current_user():
        return redirect(url_for("dashboard_page"))
    return render_template("login.html")


@app.route("/logout")
def logout_redirect():
    user = get_current_user()
    if user:
        store.record_audit(
            action="USER_LOGOUT",
            resource_type="user",
            resource_id=user["user_id"],
            details=f"{user['email']} signed out.",
            actor=user,
        )
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/dashboard")
@login_required
def dashboard_page():
    return render_template("index.html", active_page="dashboard")


@app.route("/inventory")
@login_required
def inventory_page():
    return render_template("inventory.html", active_page="inventory")


@app.route("/stores")
@login_required
def stores_page():
    return render_template("stores.html", active_page="stores")


@app.route("/shipments")
@login_required
def shipments_page():
    return render_template("shipments.html", active_page="shipments")


@app.route("/alerts")
@login_required
def alerts_page():
    return render_template("alerts.html", active_page="alerts")


@app.route("/users")
@login_required
def users_page():
    user = get_current_user()
    can_view = user and user.get("role") in ("admin", "regional_manager")
    return render_template(
        "users.html",
        active_page="users",
        can_view_users=can_view,
        permission_matrix=PERMISSION_MATRIX,
    )


# ---------------------------------------------------------------------------
# Health & Auth REST APIs
# ---------------------------------------------------------------------------
@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify(
        {
            "ok": True,
            "service": "StyleLane Inventory Management Cloud Application",
            "version": "1.0.0",
            "mode": store.mode,
            "mode_reason": store.mode_reason,
            "aws_region": AWS_REGION,
            "sns_configured": bool(SNS_TOPIC_ARN),
            "tables": TABLE_NAMES,
            "timestamp": utc_now_iso(),
        }
    )


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    body = request.get_json(silent=True) or {}
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))

    if not email or not password:
        return jsonify({"ok": False, "error": "Email and password are required."}), 400

    users = store.list_items("users")
    matched = next((u for u in users if u.get("email", "").lower() == email), None)
    if not matched or not check_password_hash(matched.get("password_hash", ""), password):
        return jsonify({"ok": False, "error": "Invalid email or password."}), 401

    if matched.get("status") != "active":
        return jsonify({"ok": False, "error": "This account is deactivated. Contact your Administrator."}), 403

    matched["last_login"] = utc_now_iso()
    store.put_item("users", matched, ("user_id",))

    session.permanent = True
    session["user_id"] = matched["user_id"]
    session["role"] = matched["role"]

    store.record_audit(
        action="USER_LOGIN",
        resource_type="user",
        resource_id=matched["user_id"],
        details=f"Authenticated via web console ({ROLES.get(matched['role'], {}).get('label', matched['role'])}).",
        actor=matched,
    )
    return jsonify({"ok": True, "user": public_user(matched), "redirect": url_for("dashboard_page")})


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    user = get_current_user()
    if user:
        store.record_audit(
            action="USER_LOGOUT",
            resource_type="user",
            resource_id=user["user_id"],
            details=f"{user['email']} signed out.",
            actor=user,
        )
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/auth/me", methods=["GET"])
@login_required
def api_me():
    user = get_current_user()
    return jsonify({"ok": True, "user": public_user(user), "mode": store.mode})


# ---------------------------------------------------------------------------
# Dashboard API
# ---------------------------------------------------------------------------
@app.route("/api/dashboard", methods=["GET"])
@login_required
def api_dashboard():
    user = get_current_user()
    scope_store = request.args.get("store_id", "ALL").strip()
    if scope_store == "MY_STORE" and user.get("assigned_store_id") != "ALL":
        scope_store = user.get("assigned_store_id", "ALL")

    stores_list = store.list_items("stores")
    stores_map = {s["store_id"]: s for s in stores_list}
    rows, summary = build_enriched_inventory(store_filter=scope_store)

    # Per-store health breakdown
    store_health = []
    for st in sorted(stores_list, key=lambda s: s.get("store_name", "")):
        st_rows = [r for r in rows if r["store_id"] == st["store_id"]] if scope_store == "ALL" else []
        if scope_store != "ALL" and st["store_id"] != scope_store:
            continue
        if scope_store != "ALL":
            st_rows = rows
        units = sum(r["quantity"] for r in st_rows)
        cap = int(st.get("capacity_units", 500)) or 500
        store_health.append(
            {
                "store_id": st["store_id"],
                "store_name": st["store_name"],
                "store_code": st.get("store_code", ""),
                "store_type": st.get("store_type", ""),
                "city": st.get("city", ""),
                "units": units,
                "capacity_units": cap,
                "utilization_pct": min(100, round((units / cap) * 100)),
                "low_stock": sum(1 for r in st_rows if r["stock_status"] == "low_stock"),
                "out_of_stock": sum(1 for r in st_rows if r["stock_status"] == "out_of_stock"),
                "healthy": sum(1 for r in st_rows if r["stock_status"] == "healthy"),
                "retail_value": round(sum(r["retail_value"] for r in st_rows), 2),
            }
        )

    # Category valuation breakdown
    category_map: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        cat = r["category"] or "Uncategorized"
        entry = category_map.setdefault(cat, {"category": cat, "units": 0, "retail_value": 0.0, "low_count": 0})
        entry["units"] += r["quantity"]
        entry["retail_value"] = round(entry["retail_value"] + r["retail_value"], 2)
        if r["stock_status"] in ("low_stock", "out_of_stock"):
            entry["low_count"] += 1
    category_breakdown = sorted(category_map.values(), key=lambda c: c["retail_value"], reverse=True)

    # Priority low-stock queue
    low_stock_queue = [
        r for r in rows if r["stock_status"] in ("out_of_stock", "low_stock")
    ][:10]

    # Shipments summary
    all_shipments = [enrich_shipment(s, stores_map) for s in store.list_items("shipments")]
    if scope_store != "ALL":
        all_shipments = [
            s
            for s in all_shipments
            if s.get("destination_store_id") == scope_store or s.get("source_store_id") == scope_store
        ]
    all_shipments.sort(key=lambda s: s.get("updated_at", ""), reverse=True)
    active_shipments = [s for s in all_shipments if s.get("status") in ("Requested", "In Transit", "Delayed")]

    # Alerts summary
    all_alerts = store.list_items("alerts")
    if scope_store != "ALL":
        all_alerts = [a for a in all_alerts if a.get("store_id") in ("", scope_store)]
    all_alerts.sort(key=lambda a: a.get("created_at", ""), reverse=True)
    open_alerts = [a for a in all_alerts if not a.get("resolved")]

    return jsonify(
        {
            "ok": True,
            "mode": store.mode,
            "scope_store": scope_store,
            "kpis": {
                "total_units": summary["total_units"],
                "total_retail_value": summary["total_retail_value"],
                "low_stock_count": summary["low_stock_count"],
                "out_of_stock_count": summary["out_of_stock_count"],
                "at_risk_count": summary["low_stock_count"] + summary["out_of_stock_count"],
                "healthy_count": summary["healthy_count"],
                "active_shipments": len(active_shipments),
                "delayed_shipments": sum(1 for s in active_shipments if s.get("status") == "Delayed"),
                "open_alerts": len(open_alerts),
                "critical_alerts": sum(1 for a in open_alerts if a.get("severity") == "critical"),
                "store_count": len(stores_list),
                "sku_count": len(store.list_items("products")),
            },
            "store_health": store_health,
            "category_breakdown": category_breakdown,
            "low_stock_queue": low_stock_queue,
            "recent_shipments": all_shipments[:5],
            "recent_alerts": all_alerts[:6],
        }
    )


# ---------------------------------------------------------------------------
# Stores REST APIs
# ---------------------------------------------------------------------------
@app.route("/api/stores", methods=["GET"])
@login_required
def api_list_stores():
    stores_list = store.list_items("stores")
    rows, _ = build_enriched_inventory()
    shipments = store.list_items("shipments")

    result = []
    for st in sorted(stores_list, key=lambda s: (s.get("store_type") != "Warehouse", s.get("store_name", ""))):
        sid = st["store_id"]
        st_rows = [r for r in rows if r["store_id"] == sid]
        units = sum(r["quantity"] for r in st_rows)
        cap = int(st.get("capacity_units", 500)) or 500
        inbound = sum(
            1
            for s in shipments
            if s.get("destination_store_id") == sid and s.get("status") in ("Requested", "In Transit", "Delayed")
        )
        result.append(
            {
                **st,
                "sku_count": len(st_rows),
                "total_units": units,
                "retail_value": round(sum(r["retail_value"] for r in st_rows), 2),
                "low_stock_count": sum(1 for r in st_rows if r["stock_status"] == "low_stock"),
                "out_of_stock_count": sum(1 for r in st_rows if r["stock_status"] == "out_of_stock"),
                "healthy_count": sum(1 for r in st_rows if r["stock_status"] == "healthy"),
                "utilization_pct": min(100, round((units / cap) * 100)),
                "inbound_shipments": inbound,
            }
        )
    return jsonify({"ok": True, "stores": result})


@app.route("/api/stores", methods=["POST"])
@roles_required("admin", "regional_manager")
def api_create_store():
    user = get_current_user()
    body = request.get_json(silent=True) or {}
    name = str(body.get("store_name", "")).strip()
    code = str(body.get("store_code", "")).strip().upper()
    city = str(body.get("city", "")).strip()
    region = str(body.get("region", "")).strip()
    store_type = str(body.get("store_type", "Flagship")).strip()
    capacity = safe_int(body.get("capacity_units"), 500)

    if not name or not code or not city:
        return jsonify({"ok": False, "error": "Store name, code, and city are required."}), 400
    if store_type not in STORE_TYPES:
        return jsonify({"ok": False, "error": f"Store type must be one of: {', '.join(STORE_TYPES)}."}), 400
    if capacity is None or capacity < 50:
        return jsonify({"ok": False, "error": "Capacity must be at least 50 units."}), 400

    existing_codes = {s.get("store_code", "").upper() for s in store.list_items("stores")}
    if code in existing_codes:
        return jsonify({"ok": False, "error": f"Store code '{code}' already exists."}), 409

    store_id = f"STR-{uuid.uuid4().hex[:4].upper()}"
    new_store = {
        "store_id": store_id,
        "store_name": name,
        "store_code": code,
        "city": city,
        "region": region or "Northeast",
        "address": str(body.get("address", "")).strip(),
        "manager_name": str(body.get("manager_name", "")).strip(),
        "manager_email": str(body.get("manager_email", "")).strip().lower(),
        "store_type": store_type,
        "capacity_units": capacity,
        "status": "active",
        "created_at": utc_now_iso(),
    }
    store.put_item("stores", new_store, ("store_id",))

    # Optionally seed zeroed inventory rows for all existing SKUs
    if body.get("initialize_catalog", True):
        for pr in store.list_items("products"):
            store.put_item(
                "inventory",
                {
                    "store_id": store_id,
                    "sku": pr["sku"],
                    "quantity": 0,
                    "reorder_level": 8,
                    "max_level": 30,
                    "aisle_location": "TBD",
                    "last_restocked_at": "",
                    "updated_at": utc_now_iso(),
                    "updated_by": user["email"],
                },
                ("store_id", "sku"),
            )

    store.record_audit(
        action="STORE_CREATED",
        resource_type="store",
        resource_id=store_id,
        details=f"Added {store_type} location '{name}' ({code}) in {city}.",
        actor=user,
    )
    return jsonify({"ok": True, "store": new_store}), 201


@app.route("/api/stores/<store_id>", methods=["PUT"])
@roles_required("admin", "regional_manager")
def api_update_store(store_id: str):
    user = get_current_user()
    existing = store.get_item("stores", {"store_id": store_id})
    if not existing:
        return jsonify({"ok": False, "error": "Store not found."}), 404

    body = request.get_json(silent=True) or {}
    for field in ("store_name", "city", "region", "address", "manager_name", "manager_email", "status"):
        if field in body and body[field] is not None:
            existing[field] = str(body[field]).strip()
    if "store_type" in body and body["store_type"] in STORE_TYPES:
        existing["store_type"] = body["store_type"]
    if "capacity_units" in body:
        cap = safe_int(body["capacity_units"])
        if cap is None or cap < 50:
            return jsonify({"ok": False, "error": "Capacity must be at least 50 units."}), 400
        existing["capacity_units"] = cap

    store.put_item("stores", existing, ("store_id",))
    store.record_audit(
        action="STORE_UPDATED",
        resource_type="store",
        resource_id=store_id,
        details=f"Updated store details for '{existing['store_name']}'.",
        actor=user,
    )
    return jsonify({"ok": True, "store": existing})


@app.route("/api/stores/<store_id>", methods=["DELETE"])
@roles_required("admin")
def api_delete_store(store_id: str):
    user = get_current_user()
    existing = store.get_item("stores", {"store_id": store_id})
    if not existing:
        return jsonify({"ok": False, "error": "Store not found."}), 404

    active_shipments = [
        s
        for s in store.list_items("shipments")
        if s.get("status") in ("Requested", "In Transit", "Delayed")
        and store_id in (s.get("source_store_id"), s.get("destination_store_id"))
    ]
    if active_shipments:
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"Cannot delete store with {len(active_shipments)} active shipment(s). Complete or cancel them first.",
                }
            ),
            409,
        )

    for inv in store.query_inventory_by_store(store_id):
        store.delete_item("inventory", {"store_id": store_id, "sku": inv["sku"]})
    store.delete_item("stores", {"store_id": store_id})

    store.record_audit(
        action="STORE_DELETED",
        resource_type="store",
        resource_id=store_id,
        details=f"Deleted store '{existing['store_name']}' ({existing.get('store_code','')}).",
        actor=user,
    )
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Products & Inventory REST APIs
# ---------------------------------------------------------------------------
@app.route("/api/products", methods=["GET"])
@login_required
def api_list_products():
    products = sorted(store.list_items("products"), key=lambda p: p.get("sku", ""))
    return jsonify({"ok": True, "products": products})


@app.route("/api/products", methods=["POST"])
@roles_required("admin", "regional_manager")
def api_create_product():
    user = get_current_user()
    body = request.get_json(silent=True) or {}
    sku = str(body.get("sku", "")).strip().upper()
    name = str(body.get("name", "")).strip()
    category = str(body.get("category", "")).strip()
    unit_cost = safe_float(body.get("unit_cost"))
    unit_price = safe_float(body.get("unit_price"))
    initial_qty = safe_int(body.get("initial_qty"), 0)
    reorder_level = safe_int(body.get("reorder_level"), 10)
    max_level = safe_int(body.get("max_level"), 40)

    if not sku or not name or category not in CATEGORIES:
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"SKU, product name, and valid category ({', '.join(CATEGORIES)}) are required.",
                }
            ),
            400,
        )
    if unit_cost is None or unit_cost < 0 or unit_price is None or unit_price < 0:
        return jsonify({"ok": False, "error": "Unit cost and retail price must be valid non-negative numbers."}), 400
    if store.get_item("products", {"sku": sku}):
        return jsonify({"ok": False, "error": f"SKU '{sku}' already exists in the catalog."}), 409

    now = utc_now_iso()
    product = {
        "sku": sku,
        "name": name,
        "category": category,
        "size": str(body.get("size", "M")).strip() or "One Size",
        "color": str(body.get("color", "Neutral")).strip() or "Neutral",
        "season": str(body.get("season", "AW 2026")).strip() or "Core Essentials",
        "supplier": str(body.get("supplier", "StyleLane Direct")).strip() or "StyleLane Direct",
        "unit_cost": unit_cost,
        "unit_price": unit_price,
        "status": "active",
        "created_at": now,
        "updated_at": now,
    }
    store.put_item("products", product, ("sku",))

    # Populate inventory rows across all stores (or target store)
    target_store = str(body.get("store_id", "ALL")).strip()
    all_stores = store.list_items("stores")
    for st in all_stores:
        is_target = target_store == "ALL" or st["store_id"] == target_store
        qty = max(0, initial_qty or 0) if is_target else 0
        if st.get("store_type") == "Warehouse" and is_target and target_store == "ALL":
            qty = max(qty * 4, 80 if initial_qty else 0)
        store.put_item(
            "inventory",
            {
                "store_id": st["store_id"],
                "sku": sku,
                "quantity": qty,
                "reorder_level": max(1, reorder_level or 10) if st.get("store_type") != "Warehouse" else max(20, (reorder_level or 10) * 3),
                "max_level": max(10, max_level or 40) if st.get("store_type") != "Warehouse" else max(150, (max_level or 40) * 5),
                "aisle_location": str(body.get("aisle_location", "NEW-01")).strip() or "NEW-01",
                "last_restocked_at": now if qty > 0 else "",
                "updated_at": now,
                "updated_by": user["email"],
            },
            ("store_id", "sku"),
        )

    store.record_audit(
        action="PRODUCT_CREATED",
        resource_type="product",
        resource_id=sku,
        details=f"Added SKU '{name}' ({category}, ${unit_price:.2f}).",
        actor=user,
    )
    return jsonify({"ok": True, "product": product}), 201


@app.route("/api/products/<sku>", methods=["PUT"])
@roles_required("admin", "regional_manager")
def api_update_product(sku: str):
    user = get_current_user()
    sku = sku.upper()
    existing = store.get_item("products", {"sku": sku})
    if not existing:
        return jsonify({"ok": False, "error": "Product SKU not found."}), 404

    body = request.get_json(silent=True) or {}
    for field in ("name", "size", "color", "season", "supplier", "status"):
        if field in body and body[field] is not None:
            existing[field] = str(body[field]).strip()
    if "category" in body and body["category"] in CATEGORIES:
        existing["category"] = body["category"]
    if "unit_cost" in body:
        c = safe_float(body["unit_cost"])
        if c is not None and c >= 0:
            existing["unit_cost"] = c
    if "unit_price" in body:
        p = safe_float(body["unit_price"])
        if p is not None and p >= 0:
            existing["unit_price"] = p
    existing["updated_at"] = utc_now_iso()

    store.put_item("products", existing, ("sku",))
    store.record_audit(
        action="PRODUCT_UPDATED",
        resource_type="product",
        resource_id=sku,
        details=f"Updated catalog details for {sku} ({existing['name']}).",
        actor=user,
    )
    return jsonify({"ok": True, "product": existing})


@app.route("/api/products/<sku>", methods=["DELETE"])
@roles_required("admin")
def api_delete_product(sku: str):
    user = get_current_user()
    sku = sku.upper()
    existing = store.get_item("products", {"sku": sku})
    if not existing:
        return jsonify({"ok": False, "error": "Product SKU not found."}), 404

    for inv in store.list_items("inventory"):
        if inv.get("sku") == sku:
            store.delete_item("inventory", {"store_id": inv["store_id"], "sku": sku})
    store.delete_item("products", {"sku": sku})

    store.record_audit(
        action="PRODUCT_DELETED",
        resource_type="product",
        resource_id=sku,
        details=f"Removed SKU '{existing['name']}' and associated store inventory records.",
        actor=user,
    )
    return jsonify({"ok": True})


@app.route("/api/inventory", methods=["GET"])
@login_required
def api_list_inventory():
    store_filter = request.args.get("store_id", "ALL").strip()
    category_filter = request.args.get("category", "ALL").strip()
    status_filter = request.args.get("status", "ALL").strip()
    search = request.args.get("q", "").strip()

    rows, summary = build_enriched_inventory(
        store_filter=store_filter,
        category_filter=category_filter,
        status_filter=status_filter,
        search=search,
    )
    return jsonify({"ok": True, "items": rows, "summary": summary})


@app.route("/api/inventory/matrix", methods=["GET"])
@login_required
def api_inventory_matrix():
    stores_list = sorted(
        store.list_items("stores"),
        key=lambda s: (s.get("store_type") != "Warehouse", s.get("store_name", "")),
    )
    products_list = sorted(store.list_items("products"), key=lambda p: (p.get("category", ""), p.get("sku", "")))
    category_filter = request.args.get("category", "ALL").strip()
    search = request.args.get("q", "").strip().lower()

    if category_filter and category_filter != "ALL":
        products_list = [p for p in products_list if p.get("category") == category_filter]
    if search:
        products_list = [
            p
            for p in products_list
            if search in f"{p.get('sku','')} {p.get('name','')} {p.get('color','')}".lower()
        ]

    inv_map: Dict[str, Dict[str, Any]] = {}
    for inv in store.list_items("inventory"):
        qty = int(inv.get("quantity", 0))
        reorder = int(inv.get("reorder_level", 0))
        inv_map[f"{inv['store_id']}::{inv['sku']}"] = {
            "quantity": qty,
            "reorder_level": reorder,
            "max_level": int(inv.get("max_level", 30)),
            "aisle_location": inv.get("aisle_location", ""),
            "status": stock_status(qty, reorder),
        }

    return jsonify(
        {
            "ok": True,
            "stores": stores_list,
            "products": products_list,
            "cells": inv_map,
        }
    )


@app.route("/api/inventory/adjust", methods=["POST"])
@login_required
def api_adjust_inventory():
    user = get_current_user()
    body = request.get_json(silent=True) or {}
    store_id = str(body.get("store_id", "")).strip()
    sku = str(body.get("sku", "")).strip().upper()
    mode = str(body.get("mode", "delta")).strip().lower()  # delta | set | sale | restock | damage
    amount = safe_int(body.get("amount"))
    reason = str(body.get("reason", "")).strip() or f"{mode.title()} adjustment"

    if not store_id or not sku or amount is None:
        return jsonify({"ok": False, "error": "Store, SKU, and numeric quantity are required."}), 400
    if not user_can_access_store(user, store_id):
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"Permission denied. Your role is scoped to store '{user.get('assigned_store_id')}'.",
                }
            ),
            403,
        )

    store_obj = store.get_item("stores", {"store_id": store_id})
    product_obj = store.get_item("products", {"sku": sku})
    if not store_obj or not product_obj:
        return jsonify({"ok": False, "error": "Store or product SKU not found."}), 404

    inv = store.get_item("inventory", {"store_id": store_id, "sku": sku}) or {
        "store_id": store_id,
        "sku": sku,
        "quantity": 0,
        "reorder_level": 10,
        "max_level": 40,
        "aisle_location": "TBD",
        "last_restocked_at": "",
    }
    prev_qty = int(inv.get("quantity", 0))
    reorder_level = int(inv.get("reorder_level", 10))

    if mode == "set":
        new_qty = max(0, amount)
    elif mode in ("sale", "damage"):
        new_qty = max(0, prev_qty - abs(amount))
    elif mode == "restock":
        new_qty = max(0, prev_qty + abs(amount))
    else:
        new_qty = max(0, prev_qty + amount)

    now = utc_now_iso()
    inv["quantity"] = new_qty
    inv["updated_at"] = now
    inv["updated_by"] = user["email"]
    if new_qty > prev_qty:
        inv["last_restocked_at"] = now
    store.put_item("inventory", inv, ("store_id", "sku"))

    alert_triggered = evaluate_and_alert_stock(
        store_obj=store_obj,
        product_obj=product_obj,
        prev_qty=prev_qty,
        new_qty=new_qty,
        reorder_level=reorder_level,
    )

    store.record_audit(
        action="STOCK_ADJUSTED",
        resource_type="inventory",
        resource_id=f"{store_id}:{sku}",
        details=f"{mode.upper()}: {prev_qty} -> {new_qty} units at {store_obj['store_name']} ({reason}).",
        actor=user,
    )

    return jsonify(
        {
            "ok": True,
            "inventory": {
                **inv,
                "stock_status": stock_status(new_qty, reorder_level),
                "prev_quantity": prev_qty,
            },
            "alert_triggered": alert_triggered,
        }
    )


@app.route("/api/inventory/threshold", methods=["PUT"])
@roles_required("admin", "regional_manager", "store_manager")
def api_update_threshold():
    user = get_current_user()
    body = request.get_json(silent=True) or {}
    store_id = str(body.get("store_id", "")).strip()
    sku = str(body.get("sku", "")).strip().upper()
    reorder_level = safe_int(body.get("reorder_level"))
    max_level = safe_int(body.get("max_level"))

    if not store_id or not sku or reorder_level is None or max_level is None:
        return jsonify({"ok": False, "error": "Store, SKU, reorder level, and max level are required."}), 400
    if not user_can_access_store(user, store_id):
        return jsonify({"ok": False, "error": "Permission denied for this store."}), 403
    if reorder_level < 1 or max_level < reorder_level:
        return jsonify({"ok": False, "error": "Max level must be greater than or equal to reorder level (>= 1)."}), 400

    inv = store.get_item("inventory", {"store_id": store_id, "sku": sku})
    if not inv:
        return jsonify({"ok": False, "error": "Inventory record not found."}), 404

    inv["reorder_level"] = reorder_level
    inv["max_level"] = max_level
    if "aisle_location" in body:
        inv["aisle_location"] = str(body["aisle_location"]).strip()
    inv["updated_at"] = utc_now_iso()
    inv["updated_by"] = user["email"]
    store.put_item("inventory", inv, ("store_id", "sku"))

    store_obj = store.get_item("stores", {"store_id": store_id})
    product_obj = store.get_item("products", {"sku": sku})
    alert_triggered = None
    if store_obj and product_obj and int(inv["quantity"]) <= reorder_level:
        alert_triggered = evaluate_and_alert_stock(
            store_obj=store_obj,
            product_obj=product_obj,
            prev_qty=reorder_level + 1,
            new_qty=int(inv["quantity"]),
            reorder_level=reorder_level,
        )

    store.record_audit(
        action="THRESHOLD_UPDATED",
        resource_type="inventory",
        resource_id=f"{store_id}:{sku}",
        details=f"Set reorder={reorder_level}, max={max_level}, aisle='{inv.get('aisle_location','')}'.",
        actor=user,
    )
    return jsonify({"ok": True, "inventory": inv, "alert_triggered": alert_triggered})


@app.route("/api/inventory/export", methods=["GET"])
@login_required
def api_export_inventory_csv():
    rows, _ = build_enriched_inventory(
        store_filter=request.args.get("store_id", "ALL"),
        category_filter=request.args.get("category", "ALL"),
        status_filter=request.args.get("status", "ALL"),
        search=request.args.get("q", ""),
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Store ID",
            "Store Name",
            "Region",
            "SKU",
            "Product Name",
            "Category",
            "Size",
            "Color",
            "Aisle",
            "Quantity",
            "Reorder Level",
            "Max Level",
            "Status",
            "Unit Cost",
            "Unit Price",
            "Retail Value",
            "Updated At",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r["store_id"],
                r["store_name"],
                r["region"],
                r["sku"],
                r["product_name"],
                r["category"],
                r["size"],
                r["color"],
                r["aisle_location"],
                r["quantity"],
                r["reorder_level"],
                r["max_level"],
                r["stock_status"],
                f"{r['unit_cost']:.2f}",
                f"{r['unit_price']:.2f}",
                f"{r['retail_value']:.2f}",
                r["updated_at"],
            ]
        )

    filename = f"stylelane-inventory-{datetime.now(timezone.utc).strftime('%Y%m%d')}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Shipments & Restock Workflows REST APIs
# ---------------------------------------------------------------------------
@app.route("/api/shipments", methods=["GET"])
@login_required
def api_list_shipments():
    status_filter = request.args.get("status", "ALL").strip()
    store_filter = request.args.get("store_id", "ALL").strip()
    search = request.args.get("q", "").strip().lower()

    stores_map = {s["store_id"]: s for s in store.list_items("stores")}
    items = [enrich_shipment(s, stores_map) for s in store.list_items("shipments")]

    counts = {st: 0 for st in SHIPMENT_STATUSES}
    counts["ALL"] = len(items)
    for s in items:
        st = s.get("status", "")
        if st in counts:
            counts[st] += 1

    if status_filter and status_filter != "ALL":
        items = [s for s in items if s.get("status") == status_filter]
    if store_filter and store_filter != "ALL":
        items = [
            s
            for s in items
            if s.get("destination_store_id") == store_filter or s.get("source_store_id") == store_filter
        ]
    if search:
        items = [
            s
            for s in items
            if search
            in f"{s.get('shipment_id','')} {s.get('tracking_number','')} {s.get('source_store_name','')} {s.get('destination_store_name','')} {s.get('carrier','')}".lower()
        ]

    items.sort(key=lambda s: s.get("updated_at", ""), reverse=True)
    return jsonify({"ok": True, "shipments": items, "counts": counts})


@app.route("/api/shipments", methods=["POST"])
@roles_required("admin", "regional_manager", "store_manager")
def api_create_shipment():
    user = get_current_user()
    body = request.get_json(silent=True) or {}
    source_id = str(body.get("source_store_id", "STR-000")).strip()
    dest_id = str(body.get("destination_store_id", "")).strip()
    carrier = str(body.get("carrier", "StyleLane Fleet")).strip()
    eta = str(body.get("eta", date_offset_str(2))).strip()
    notes = str(body.get("notes", "")).strip()
    raw_items = body.get("items", [])

    if not dest_id:
        return jsonify({"ok": False, "error": "Destination store is required."}), 400
    if source_id == dest_id:
        return jsonify({"ok": False, "error": "Source and destination stores must be different."}), 400
    if not user_can_access_store(user, dest_id) and user.get("role") == "store_manager":
        return jsonify({"ok": False, "error": "Store Managers can only request shipments to their assigned store."}), 403

    stores_map = {s["store_id"]: s for s in store.list_items("stores")}
    if dest_id not in stores_map:
        return jsonify({"ok": False, "error": "Destination store not found."}), 404
    if source_id != "EXTERNAL" and source_id not in stores_map:
        return jsonify({"ok": False, "error": "Source store/warehouse not found."}), 404

    products_map = {p["sku"]: p for p in store.list_items("products")}
    clean_items = []
    for entry in raw_items:
        sku = str(entry.get("sku", "")).strip().upper()
        qty = safe_int(entry.get("quantity"))
        if not sku or sku not in products_map or qty is None or qty <= 0:
            continue
        clean_items.append(
            {
                "sku": sku,
                "product_name": products_map[sku]["name"],
                "quantity": qty,
            }
        )

    if not clean_items:
        return jsonify({"ok": False, "error": "Add at least one valid SKU with quantity greater than 0."}), 400

    now = utc_now_iso()
    seq_suffix = uuid.uuid4().hex[:3].upper()
    year = datetime.now(timezone.utc).strftime("%Y")
    shipment_id = f"SHP-{year}-{seq_suffix}"
    dst_code = stores_map[dest_id].get("store_code", "STR").split("-")[-1]
    tracking_number = str(body.get("tracking_number", "")).strip() or f"SLN-{secrets.randbelow(90000)+10000}-{dst_code}"

    initial_status = str(body.get("status", "Requested")).strip()
    if initial_status not in ("Requested", "In Transit"):
        initial_status = "Requested"

    shipment = {
        "shipment_id": shipment_id,
        "tracking_number": tracking_number,
        "source_store_id": source_id,
        "destination_store_id": dest_id,
        "items": clean_items,
        "carrier": carrier if carrier in CARRIERS else (carrier or "StyleLane Fleet"),
        "status": initial_status,
        "eta": eta,
        "notes": notes,
        "created_by": user["email"],
        "created_at": now,
        "updated_at": now,
        "delivered_at": "",
    }
    store.put_item("shipments", shipment, ("shipment_id",))

    total_units = sum(i["quantity"] for i in clean_items)
    dst_name = stores_map[dest_id]["store_name"]
    src_name = stores_map[source_id]["store_name"] if source_id in stores_map else "External Supplier"

    alert = store.publish_notification(
        event_type="SHIPMENT_CREATED",
        severity="info",
        store_id=dest_id,
        shipment_id=shipment_id,
        subject=f"[SHIPMENT] {shipment_id} {initial_status} to {dst_name}",
        message=(
            f"Shipment {shipment_id} ({tracking_number}) scheduled from {src_name} to {dst_name} "
            f"with {total_units} units across {len(clean_items)} SKU(s). ETA: {eta}."
        ),
    )

    store.record_audit(
        action="SHIPMENT_CREATED",
        resource_type="shipment",
        resource_id=shipment_id,
        details=f"{total_units} units queued from {src_name} -> {dst_name} ({carrier}).",
        actor=user,
    )
    return jsonify({"ok": True, "shipment": enrich_shipment(shipment, stores_map), "alert": alert}), 201


@app.route("/api/shipments/<shipment_id>/status", methods=["PATCH"])
@login_required
def api_update_shipment_status(shipment_id: str):
    user = get_current_user()
    shipment = store.get_item("shipments", {"shipment_id": shipment_id})
    if not shipment:
        return jsonify({"ok": False, "error": "Shipment not found."}), 404

    body = request.get_json(silent=True) or {}
    new_status = str(body.get("status", "")).strip()
    if new_status not in SHIPMENT_STATUSES:
        return jsonify({"ok": False, "error": f"Invalid status '{new_status}'."}), 400

    # Role permission check
    role = user.get("role")
    dst_id = shipment.get("destination_store_id", "")
    if role == "clerk":
        if new_status != "Delivered" or not user_can_access_store(user, dst_id):
            return jsonify({"ok": False, "error": "Inventory Clerks can only mark incoming shipments for their assigned store as Delivered."}), 403
    elif role == "store_manager":
        if not user_can_access_store(user, dst_id):
            return jsonify({"ok": False, "error": "Store Managers can only update shipments assigned to their store."}), 403

    cur_status = shipment.get("status", "Requested")
    if new_status != cur_status and new_status not in ALLOWED_SHIPMENT_TRANSITIONS.get(cur_status, set()):
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"Cannot move shipment from '{cur_status}' directly to '{new_status}'.",
                }
            ),
            409,
        )

    now = utc_now_iso()
    shipment["status"] = new_status
    shipment["updated_at"] = now
    if "eta" in body and body["eta"]:
        shipment["eta"] = str(body["eta"]).strip()
    if "notes" in body and body["notes"] is not None:
        shipment["notes"] = str(body["notes"]).strip()

    stores_map = {s["store_id"]: s for s in store.list_items("stores")}
    products_map = {p["sku"]: p for p in store.list_items("products")}
    dst_store = stores_map.get(dst_id, {"store_id": dst_id, "store_name": dst_id})
    src_id = shipment.get("source_store_id", "")

    reconciled_lines = []
    if new_status == "Delivered" and cur_status != "Delivered":
        shipment["delivered_at"] = now
        for line in shipment.get("items", []):
            sku = line["sku"]
            qty = int(line["quantity"])

            # Deduct from source warehouse/store (clamped at 0)
            if src_id and src_id != "EXTERNAL" and src_id in stores_map:
                src_inv = store.get_item("inventory", {"store_id": src_id, "sku": sku})
                if src_inv:
                    src_inv["quantity"] = max(0, int(src_inv.get("quantity", 0)) - qty)
                    src_inv["updated_at"] = now
                    src_inv["updated_by"] = user["email"]
                    store.put_item("inventory", src_inv, ("store_id", "sku"))

            # Increment destination store inventory
            dst_inv = store.get_item("inventory", {"store_id": dst_id, "sku": sku}) or {
                "store_id": dst_id,
                "sku": sku,
                "quantity": 0,
                "reorder_level": 10,
                "max_level": 40,
                "aisle_location": "RCV-01",
            }
            prev_qty = int(dst_inv.get("quantity", 0))
            new_qty = prev_qty + qty
            dst_inv["quantity"] = new_qty
            dst_inv["last_restocked_at"] = now
            dst_inv["updated_at"] = now
            dst_inv["updated_by"] = user["email"]
            store.put_item("inventory", dst_inv, ("store_id", "sku"))
            reconciled_lines.append({"sku": sku, "prev_qty": prev_qty, "new_qty": new_qty, "added": qty})

            # Auto-resolve open alerts if SKU recovered above reorder level
            reorder_lvl = int(dst_inv.get("reorder_level", 10))
            if new_qty > reorder_lvl:
                for alert in store.list_items("alerts"):
                    if (
                        not alert.get("resolved")
                        and alert.get("store_id") == dst_id
                        and alert.get("sku") == sku
                        and alert.get("event_type") in ("LOW_STOCK", "OUT_OF_STOCK")
                    ):
                        alert["resolved"] = True
                        alert["resolved_by"] = f"shipment:{shipment_id}"
                        alert["resolved_at"] = now
                        store.put_item("alerts", alert, ("alert_id",))

    store.put_item("shipments", shipment, ("shipment_id",))

    event_map = {
        "In Transit": ("SHIPMENT_TRANSIT", "info", f"[IN TRANSIT] Shipment {shipment_id} en route to {dst_store['store_name']}"),
        "Delayed": ("SHIPMENT_DELAYED", "warning", f"[WARNING] Shipment Delayed: {shipment_id} to {dst_store['store_name']}"),
        "Delivered": ("SHIPMENT_DELIVERED", "info", f"[DELIVERED] Shipment {shipment_id} received at {dst_store['store_name']}"),
        "Cancelled": ("SHIPMENT_CANCELLED", "warning", f"[CANCELLED] Shipment {shipment_id} to {dst_store['store_name']}"),
    }
    alert = None
    if new_status in event_map:
        ev_type, sev, subj = event_map[new_status]
        total_units = sum(int(i["quantity"]) for i in shipment.get("items", []))
        detail_msg = (
            f"Shipment {shipment_id} ({shipment.get('tracking_number','')}) status changed from "
            f"{cur_status} to {new_status} ({total_units} units). "
        )
        if new_status == "Delivered":
            detail_msg += "Store inventory levels have been automatically replenished and matching alerts resolved."
        elif new_status == "Delayed":
            detail_msg += f"Revised ETA: {shipment.get('eta','TBD')}. {shipment.get('notes','')}"
        alert = store.publish_notification(
            event_type=ev_type,
            severity=sev,
            store_id=dst_id,
            shipment_id=shipment_id,
            subject=subj,
            message=detail_msg.strip(),
        )

    store.record_audit(
        action=f"SHIPMENT_{new_status.upper().replace(' ', '_')}",
        resource_type="shipment",
        resource_id=shipment_id,
        details=f"Transitioned {cur_status} -> {new_status} for {dst_store['store_name']}.",
        actor=user,
    )
    return jsonify(
        {
            "ok": True,
            "shipment": enrich_shipment(shipment, stores_map),
            "reconciled": reconciled_lines,
            "alert": alert,
        }
    )


@app.route("/api/shipments/<shipment_id>", methods=["DELETE"])
@roles_required("admin", "regional_manager")
def api_delete_shipment(shipment_id: str):
    user = get_current_user()
    shipment = store.get_item("shipments", {"shipment_id": shipment_id})
    if not shipment:
        return jsonify({"ok": False, "error": "Shipment not found."}), 404
    if shipment.get("status") not in ("Requested", "Cancelled"):
        return jsonify({"ok": False, "error": "Only Requested or Cancelled shipments can be deleted."}), 409

    store.delete_item("shipments", {"shipment_id": shipment_id})
    store.record_audit(
        action="SHIPMENT_DELETED",
        resource_type="shipment",
        resource_id=shipment_id,
        details=f"Removed {shipment.get('status')} shipment record.",
        actor=user,
    )
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Alerts & Amazon SNS Console REST APIs
# ---------------------------------------------------------------------------
@app.route("/api/alerts", methods=["GET"])
@login_required
def api_list_alerts():
    severity = request.args.get("severity", "ALL").strip()
    resolved_param = request.args.get("resolved", "ALL").strip().lower()
    store_filter = request.args.get("store_id", "ALL").strip()
    search = request.args.get("q", "").strip().lower()

    stores_map = {s["store_id"]: s for s in store.list_items("stores")}
    alerts = store.list_items("alerts")

    summary = {
        "total": len(alerts),
        "open": sum(1 for a in alerts if not a.get("resolved")),
        "critical_open": sum(1 for a in alerts if not a.get("resolved") and a.get("severity") == "critical"),
        "sns_published": sum(1 for a in alerts if a.get("sns_status") == "Published"),
        "sns_simulated": sum(1 for a in alerts if a.get("sns_status") == "Simulated"),
        "sns_failed": sum(1 for a in alerts if a.get("sns_status") == "Failed"),
    }

    if severity and severity != "ALL":
        alerts = [a for a in alerts if a.get("severity") == severity]
    if resolved_param in ("true", "resolved"):
        alerts = [a for a in alerts if a.get("resolved")]
    elif resolved_param in ("false", "open"):
        alerts = [a for a in alerts if not a.get("resolved")]
    if store_filter and store_filter != "ALL":
        alerts = [a for a in alerts if a.get("store_id") == store_filter]
    if search:
        alerts = [
            a
            for a in alerts
            if search
            in f"{a.get('subject','')} {a.get('message','')} {a.get('sku','')} {a.get('event_type','')} {a.get('shipment_id','')}".lower()
        ]

    alerts.sort(key=lambda a: a.get("created_at", ""), reverse=True)
    enriched = [
        {
            **a,
            "store_name": stores_map.get(a.get("store_id", ""), {}).get(
                "store_name", "All Stores" if not a.get("store_id") else a.get("store_id")
            ),
        }
        for a in alerts
    ]
    return jsonify({"ok": True, "alerts": enriched, "summary": summary})


@app.route("/api/alerts/<alert_id>/resolve", methods=["POST"])
@roles_required("admin", "regional_manager", "store_manager")
def api_resolve_alert(alert_id: str):
    user = get_current_user()
    alert = store.get_item("alerts", {"alert_id": alert_id})
    if not alert:
        return jsonify({"ok": False, "error": "Alert not found."}), 404
    if alert.get("store_id") and not user_can_access_store(user, alert["store_id"]):
        return jsonify({"ok": False, "error": "Permission denied for this store's alert."}), 403

    alert["resolved"] = True
    alert["resolved_by"] = user["email"]
    alert["resolved_at"] = utc_now_iso()
    store.put_item("alerts", alert, ("alert_id",))

    store.record_audit(
        action="ALERT_RESOLVED",
        resource_type="alert",
        resource_id=alert_id,
        details=f"Resolved alert: {alert.get('subject','')}",
        actor=user,
    )
    return jsonify({"ok": True, "alert": alert})


@app.route("/api/alerts/<alert_id>/reopen", methods=["POST"])
@roles_required("admin", "regional_manager")
def api_reopen_alert(alert_id: str):
    user = get_current_user()
    alert = store.get_item("alerts", {"alert_id": alert_id})
    if not alert:
        return jsonify({"ok": False, "error": "Alert not found."}), 404

    alert["resolved"] = False
    alert["resolved_by"] = ""
    alert["resolved_at"] = ""
    store.put_item("alerts", alert, ("alert_id",))
    return jsonify({"ok": True, "alert": alert})


@app.route("/api/alerts/test-sns", methods=["POST"])
@roles_required("admin", "regional_manager")
def api_test_sns():
    user = get_current_user()
    body = request.get_json(silent=True) or {}
    subject = str(body.get("subject", "[TEST] StyleLane SNS Alert Check")).strip()
    message = str(
        body.get(
            "message",
            f"Verification alert dispatched by {user['email']} from StyleLane Cloud Console.",
        )
    ).strip()
    severity = str(body.get("severity", "info")).strip().lower()
    if severity not in ("info", "warning", "critical"):
        severity = "info"
    store_id = str(body.get("store_id", "")).strip()

    alert = store.publish_notification(
        event_type="SYSTEM_TEST",
        severity=severity,
        store_id=store_id,
        subject=subject,
        message=message,
    )
    store.record_audit(
        action="SNS_TEST_DISPATCHED",
        resource_type="sns",
        resource_id=alert["alert_id"],
        details=f"Status={alert['sns_status']} | Subject='{subject}'",
        actor=user,
    )
    return jsonify({"ok": True, "alert": alert, "mode": store.mode, "sns_topic_arn": SNS_TOPIC_ARN})


@app.route("/api/sns/status", methods=["GET"])
@login_required
def api_sns_status():
    alerts = store.list_items("alerts")
    return jsonify(
        {
            "ok": True,
            "mode": store.mode,
            "region": AWS_REGION,
            "topic_arn": SNS_TOPIC_ARN or "Not configured (Local simulation active)",
            "configured": bool(SNS_TOPIC_ARN),
            "published_count": sum(1 for a in alerts if a.get("sns_status") == "Published"),
            "simulated_count": sum(1 for a in alerts if a.get("sns_status") == "Simulated"),
            "failed_count": sum(1 for a in alerts if a.get("sns_status") == "Failed"),
        }
    )


# ---------------------------------------------------------------------------
# Users, RBAC & Audit Log REST APIs
# ---------------------------------------------------------------------------
@app.route("/api/users", methods=["GET"])
@roles_required("admin", "regional_manager")
def api_list_users():
    stores_map = {s["store_id"]: s for s in store.list_items("stores")}
    users = sorted(store.list_items("users"), key=lambda u: (-ROLES.get(u.get("role", ""), {}).get("level", 0), u.get("full_name", "")))
    result = []
    for u in users:
        pub = public_user(u)
        sid = pub.get("assigned_store_id", "ALL")
        pub["assigned_store_name"] = (
            "All Stores" if sid == "ALL" else stores_map.get(sid, {}).get("store_name", sid)
        )
        pub["role_label"] = ROLES.get(pub.get("role", ""), {}).get("label", pub.get("role", ""))
        result.append(pub)
    return jsonify({"ok": True, "users": result, "permissions": PERMISSION_MATRIX})


@app.route("/api/users", methods=["POST"])
@roles_required("admin")
def api_create_user():
    actor = get_current_user()
    body = request.get_json(silent=True) or {}
    full_name = str(body.get("full_name", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", "")).strip()
    role = str(body.get("role", "clerk")).strip()
    assigned_store_id = str(body.get("assigned_store_id", "ALL")).strip() or "ALL"

    if not full_name or not email or "@" not in email:
        return jsonify({"ok": False, "error": "Valid full name and email address are required."}), 400
    if len(password) < 8:
        return jsonify({"ok": False, "error": "Password must be at least 8 characters long."}), 400
    if role not in ROLES:
        return jsonify({"ok": False, "error": f"Role must be one of: {', '.join(ROLES.keys())}."}), 400
    if role in ("store_manager", "clerk") and assigned_store_id == "ALL":
        return jsonify({"ok": False, "error": "Store Managers and Inventory Clerks must be assigned to a specific store."}), 400
    if role in ("admin", "regional_manager"):
        assigned_store_id = "ALL"

    if any(u.get("email", "").lower() == email for u in store.list_items("users")):
        return jsonify({"ok": False, "error": f"A user with email '{email}' already exists."}), 409

    user_id = f"USR-{uuid.uuid4().hex[:4].upper()}"
    new_user = {
        "user_id": user_id,
        "email": email,
        "full_name": full_name,
        "role": role,
        "assigned_store_id": assigned_store_id,
        "password_hash": generate_password_hash(password),
        "status": "active",
        "created_at": utc_now_iso(),
        "last_login": "",
    }
    store.put_item("users", new_user, ("user_id",))

    store.publish_notification(
        event_type="ROLE_UPDATED",
        severity="info",
        store_id="" if assigned_store_id == "ALL" else assigned_store_id,
        subject=f"[RBAC] New User Created: {full_name} ({ROLES[role]['label']})",
        message=f"Administrator {actor['email']} provisioned {email} with role '{ROLES[role]['label']}' (scope: {assigned_store_id}).",
    )
    store.record_audit(
        action="USER_CREATED",
        resource_type="user",
        resource_id=user_id,
        details=f"Created {email} with role={role}, scope={assigned_store_id}.",
        actor=actor,
    )
    return jsonify({"ok": True, "user": public_user(new_user)}), 201


@app.route("/api/users/<user_id>", methods=["PUT"])
@roles_required("admin")
def api_update_user(user_id: str):
    actor = get_current_user()
    target = store.get_item("users", {"user_id": user_id})
    if not target:
        return jsonify({"ok": False, "error": "User not found."}), 404

    body = request.get_json(silent=True) or {}
    old_role = target.get("role")
    old_status = target.get("status")

    new_role = str(body.get("role", old_role)).strip()
    new_status = str(body.get("status", old_status)).strip()
    new_scope = str(body.get("assigned_store_id", target.get("assigned_store_id", "ALL"))).strip()

    if new_role not in ROLES:
        return jsonify({"ok": False, "error": "Invalid role specified."}), 400
    if new_status not in ("active", "inactive"):
        return jsonify({"ok": False, "error": "Status must be 'active' or 'inactive'."}), 400
    if new_role in ("admin", "regional_manager"):
        new_scope = "ALL"
    elif new_scope == "ALL":
        return jsonify({"ok": False, "error": "Store-scoped roles require an assigned store."}), 400

    # Safeguard: never remove/deactivate the last active admin
    if old_role == "admin" and (new_role != "admin" or new_status != "active"):
        active_admins = [
            u for u in store.list_items("users") if u.get("role") == "admin" and u.get("status") == "active"
        ]
        if len(active_admins) <= 1:
            return jsonify({"ok": False, "error": "Cannot demote or deactivate the last active Administrator."}), 409

    if "full_name" in body and body["full_name"]:
        target["full_name"] = str(body["full_name"]).strip()
    target["role"] = new_role
    target["status"] = new_status
    target["assigned_store_id"] = new_scope
    store.put_item("users", target, ("user_id",))

    if old_role != new_role or old_status != new_status:
        store.publish_notification(
            event_type="ROLE_UPDATED",
            severity="warning" if new_status == "inactive" else "info",
            store_id="" if new_scope == "ALL" else new_scope,
            subject=f"[RBAC] Access Updated for {target['full_name']}",
            message=(
                f"Administrator {actor['email']} updated {target['email']}: "
                f"role {old_role} -> {new_role}, status {old_status} -> {new_status}, scope={new_scope}."
            ),
        )

    store.record_audit(
        action="USER_UPDATED",
        resource_type="user",
        resource_id=user_id,
        details=f"{target['email']}: role {old_role}->{new_role}, status {old_status}->{new_status}, scope={new_scope}.",
        actor=actor,
    )
    return jsonify({"ok": True, "user": public_user(target)})


@app.route("/api/users/<user_id>/reset-password", methods=["POST"])
@roles_required("admin")
def api_reset_password(user_id: str):
    actor = get_current_user()
    target = store.get_item("users", {"user_id": user_id})
    if not target:
        return jsonify({"ok": False, "error": "User not found."}), 404

    body = request.get_json(silent=True) or {}
    new_password = str(body.get("password", "")).strip()
    if len(new_password) < 8:
        return jsonify({"ok": False, "error": "New password must be at least 8 characters long."}), 400

    target["password_hash"] = generate_password_hash(new_password)
    store.put_item("users", target, ("user_id",))
    store.record_audit(
        action="PASSWORD_RESET",
        resource_type="user",
        resource_id=user_id,
        details=f"Password reset by administrator for {target['email']}.",
        actor=actor,
    )
    return jsonify({"ok": True})


@app.route("/api/users/<user_id>", methods=["DELETE"])
@roles_required("admin")
def api_delete_user(user_id: str):
    actor = get_current_user()
    if actor["user_id"] == user_id:
        return jsonify({"ok": False, "error": "You cannot delete your own active account."}), 409
    target = store.get_item("users", {"user_id": user_id})
    if not target:
        return jsonify({"ok": False, "error": "User not found."}), 404
    if target.get("role") == "admin":
        active_admins = [
            u for u in store.list_items("users") if u.get("role") == "admin" and u.get("status") == "active"
        ]
        if len(active_admins) <= 1:
            return jsonify({"ok": False, "error": "Cannot delete the last active Administrator."}), 409

    store.delete_item("users", {"user_id": user_id})
    store.record_audit(
        action="USER_DELETED",
        resource_type="user",
        resource_id=user_id,
        details=f"Deleted user account {target['email']}.",
        actor=actor,
    )
    return jsonify({"ok": True})


@app.route("/api/audit-logs", methods=["GET"])
@roles_required("admin", "regional_manager")
def api_audit_logs():
    logs = store.list_items("audit_logs")
    logs.sort(key=lambda l: l.get("timestamp", ""), reverse=True)
    return jsonify({"ok": True, "logs": logs[:150]})


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def err_400(exc):
    if is_api_request():
        return jsonify({"ok": False, "error": "Bad request."}), 400
    return render_template("login.html"), 400


@app.errorhandler(403)
def err_403(exc):
    if is_api_request():
        return jsonify({"ok": False, "error": "Permission denied."}), 403
    return render_template("index.html", active_page="dashboard", access_error="Permission denied."), 403


@app.errorhandler(404)
def err_404(exc):
    if is_api_request():
        return jsonify({"ok": False, "error": "API endpoint or resource not found."}), 404
    if get_current_user():
        return render_template("index.html", active_page="dashboard"), 404
    return render_template("login.html"), 404


@app.errorhandler(ClientError)
def err_aws_client(exc):
    logger.error("AWS ClientError: %s", exc)
    code = exc.response.get("Error", {}).get("Code", "AWSClientError")
    if is_api_request():
        return jsonify({"ok": False, "error": f"AWS service error ({code}). Check IAM permissions and resource configuration."}), 502
    return render_template("index.html", active_page="dashboard", access_error=f"AWS error: {code}"), 502


@app.errorhandler(Exception)
def err_500(exc):
    logger.exception("Unhandled application error: %s", exc)
    if is_api_request():
        return jsonify({"ok": False, "error": "An internal server error occurred. Please check application logs."}), 500
    return render_template("login.html"), 500


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    logger.info("Starting StyleLane on http://%s:%s (mode=%s)", host, port, store.mode)
    app.run(host=host, port=port, debug=debug)
