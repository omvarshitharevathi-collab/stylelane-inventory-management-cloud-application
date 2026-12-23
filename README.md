# StyleLane Inventory Management Cloud Application

A cloud-ready, multi-store fashion & apparel retail inventory management platform built with **Python Flask**, **Boto3**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM Roles (Instance Profiles)**, and **Amazon EC2**.

---

## 1. Project Overview

StyleLane operates a central distribution warehouse (**Newark Central DC**) feeding multiple retail locations (**SoHo Flagship**, **Michigan Ave Boutique**, **Melrose Place Studio**, and **Back Bay Atelier**). This application centralizes real-time shelf visibility, automates low-stock and out-of-stock alerts via Amazon SNS, tracks restock shipments end-to-end with automatic stock reconciliation on delivery, and enforces role-based access control (RBAC) with an immutable security audit trail.

## 2. Problem Statement

Traditional retail inventory management systems often suffer from delayed restock alerts, poor visibility into multi-store product levels, and insecure role administration. Store managers frequently struggle to track shipments and maintain continuous shelf availability without automated notification channels. StyleLane solves this with a secure, scalable AWS + Flask cloud architecture featuring automated SNS notifications and centralized RBAC.

---

## 3. Key Features

- **Executive Overview Dashboard:** Live KPI cards (total units, retail valuation, low/out-of-stock SKUs, active shipments), per-store capacity utilization bars, category valuation breakdown, priority low-stock queue with one-click restock dispatch, and live SNS alert feed.
- **Multi-Store Inventory & Matrix Grid:** Switch between a rich searchable **Table View** and a color-coded **Store × SKU Matrix Heatmap**, adjust stock (restock, sale, damage, cycle count), edit reorder thresholds, add/delete SKUs, and export filtered inventory as **CSV**.
- **Automated Amazon SNS Alerts:** Crossing a SKU's reorder threshold (or hitting 0 units) automatically dispatches a `LOW_STOCK` or `OUT_OF_STOCK` notification. Replenishing above threshold auto-resolves matching open alerts and emits `RESTOCK_COMPLETED`. Shipment and RBAC updates also notify SNS.
- **End-to-End Shipment Tracking:** Multi-item restock/transfer shipment builder with **Auto-Fill Low Stock SKUs**, status pipeline (`Requested` → `In Transit` → `Delayed` → `Delivered` / `Cancelled`), and automatic warehouse deduction + destination store stock increment on delivery.
- **Store Network Management:** Manage warehouses, flagship boutiques, outlets, and pop-ups with real-time capacity utilization and inbound shipment tracking.
- **Centralized RBAC & Security Audit Logs:** Salted password hashing (`Werkzeug`), server-side sessions, store-scoped permissions across four roles (**Admin**, **Regional Manager**, **Store Manager**, **Inventory Clerk**), and immutable audit logging.
- **Dual-Mode Persistence:** Seamlessly connects to **Amazon DynamoDB & SNS** in AWS mode, or falls back to **persistent atomic JSON storage (`instance/demo_data.json`)** with local SNS simulation when AWS credentials/resources are unavailable.

---

## 4. Technology Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12, Flask 3.1, Gunicorn |
| AWS SDK | Boto3 / Botocore (default credential chain) |
| Database | Amazon DynamoDB (AWS) · Atomic JSON in `instance/` (Local Demo) |
| Notifications | Amazon SNS (AWS) · Simulated Dispatch Log (Local Demo) |
| Access Control | AWS IAM Roles & EC2 Instance Profiles + App-level RBAC |
| Hosting | Amazon EC2 (Linux) |
| Frontend | HTML5, CSS3, Vanilla JavaScript (zero heavy build step) |

---

## 5. Project Folder Structure

```text
stylelane/
├── app.py                     # Complete single-file Flask backend + DynamoDB/SNS layer
├── requirements.txt           # Python dependencies
├── .env.example               # Non-secret environment variable template
├── .gitignore
├── README.md                  # Full architecture & AWS deployment guide
├── aws/
│   └── iam-policy.json        # Least-privilege IAM policy for EC2 Instance Profile
├── instance/
│   └── demo_data.json         # Persistent local demo store (auto-seeded & preserved)
├── templates/
│   ├── base.html              # Responsive sidebar shell, mode badge, toasts
│   ├── login.html             # Editorial split login with quick-fill demo roles
│   ├── index.html             # Operations overview dashboard
│   ├── inventory.html         # Inventory table, matrix heatmap, SKU CRUD & CSV export
│   ├── stores.html            # Store network & warehouse management
│   ├── shipments.html         # Restock shipments & delivery reconciliation
│   ├── alerts.html            # SNS alert history & test notification dispatcher
│   └── users.html             # RBAC user administration, permission matrix & audit log
└── static/
    ├── css/style.css          # Editorial warm-ivory / obsidian / terracotta theme
    ├── js/script.js           # Shared API client, modals, toasts & utilities
    └── images/
        ├── logo.svg
        └── stylelane-hero.jpg
```

---

## 6. Application Architecture

```mermaid
flowchart LR
    U["Users (Admin / Regional / Store Mgr / Clerk)"] -->|HTTPS| EC2["Amazon EC2 (Nginx + Gunicorn + Flask app.py)"]
    EC2 -->|Instance Profile| IAM["AWS IAM Role (StyleLaneEC2Role)"]
    IAM -->|Least Privilege| DDB["Amazon DynamoDB (7 StyleLane_* Tables)"]
    IAM -->|sns:Publish| SNS["Amazon SNS Topic (StyleLane-Inventory-Alerts)"]
    SNS --> SUB["Email / SMS / Ops Subscribers"]
```

In **Local Demo Mode**, `app.py` swaps DynamoDB for thread-safe atomic writes to `instance/demo_data.json` and simulates SNS dispatches while preserving the exact alert schema, Message IDs, and API contracts.

---

## 7. Amazon DynamoDB Table Design

All table names are configurable via environment variables and use **On-Demand (`PAY_PER_REQUEST`)** billing for effortless scaling.

| Table Name (Default) | Env Var | Partition Key (PK) | Sort Key (SK) | Key Attributes |
| --- | --- | --- | --- | --- |
| `StyleLane_Users` | `DYNAMODB_USERS_TABLE` | `user_id` (S) | — | `email`, `full_name`, `role`, `assigned_store_id`, `password_hash`, `status`, `last_login` |
| `StyleLane_Stores` | `DYNAMODB_STORES_TABLE` | `store_id` (S) | — | `store_name`, `store_code`, `city`, `region`, `store_type`, `capacity_units`, `manager_email`, `status` |
| `StyleLane_Products` | `DYNAMODB_PRODUCTS_TABLE` | `sku` (S) | — | `name`, `category`, `size`, `color`, `season`, `supplier`, `unit_cost`, `unit_price`, `status` |
| `StyleLane_Inventory` | `DYNAMODB_INVENTORY_TABLE` | `store_id` (S) | `sku` (S) | `quantity`, `reorder_level`, `max_level`, `aisle_location`, `last_restocked_at`, `updated_at`, `updated_by` |
| `StyleLane_Shipments` | `DYNAMODB_SHIPMENTS_TABLE` | `shipment_id` (S) | — | `tracking_number`, `source_store_id`, `destination_store_id`, `items`, `carrier`, `status`, `eta`, `delivered_at` |
| `StyleLane_Alerts` | `DYNAMODB_ALERTS_TABLE` | `alert_id` (S) | — | `created_at`, `event_type`, `severity`, `store_id`, `sku`, `shipment_id`, `subject`, `message`, `sns_status`, `sns_message_id`, `resolved` |
| `StyleLane_AuditLogs` | `DYNAMODB_AUDIT_TABLE` | `log_id` (S) | — | `timestamp`, `actor_email`, `actor_role`, `action`, `resource_type`, `resource_id`, `details` |

### AWS CLI Table Creation Commands

```bash
export AWS_REGION=us-east-1

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_Users \
  --attribute-definitions AttributeName=user_id,AttributeType=S \
  --key-schema AttributeName=user_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_Stores \
  --attribute-definitions AttributeName=store_id,AttributeType=S \
  --key-schema AttributeName=store_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_Products \
  --attribute-definitions AttributeName=sku,AttributeType=S \
  --key-schema AttributeName=sku,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_Inventory \
  --attribute-definitions AttributeName=store_id,AttributeType=S AttributeName=sku,AttributeType=S \
  --key-schema AttributeName=store_id,KeyType=HASH AttributeName=sku,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_Shipments \
  --attribute-definitions AttributeName=shipment_id,AttributeType=S \
  --key-schema AttributeName=shipment_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_Alerts \
  --attribute-definitions AttributeName=alert_id,AttributeType=S \
  --key-schema AttributeName=alert_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $AWS_REGION --table-name StyleLane_AuditLogs \
  --attribute-definitions AttributeName=log_id,AttributeType=S \
  --key-schema AttributeName=log_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST
```

> When `app.py` connects to empty DynamoDB tables for the first time, it automatically seeds initial StyleLane stores, users, products, inventory levels, shipments, alerts, and audit logs.

---

## 8. IAM Role & Permission Requirements

**Never hardcode AWS access keys or secret keys.** Attach an IAM Instance Profile directly to the EC2 instance.

1. Open **aws/iam-policy.json** and replace `YOUR_REGION` and `YOUR_ACCOUNT_ID` with your values.
2. Create an IAM Policy named `StyleLaneAppPolicy` using that JSON.
3. Create an IAM Role named `StyleLaneEC2Role` with trusted entity **AWS Service → EC2**.
4. Attach `StyleLaneAppPolicy` to `StyleLaneEC2Role`.
5. Attach `StyleLaneEC2Role` to your EC2 instance under **Actions → Security → Modify IAM role**.

The policy enforces least privilege: only CRUD/Query/Scan actions on `StyleLane_*` tables and `sns:Publish` / `sns:GetTopicAttributes` on the `StyleLane-Inventory-Alerts` topic.

---

## 9. Amazon SNS Topic Configuration

```bash
# 1. Create the SNS topic
aws sns create-topic --region us-east-1 --name StyleLane-Inventory-Alerts

# 2. Subscribe an email address (confirm via inbox link)
aws sns subscribe --region us-east-1 \
  --topic-arn arn:aws:sns:us-east-1:YOUR_ACCOUNT_ID:StyleLane-Inventory-Alerts \
  --protocol email \
  --notification-endpoint ops@yourdomain.com
```

Copy the resulting Topic ARN into the `SNS_TOPIC_ARN` environment variable.

**Automated events published to SNS:**
- `OUT_OF_STOCK` (critical)
- `LOW_STOCK` (warning)
- `RESTOCK_COMPLETED` (info)
- `SHIPMENT_CREATED`, `SHIPMENT_TRANSIT`, `SHIPMENT_DELAYED`, `SHIPMENT_DELIVERED`, `SHIPMENT_CANCELLED`
- `ROLE_UPDATED` (RBAC security event)
- `SYSTEM_TEST` (manual verification from Alert Center)

---

## 10. Environment Variable Configuration

Copy `.env.example` to `.env` (or export via systemd). All variables are non-secret except `FLASK_SECRET_KEY`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATA_MODE` | `auto` | `auto` (use AWS if available, else local), `aws`, or `local` |
| `AWS_REGION` | `us-east-1` | AWS region for DynamoDB & SNS |
| `SNS_TOPIC_ARN` | `""` | Target SNS topic ARN for live alerts |
| `DYNAMODB_USERS_TABLE` | `StyleLane_Users` | Users table name |
| `DYNAMODB_STORES_TABLE` | `StyleLane_Stores` | Stores table name |
| `DYNAMODB_PRODUCTS_TABLE` | `StyleLane_Products` | Products table name |
| `DYNAMODB_INVENTORY_TABLE` | `StyleLane_Inventory` | Inventory composite-key table |
| `DYNAMODB_SHIPMENTS_TABLE` | `StyleLane_Shipments` | Shipments table name |
| `DYNAMODB_ALERTS_TABLE` | `StyleLane_Alerts` | SNS alert log table |
| `DYNAMODB_AUDIT_TABLE` | `StyleLane_AuditLogs` | RBAC audit log table |
| `FLASK_SECRET_KEY` | runtime random | Session signing key (set a fixed strong random value on EC2) |
| `PORT` | `5000` | Server port |

---

## 11. Local Installation & Running

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Open **http://127.0.0.1:5000** in your browser.

### Demo Login Accounts (Pre-Seeded)

| Role | Email | Password | Store Scope |
| --- | --- | --- | --- |
| **Admin** | `admin@stylelane.io` | `Admin@123` | All Stores |
| **Regional Manager** | `regional@stylelane.io` | `Region@123` | All Stores |
| **Store Manager** | `soho.mgr@stylelane.io` | `Store@123` | SoHo Flagship |
| **Inventory Clerk** | `clerk@stylelane.io` | `Clerk@123` | SoHo Flagship |

---

## 12. AWS EC2 Deployment Steps

1. **Launch EC2 Instance:** Amazon Linux 2023 or Ubuntu 22.04 (`t3.small` recommended). Security group: allow SSH (22, restricted IP), HTTP (80), HTTPS (443).
2. **Attach IAM Role:** Attach `StyleLaneEC2Role` instance profile (no access keys needed).
3. **Install dependencies & deploy code:**
   ```bash
   sudo dnf update -y && sudo dnf install -y python3 python3-pip git nginx
   git clone <your-repo-url> /opt/stylelane
   cd /opt/stylelane
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
4. **Configure non-secret environment (`/etc/stylelane.env`):**
   ```ini
   DATA_MODE=aws
   AWS_REGION=us-east-1
   SNS_TOPIC_ARN=arn:aws:sns:us-east-1:YOUR_ACCOUNT_ID:StyleLane-Inventory-Alerts
   FLASK_SECRET_KEY=<generate-via-python-secrets-token-hex-32>
   ```
5. **Create systemd service (`/etc/systemd/system/stylelane.service`):**
   ```ini
   [Unit]
   Description=StyleLane Inventory Cloud (Gunicorn)
   After=network.target

   [Service]
   User=ec2-user
   WorkingDirectory=/opt/stylelane
   EnvironmentFile=/etc/stylelane.env
   ExecStart=/opt/stylelane/.venv/bin/gunicorn -w 3 -b 127.0.0.1:8000 app:app
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now stylelane
   ```
6. **Reverse proxy via Nginx** forwarding port 80 → `http://127.0.0.1:8000`, and verify `/api/health` returns `"mode": "aws"`.

---

## 13. Testing Instructions

- **Health Check:** `GET /api/health` returns mode, AWS region, SNS status, and table mappings.
- **Auth & RBAC:** Sign in as `clerk@stylelane.io` and confirm user management and SKU deletion return `403`. Sign in as `admin@stylelane.io` to verify full control.
- **Automated SNS Threshold Alert:** Go to **Inventory & SKUs**, adjust any SKU down below its reorder limit (or to `0`), and confirm a `LOW_STOCK` / `OUT_OF_STOCK` alert immediately appears in **SNS Alerts**.
- **Shipment Reconciliation:** Create a restock shipment to a store, transition `Requested` → `In Transit` → `Delivered`, and verify store stock increases, source warehouse stock deducts, low-stock alerts auto-resolve, and `SHIPMENT_DELIVERED` publishes.
- **Persistence:** Restart `app.py` and confirm created SKUs, adjusted stock, shipments, and alerts persist in `instance/demo_data.json`.
- **AWS Verification:** After deploying to EC2 with `DATA_MODE=aws`, dispatch a test alert from **SNS Alerts** and confirm `sns_status: "Published"` and delivery to subscribed endpoints.
