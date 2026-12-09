-- =====================================================================
-- Databricks Unity Catalog ABAC: end-to-end example
-- Scenario: retail "orders" data. Goals:
--   1. Mask PII (email, SSN, phone) for everyone except privacy officers
--   2. Regional row-level security: regional sales groups see only their rows
--   3. Everything driven by governed tags, applied once at catalog level
--
-- Requirements: serverless compute or DBR 16.4+. Run as a user with
-- MANAGE on the catalog (or owner) and ASSIGN on the governed tags.
-- Verify syntax against current docs (some ABAC features are Beta):
-- https://docs.databricks.com/aws/en/data-governance/unity-catalog/abac/
-- =====================================================================

-- ---------------------------------------------------------------------
-- STEP 0 (UI / API, not SQL): create GOVERNED TAGS at the account level
-- (Account Console or Catalog Explorer > Governed tags). Create:
--   pii     : allowed values  email, ssn, phone
--   region  : allowed values  col      (marks the column holding region code)
-- Grant ASSIGN on these tags to the data engineers who will tag columns.
-- Regular (non-governed) tags will NOT drive policies.
--
-- Account groups used below (create in the account console):
--   emea_sales, amer_sales, apac_sales, data_analysts, privacy_officers, admins
-- ---------------------------------------------------------------------

-- ---------------------------------------------------------------------
-- STEP 1: sample data
-- ---------------------------------------------------------------------
CREATE CATALOG IF NOT EXISTS retail;
CREATE SCHEMA  IF NOT EXISTS retail.sales;
CREATE SCHEMA  IF NOT EXISTS retail.governance;   -- holds the policy UDFs

CREATE OR REPLACE TABLE retail.sales.customers_tmp (
  customer_id BIGINT,
  full_name   STRING,
  email       STRING,
  phone       STRING,
  ssn         STRING,
  region      STRING      -- 'EMEA' | 'AMER' | 'APAC'
);

INSERT INTO retail.sales.customers_tmp VALUES
  (1, 'Ana Mallik',   'ana@example.com',   '+351-912-345-678', '123-45-6789', 'EMEA'),
  (2, 'Bob Hansa',   'bob@example.com',   '+1-555-010-2000',  '987-65-4321', 'AMER'),
  (3, 'Chen Sravanthi',    'chen@example.com',  '+86-10-5555-1212', '555-12-3456', 'APAC'),
  (4, 'Dina Shreyas', 'dina@example.com',  '+971-4-555-0101',  '111-22-3333', 'EMEA');

CREATE OR REPLACE TABLE retail.sales.orders (
  order_id    BIGINT,
  customer_id BIGINT,
  amount      DECIMAL(10,2),
  region      STRING
);

INSERT INTO retail.sales.orders VALUES
  (100, 1, 250.00, 'EMEA'),
  (101, 2, 90.50,  'AMER'),
  (102, 3, 410.00, 'APAC'),
  (103, 4, 75.25,  'EMEA');

-- ---------------------------------------------------------------------
-- STEP 2: apply governed tags to COLUMNS (data engineers do this)
-- ---------------------------------------------------------------------
ALTER TABLE retail.sales.customers ALTER COLUMN email SET TAGS ('pii' = 'email');
ALTER TABLE retail.sales.customers ALTER COLUMN phone SET TAGS ('pii' = 'phone');
ALTER TABLE retail.sales.customers ALTER COLUMN ssn   SET TAGS ('pii' = 'ssn');
--ALTER TABLE retail.sales.customers_tmp SET TBLPROPERTIES ('delta.columnMapping.mode' = 'name');
--ALTER TABLE retail.sales.customers_tmp RENAME COLUMN email TO email_1;
--Drop TABLE retail.sales.customers_tmp

ALTER TABLE retail.sales.customers ALTER COLUMN region SET TAGS ('region' = 'col');
ALTER TABLE retail.sales.orders ALTER COLUMN region SET TAGS ('region' = 'col');


-- ---------------------------------------------------------------------
-- STEP 3: policy UDFs (governance team owns these)
-- ---------------------------------------------------------------------

-- 3a. Column masks
CREATE OR REPLACE FUNCTION retail.governance.mask_email(v STRING)
  RETURNS STRING
  RETURN CASE WHEN v IS NULL THEN NULL
              ELSE concat('***@', substring_index(v, '@', -1)) END;

CREATE OR REPLACE FUNCTION retail.governance.mask_last_n(v STRING, n INT)
  RETURNS STRING
  RETURN CASE WHEN v IS NULL THEN NULL
              ELSE concat(repeat('*', greatest(length(v) - n, 0)), right(v, n)) END;

-- 3b. Row filter: returns TRUE if the caller may see the row.
-- Rows where it returns FALSE are excluded.
CREATE OR REPLACE FUNCTION retail.governance.region_filter(row_region STRING)
  RETURNS BOOLEAN
  RETURN
       (row_region = 'EMEA' AND is_account_group_member('emea_sales'))
    OR (row_region = 'AMER' AND is_account_group_member('amer_sales'))
    OR (row_region = 'APAC' AND is_account_group_member('apac_sales'))
    OR is_account_group_member('data_analysts');   -- analysts see all regions

-- Policy principals need EXECUTE on the UDFs (or define inline).
GRANT EXECUTE ON FUNCTION retail.governance.mask_email     TO `account users`;
GRANT EXECUTE ON FUNCTION retail.governance.mask_last_n    TO `account users`;
GRANT EXECUTE ON FUNCTION retail.governance.region_filter  TO `account users`;

-- ---------------------------------------------------------------------
-- STEP 4: policies, attached once at CATALOG level (inherited downward)
-- ---------------------------------------------------------------------

-- 4a. Mask emails
CREATE OR REPLACE POLICY mask_email_policy
ON CATALOG retail
COMMENT 'Mask email domains for all but privacy officers'
COLUMN MASK retail.governance.mask_email
TO `account users` EXCEPT `privacy_officers`, `admins_2`
FOR TABLES
MATCH COLUMNS has_tag_value('pii', 'email') AS c
ON COLUMN c;

-- 4b. Mask SSN (show last 4)
CREATE OR REPLACE POLICY mask_ssn_policy
ON CATALOG retail
COLUMN MASK retail.governance.mask_last_n
TO `account users` EXCEPT `privacy_officers`, `admins_2`
FOR TABLES
MATCH COLUMNS has_tag_value('pii', 'ssn') AS c
ON COLUMN c
USING COLUMNS (4);

-- 4c. Mask phone (show last 3)
CREATE OR REPLACE POLICY mask_phone_policy
ON CATALOG retail
COLUMN MASK retail.governance.mask_last_n
TO `account users` EXCEPT `privacy_officers`, `admins_2`
FOR TABLES
MATCH COLUMNS has_tag_value('pii', 'phone') AS c
ON COLUMN c
USING COLUMNS (3);

-- 4d. Regional row filter: applies to ANY table with a region-tagged column
CREATE OR REPLACE POLICY regional_rls
ON CATALOG retail
COMMENT 'Regional sales teams see only their own region'
ROW FILTER retail.governance.region_filter
TO `emea_sales`, `amer_sales`, `apac_sales`, `data_analysts`
FOR TABLES
MATCH COLUMNS has_tag_value('region', 'col') AS r
USING COLUMNS (r);

-- Note: privacy_officers / admins are not in the TO list, so the row filter
-- does not apply to them. Anyone in NONE of the groups and not in a TO list
-- is also unfiltered by this policy; if you want default-deny, add
-- `account users` to TO and rely on the UDF returning FALSE for non-members.

-- ---------------------------------------------------------------------
-- STEP 5: test queries (run as different users / groups)
-- ---------------------------------------------------------------------

-- As a member of emea_sales (not privacy_officers):
--   expect rows 1 and 4 only; email -> ***@example.com; ssn -> *******6789
SELECT * FROM retail.sales.customers;
--SELECT * FROM retail.sales.customers_tmp;
SELECT * FROM retail.sales.orders;      -- same policy applies automatically

-- As data_analysts: all 4 rows, PII still masked.
SELECT customer_id, email, ssn, phone, region FROM retail.sales.customers;

-- As privacy_officers: PII unmasked.
SELECT customer_id, email, ssn FROM retail.sales.customers;

-- A NEW table is protected automatically once its columns are tagged:
CREATE OR REPLACE TABLE retail.sales.returns (
  return_id BIGINT, region STRING, contact_email STRING);
ALTER TABLE retail.sales.returns ALTER COLUMN region        SET TAGS ('region' = 'col');
ALTER TABLE retail.sales.returns ALTER COLUMN contact_email SET TAGS ('pii' = 'email');
SELECT * FROM retail.sales.returns;     -- filtered + masked, no new policy needed

-- ---------------------------------------------------------------------
-- STEP 6: inspect / maintain
-- ---------------------------------------------------------------------
-- See policies and tags in Catalog Explorer, or the REST API.
-- Audit access via system.access.audit.

-- Remove a policy:
-- DROP POLICY mask_phone_policy ON CATALOG retail;
-- DROP POLICY regional_rls      ON CATALOG retail;

-- ---------------------------------------------------------------------
-- GOTCHAS
--  * Conflicting distinct masks/filters for the same user+column/table block access.
--  * Mask UDF return type must be castable to the column type.
--  * Policies can't attach directly to views; views evaluate with the owner's identity.
--  * Use serverless or DBR 16.4+ for tables secured by ABAC.
--  * ALTER TABLE ... ALTER COLUMN ... SET TAGS is the column-tagging syntax (SET TAG ON COLUMN is not valid).
-- ---------------------------------------------------------------------
