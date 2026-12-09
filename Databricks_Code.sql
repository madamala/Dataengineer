{
 
    --sql\n",
    -- Keep the current partition columns as clustering keys,
    ALTER TABLE my_table REPLACE PARTITIONED BY WITH CLUSTER BY;,
    -- Or cluster on different columns (e.g. table was partitioned by year, month, day)
    ALTER TABLE my_table REPLACE PARTITIONED BY WITH CLUSTER BY (day, id);
    --OPTIMIZE my_table;
    -- Or let Databricks pick and adjust keys (Unity Catalog managed tables only)
    ALTER TABLE my_table REPLACE PARTITIONED BY WITH CLUSTER BY AUTO;
   