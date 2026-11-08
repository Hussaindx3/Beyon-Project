-- Rows in every table, to compare the laptop's database with the server's after the move (DEPLOYMENT.md, section 6).
-- Counts only: no value of any row is shown. Run it on both, then compare the two outputs:
--   laptop (Command Prompt):  docker compose exec -T db sh -c "psql -U $POSTGRES_USER -d $POSTGRES_DB -At -F ' '" < infra\cloud\row_counts.sql
--   server (bash):            docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F " "' < infra/cloud/row_counts.sql
SELECT table_schema || '.' || table_name,
       (xpath('/row/c/text()',
              query_to_xml(format('SELECT count(*) AS c FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text
FROM information_schema.tables
WHERE table_type = 'BASE TABLE'
  AND table_schema NOT IN ('pg_catalog', 'information_schema')
ORDER BY 1;
