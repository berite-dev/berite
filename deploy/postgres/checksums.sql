-- Fingerprint of the berite database: run it on the old and the new cluster and diff the output (docs/run/upgrading.md).
-- Same output = same rows (count + md5 of every table's rows as sorted text), sequences, owners, grants, roles and
-- collation. Read-only. Usage: docker compose exec -T db psql -X -At -U berite -d berite -f - < this file
SELECT 'collation', datcollate, datctype, pg_encoding_to_char(encoding) FROM pg_database WHERE datname = 'berite';
SELECT 'role', rolname, rolsuper, rolcanlogin, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
  FROM pg_roles WHERE rolname LIKE 'berite%' ORDER BY rolname;
SELECT 'owner', relkind, relname, relowner::regrole FROM pg_class
  WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'S', 'v', 'm') ORDER BY relname;
-- per privilege, not the aclitem text: its order follows grant order, and 17 added MAINTAIN ('m') for owners
SELECT 'grant', o.name, a.grantee::regrole, string_agg(a.privilege_type, ',' ORDER BY a.privilege_type)
  FROM (SELECT relname, relacl FROM pg_class WHERE relnamespace = 'public'::regnamespace
        UNION ALL SELECT 'schema public', nspacl FROM pg_namespace WHERE nspname = 'public') o(name, acl),
       aclexplode(o.acl) a
  WHERE a.privilege_type <> 'MAINTAIN' GROUP BY 2, 3 ORDER BY 2, a.grantee::regrole::text; -- by role name: OIDs differ after db-init on a new cluster
SELECT 'sequence', sequencename, last_value FROM pg_sequences WHERE schemaname = 'public' ORDER BY sequencename;
SELECT format('SELECT %L, %L, count(*), md5(coalesce(string_agg(t::text, E''\n'' ORDER BY t::text), '''')) FROM public.%I t',
              'table', tablename, tablename)
  FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename \gexec
