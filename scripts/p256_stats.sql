-- Domains whose served chain has an ECDSA P-256 CA key (field chain_ca_p256), latest live evaluation per domain.
-- Run: docker compose exec -T db psql -U tls -d tls_vn < scripts/p256_stats.sql
with latest as (
  select distinct on (j.domain_id) d.name, r.normalized n
  from scan_results r join scan_jobs j on j.id = r.job_id join domains d on d.id = j.domain_id
  join evaluations e on e.result_id = r.id
  where coalesce(r.parameters->>'mode', 'live') = 'live'
  order by j.domain_id, e.created_at desc, e.id),
g as (select case when name like '%.gov.vn' then 'gov.vn' when name like '%.edu.vn' then 'edu.vn' else 'other' end grp,
  (n->'observation_fields'->>'chain_ca_p256')::boolean p256 from latest)
select grp, count(*) domains, count(*) filter (where p256) p256_yes, count(p256) measured
from g group by rollup(grp) order by grp;
