-- TLS 1.0/1.1/1.3 acceptance by domain suffix, latest live evaluation per domain (same logic as backend/statistics.py).
-- Run: docker compose exec -T db psql -U tls -d tls_vn < scripts/suffix_stats.sql
with latest as (
  select distinct on (j.domain_id) d.name, r.normalized n
  from scan_results r join scan_jobs j on j.id = r.job_id join domains d on d.id = j.domain_id
  join evaluations e on e.result_id = r.id
  where coalesce(r.parameters->>'mode', 'live') = 'live'
  order by j.domain_id, e.created_at desc, e.id),
g as (select case when name like '%.gov.vn' then 'gov.vn' when name like '%.edu.vn' then 'edu.vn' else 'other' end grp,
  case when n->>'negotiated_version' = 'TLSv1' then true else (n->'supported_versions'->>'TLSv1')::boolean end t10,
  case when n->>'negotiated_version' = 'TLSv1.1' then true else (n->'supported_versions'->>'TLSv1.1')::boolean end t11,
  case when n->>'negotiated_version' = 'TLSv1.3' then true else (n->'supported_versions'->>'TLSv1.3')::boolean end t13
  from latest)
select grp, count(*) domains,
  count(*) filter (where t10) t10_yes, count(t10) t10_measured,
  count(*) filter (where t11) t11_yes, count(t11) t11_measured,
  count(*) filter (where (t10 or t11) and t10 is not null and t11 is not null) old_yes,
  count(*) filter (where t10 is not null and t11 is not null) old_measured,
  count(*) filter (where t13) t13_yes, count(t13) t13_measured
from g group by rollup(grp) order by grp;
