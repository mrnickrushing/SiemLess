-- Background volume for scripts/bench_search.py: 2M synthetic events over the
-- last 29 days (≈ 70k/day) with a realistic severity mix. ~90 s on 4 vCPU.
INSERT INTO security_events (id, timestamp, log_source, log_type, severity, category, action, message, source_ip, "user", hostname)
SELECT gen_random_uuid(),
       now() - (random() * interval '29 days'),
       'bench',
       (ARRAY['syslog','cloudtrail','okta','entra','k8s_audit','windows_event','auditd'])[1 + (g % 7)],
       (ARRAY['info','info','low','low','low','medium','medium','high','critical'])[1 + floor(random() * 9)::int],
       (ARRAY['authentication','network','process','file','system'])[1 + (g % 5)],
       (ARRAY['success','failed','allowed','blocked'])[1 + (g % 4)],
       'synthetic event ' || g || ' user' || (g % 500) || ' from 198.51.100.' || (g % 250),
       '198.51.100.' || (g % 250),
       'user' || (g % 500),
       'host' || (g % 120)
FROM generate_series(1, 2000000) g;
ANALYZE security_events;
