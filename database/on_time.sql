-- Optional. GitHub starts scheduled jobs late when it is busy, sometimes by hours.
-- This makes PostgreSQL start the check instead, exactly every 5 minutes.
-- Run it in the Supabase SQL editor, as the owner.
--
-- 1. On GitHub, make a fine-grained token for this repository only, with
--    "Actions: read and write" and nothing else.
-- 2. Store it once, and do not save it in any file:
--        SELECT vault.create_secret('THE TOKEN', 'yaqith_github_token');
-- 3. Run the rest of this file.

CREATE EXTENSION IF NOT EXISTS pg_cron;
CREATE EXTENSION IF NOT EXISTS pg_net;

SELECT cron.schedule('yaqith', '*/5 * * * *', $$
    SELECT net.http_post(
        url := 'https://api.github.com/repos/sattam-alshmlany/yaqith/actions/workflows/monitor.yml/dispatches',
        headers := jsonb_build_object(
            'Authorization', 'Bearer ' || (SELECT decrypted_secret FROM vault.decrypted_secrets
                                           WHERE name = 'yaqith_github_token'),
            'Accept', 'application/vnd.github+json',
            'User-Agent', 'yaqith'),
        body := '{"ref": "main"}'::jsonb)
$$);

-- To stop it:  SELECT cron.unschedule('yaqith');
