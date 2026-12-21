-- Eumel Collection: dynamischer Katalog und geschützte Verwaltung.
-- Einmal im SQL-Editor ausführen. Bestehende Sammlungen bleiben unverändert.
-- Anschließend den eigenen Admin-Benutzer separat freischalten.
BEGIN;

ALTER TABLE public.figures ADD COLUMN IF NOT EXISTS published boolean NOT NULL DEFAULT true;
ALTER TABLE public.figures ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true;
ALTER TABLE public.figures ALTER COLUMN published SET DEFAULT false;
ALTER TABLE public.figures ALTER COLUMN active SET DEFAULT false;

CREATE TABLE IF NOT EXISTS public.eumel_admins (
  user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE
);
ALTER TABLE public.eumel_admins ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.eumel_admins FROM PUBLIC, anon, authenticated;

ALTER TABLE public.figures ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.editions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.figures, public.editions FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.eumel_is_admin()
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
 SELECT EXISTS (SELECT 1 FROM public.eumel_admins a WHERE a.user_id = auth.uid());
$$;
REVOKE ALL ON FUNCTION public.eumel_is_admin() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.eumel_is_admin() TO authenticated;

-- Nur dieser separate Bilder-Bucket wird neu eingerichtet.
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('eumel-figuren', 'eumel-figuren', true, 8388608,
        ARRAY['image/png','image/webp','image/jpeg']::text[])
ON CONFLICT (id) DO NOTHING;
DROP POLICY IF EXISTS eumel_admin_upload ON storage.objects;
CREATE POLICY eumel_admin_upload ON storage.objects
FOR INSERT TO authenticated
WITH CHECK (bucket_id = 'eumel-figuren' AND public.eumel_is_admin());
-- Auch bei bereits vorhandenen allgemeinen Storage-Policies bleibt dieser Bucket geschützt.
DROP POLICY IF EXISTS eumel_anon_upload_guard ON storage.objects;
CREATE POLICY eumel_anon_upload_guard ON storage.objects AS RESTRICTIVE
FOR INSERT TO anon WITH CHECK (bucket_id <> 'eumel-figuren');
DROP POLICY IF EXISTS eumel_auth_upload_guard ON storage.objects;
CREATE POLICY eumel_auth_upload_guard ON storage.objects AS RESTRICTIVE
FOR INSERT TO authenticated WITH CHECK (bucket_id <> 'eumel-figuren' OR public.eumel_is_admin());
DROP POLICY IF EXISTS eumel_image_update_guard ON storage.objects;
CREATE POLICY eumel_image_update_guard ON storage.objects AS RESTRICTIVE
FOR UPDATE TO anon, authenticated USING (bucket_id <> 'eumel-figuren')
WITH CHECK (bucket_id <> 'eumel-figuren');
DROP POLICY IF EXISTS eumel_image_delete_guard ON storage.objects;
CREATE POLICY eumel_image_delete_guard ON storage.objects AS RESTRICTIVE
FOR DELETE TO anon, authenticated USING (bucket_id <> 'eumel-figuren');

-- Alte GitHub-Bilder bleiben nutzbar; neue Bilder kommen aus Storage.
CREATE OR REPLACE FUNCTION public.eumel_image_url(p_image text)
RETURNS text LANGUAGE sql IMMUTABLE SET search_path = ''
AS $$
 SELECT CASE
  WHEN p_image IS NULL OR p_image = '' THEN ''
  WHEN p_image LIKE 'https://%' THEN p_image
  WHEN p_image = 'Pinguin-Eumel.webp'
    THEN 'https://eumeltaante1302.github.io/eumel-collection/Pinguin-Eumel.png'
  ELSE 'https://eumeltaante1302.github.io/eumel-collection/' || p_image
 END;
$$;
REVOKE ALL ON FUNCTION public.eumel_image_url(text) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.get_eumel_catalog()
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
 SELECT COALESCE(jsonb_agg(
    jsonb_build_object('id', e.id, 'name', e.name, 'figures',
      (SELECT COALESCE(jsonb_agg(
         jsonb_build_object('id',f.id,'name',f.name,'rarity',f.rarity,
           'image',public.eumel_image_url(f.image),'active',f.active,
           'chance',CASE WHEN f.active AND f.chance > 0 THEN
             ROUND(100 * f.chance / NULLIF((SELECT SUM(a.chance) FROM public.figures a
                  WHERE a.active AND a.published AND a.chance > 0),0),3)
             ELSE 0 END)
       ORDER BY length(f.id), f.id), '[]'::jsonb)
       FROM public.figures f WHERE f.edition_id=e.id AND f.published))
   ORDER BY e.id), '[]'::jsonb)
 FROM public.editions e
 WHERE EXISTS (SELECT 1 FROM public.figures f WHERE f.edition_id=e.id AND f.published);
$$;
REVOKE ALL ON FUNCTION public.get_eumel_catalog() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_eumel_catalog() TO anon, authenticated;

-- Admin-Liste: enthält auch Entwürfe. Zugriff ausschließlich nach UID-Freigabe.
CREATE OR REPLACE FUNCTION public.eumel_admin_catalog()
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
 IF NOT public.eumel_is_admin() THEN RAISE EXCEPTION 'Kein Admin-Zugriff' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object(
   'editions', (SELECT COALESCE(jsonb_agg(to_jsonb(e) ORDER BY e.id),'[]'::jsonb) FROM public.editions e),
   'figures', (SELECT COALESCE(jsonb_agg(to_jsonb(f) || jsonb_build_object('image_url',public.eumel_image_url(f.image))
                     ORDER BY length(f.id),f.id),'[]'::jsonb) FROM public.figures f)
 );
END;
$$;

CREATE OR REPLACE FUNCTION public.eumel_admin_save_edition(p_id integer,p_name text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
DECLARE v_id integer;
BEGIN
 IF NOT public.eumel_is_admin() THEN RAISE EXCEPTION 'Kein Admin-Zugriff' USING ERRCODE='42501'; END IF;
 IF length(trim(COALESCE(p_name,''))) NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'Bitte einen Editionsnamen eingeben (1 bis 100 Zeichen).'; END IF;
 PERFORM pg_advisory_xact_lock(917403210);
 IF p_id IS NULL THEN
  SELECT COALESCE(MAX(id),0)+1 INTO v_id FROM public.editions;
  INSERT INTO public.editions(id,name) VALUES(v_id,trim(p_name));
 ELSE
  UPDATE public.editions SET name=trim(p_name) WHERE id=p_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'Edition nicht gefunden.'; END IF;
  v_id := p_id;
 END IF;
 RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.eumel_admin_save_figure(
 p_id text, p_edition_id integer, p_name text, p_rarity text,
 p_chance numeric, p_image text, p_published boolean, p_active boolean
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
DECLARE v_id text; v_num bigint; v_old public.figures%ROWTYPE;
BEGIN
 IF NOT public.eumel_is_admin() THEN RAISE EXCEPTION 'Kein Admin-Zugriff' USING ERRCODE='42501'; END IF;
 IF length(trim(COALESCE(p_name,''))) NOT BETWEEN 1 AND 100 THEN RAISE EXCEPTION 'Bitte einen Namen eingeben (1 bis 100 Zeichen).'; END IF;
 IF p_rarity IS NULL OR p_rarity NOT IN ('Episch','Legendär','Galaktisch') THEN RAISE EXCEPTION 'Ungültige Seltenheit.'; END IF;
 IF p_chance IS NULL OR p_chance < 0 OR p_chance > 10000 OR p_chance = 'NaN'::numeric THEN
   RAISE EXCEPTION 'Das Ziehungsgewicht muss zwischen 0 und 10000 liegen.';
 END IF;
 IF p_active IS NULL OR p_published IS NULL THEN RAISE EXCEPTION 'Status fehlt.'; END IF;
 IF p_active AND (NOT p_published OR p_chance <= 0) THEN RAISE EXCEPTION 'Eine aktive Figur muss veröffentlicht sein und ein positives Gewicht haben.'; END IF;
 IF NOT EXISTS (SELECT 1 FROM public.editions WHERE id=p_edition_id) THEN RAISE EXCEPTION 'Edition nicht gefunden.'; END IF;
 PERFORM pg_advisory_xact_lock(917403210);
 IF p_id IS NOT NULL THEN
  SELECT * INTO v_old FROM public.figures WHERE id=p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Eumel nicht gefunden.'; END IF;
  IF v_old.edition_id <> p_edition_id THEN RAISE EXCEPTION 'Eine bestehende Figur kann nicht in eine andere Edition verschoben werden.'; END IF;
  IF v_old.published AND NOT p_published THEN RAISE EXCEPTION 'Veröffentlichte Eumels bleiben im Album; du kannst sie aus der Ziehung nehmen.'; END IF;
 END IF;
 -- Neue Bild-URLs sind ausschließlich aus unserem eigenen Bilder-Bucket erlaubt.
 IF p_image IS NULL OR p_image = '' THEN RAISE EXCEPTION 'Bitte ein Bild hochladen.'; END IF;
 IF (p_id IS NULL OR p_image IS DISTINCT FROM v_old.image)
 AND p_image !~ '^https://yiujornnzvnwqghgltjr[.]supabase[.]co/storage/v1/object/public/eumel-figuren/[A-Za-z0-9._/-]+$' THEN
   RAISE EXCEPTION 'Bitte ein Bild über die Verwaltung hochladen.';
 END IF;
 IF p_id IS NULL THEN
    SELECT COALESCE(MAX(id::bigint),0)+1 INTO v_num FROM public.figures WHERE id ~ '^[0-9]+$';
    v_id := lpad(v_num::text,GREATEST(3,length(v_num::text)),'0');
    INSERT INTO public.figures(id,edition_id,name,rarity,chance,image,published,active)
      VALUES(v_id,p_edition_id,trim(p_name),p_rarity,p_chance,p_image,p_published,p_active);
 ELSE
    v_id := p_id;
    UPDATE public.figures SET name=trim(p_name),rarity=p_rarity,chance=p_chance,
       image=p_image,published=p_published,active=p_active WHERE id=v_id;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM public.figures WHERE active AND published AND chance>0) THEN
   RAISE EXCEPTION 'Mindestens ein Eumel muss für Ziehungen freigegeben bleiben.';
 END IF;
 RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION public.eumel_admin_catalog() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.eumel_admin_save_edition(integer,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.eumel_admin_save_figure(text,integer,text,text,numeric,text,boolean,boolean) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.eumel_admin_catalog() TO authenticated;
GRANT EXECUTE ON FUNCTION public.eumel_admin_save_edition(integer,text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.eumel_admin_save_figure(text,integer,text,text,numeric,text,boolean,boolean) TO authenticated;

-- Ersetzt die bisherige Edition-001-Ziehung; Spieler, Cooldown, Duplikate
-- und vorhandene Sammlungen bleiben unverändert. Gewichte werden auf 100 % normiert.
CREATE OR REPLACE FUNCTION public.draw_eumel(p_twitch_id text,p_username text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
 v_last_draw timestamptz; v_figure public.figures%ROWTYPE;
 v_amount integer; v_unique integer; v_total integer;
 v_remaining integer; v_now timestamptz; v_chance numeric;
BEGIN
 INSERT INTO public.players(twitch_id,username) VALUES(p_twitch_id,p_username)
 ON CONFLICT(twitch_id) DO UPDATE SET username=EXCLUDED.username;
 SELECT last_draw INTO v_last_draw FROM public.players WHERE twitch_id=p_twitch_id FOR UPDATE;
 v_now:=clock_timestamp();
 IF v_last_draw IS NOT NULL AND v_last_draw + INTERVAL '5 minutes' > v_now THEN
  v_remaining:=CEIL(EXTRACT(EPOCH FROM (v_last_draw + INTERVAL '5 minutes' - v_now)));
  RETURN jsonb_build_object('success',false,'reason','cooldown','remaining',v_remaining);
 END IF;

 WITH pool AS (
  SELECT f.id,
    SUM(f.chance) OVER(ORDER BY length(f.id), f.id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS upper_weight,
    SUM(f.chance) OVER() AS total_weight
  FROM public.figures f WHERE f.active AND f.published AND f.chance>0
 ), rolled AS (SELECT random() AS r)
 SELECT f.* INTO v_figure FROM pool p
 JOIN public.figures f ON f.id=p.id CROSS JOIN rolled
 WHERE p.upper_weight > rolled.r*p.total_weight
 ORDER BY p.upper_weight LIMIT 1;
 IF NOT FOUND THEN RETURN jsonb_build_object('success',false,'reason','no_active_figures'); END IF;

 SELECT ROUND(100 * v_figure.chance / NULLIF(SUM(chance),0),3) INTO v_chance
 FROM public.figures WHERE active AND published AND chance>0;

 INSERT INTO public.collections(twitch_id,figure_id,amount) VALUES(p_twitch_id,v_figure.id,1)
 ON CONFLICT(twitch_id,figure_id) DO UPDATE SET amount=collections.amount+1
 RETURNING amount INTO v_amount;
 UPDATE public.players SET last_draw=v_now WHERE twitch_id=p_twitch_id;

 SELECT COUNT(*) INTO v_unique FROM public.collections c
 JOIN public.figures f ON f.id=c.figure_id
 WHERE c.twitch_id=p_twitch_id AND f.edition_id=v_figure.edition_id AND f.published;
 SELECT COUNT(*) INTO v_total FROM public.figures WHERE edition_id=v_figure.edition_id AND published;

 RETURN jsonb_build_object(
  'success',true,'figure_id',v_figure.id,'name',v_figure.name,'rarity',v_figure.rarity,
  'image',v_figure.image,'image_url',public.eumel_image_url(v_figure.image),
  'edition_id',v_figure.edition_id,'chance',v_chance,'amount',v_amount,
  'unique',v_unique,'total',v_total,'completed',v_unique=v_total,
  'new_completion',v_unique=v_total AND v_amount=1
 );
END;
$$;
REVOKE ALL ON FUNCTION public.draw_eumel(text,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.draw_eumel(text,text) TO service_role;

-- Neue Bild-URL und Edition ergänzen; alle bisherigen Feed-Felder bleiben erhalten.
CREATE OR REPLACE FUNCTION public.get_eumel_feed()
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
 SELECT COALESCE(jsonb_agg(jsonb_build_object(
  'id',message_id,'viewer',username,'figure_id',result->>'figure_id',
  'name',result->>'name','rarity',result->>'rarity',
  'image', COALESCE(result->>'image_url',public.eumel_image_url(result->>'image')),
  'edition_id',COALESCE(result->'edition_id','1'::jsonb),
  'amount',result->'amount','unique',result->'unique','total',result->'total',
  'new_completion',result->'new_completion'
 ) ORDER BY created_at,message_id),'[]'::jsonb)
 FROM public.eumel_events
 WHERE result->>'success'='true' AND created_at>NOW()-INTERVAL '5 minutes';
$$;
REVOKE ALL ON FUNCTION public.get_eumel_feed() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_eumel_feed() TO anon, authenticated;

-- Vorhandene Twitch-Ereignis-, Sammlungs- und Ranglistenfunktionen unverändert.
COMMIT;

SELECT public.get_eumel_catalog() AS eumel_katalog;
