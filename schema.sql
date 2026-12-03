-- IBR App: esquema do banco (Supabase). Rodar uma vez no SQL Editor.

create table if not exists public.perfis (
  id uuid primary key references auth.users(id) on delete cascade,
  tel text not null unique,
  papel text not null default 'membro' check (papel in ('membro','lider','comunicacao','colegiado','admin')),
  status text not null default 'pendente' check (status in ('pendente','ativo')),
  lider_de text[] not null default '{}',
  novo boolean not null default false,
  dados jsonb not null default '{}'::jsonb,
  criado timestamptz not null default now()
);

create table if not exists public.registros (
  id uuid primary key default gen_random_uuid(),
  colecao text not null check (colecao in ('devocionais','avisos','visitas','recs','pedidos','albuns','financas','vinculos')),
  chave text,
  dados jsonb not null default '{}'::jsonb,
  autor uuid default auth.uid(),
  criado timestamptz not null default now()
);
create index if not exists registros_colecao_idx on public.registros (colecao, criado desc);
create unique index if not exists registros_chave_idx on public.registros (colecao, chave) where chave is not null;

alter table public.perfis enable row level security;
alter table public.registros enable row level security;

-- Funções auxiliares (security definer evita recursão nas políticas)
create or replace function public.meu_papel() returns text
language sql stable security definer set search_path = public as $$
  select papel from public.perfis where id = auth.uid() and status = 'ativo'
$$;

create or replace function public.sou_ativo() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.perfis where id = auth.uid() and status = 'ativo')
$$;

-- Perfis ----------------------------------------------------------------
drop policy if exists perfis_ver on public.perfis;
create policy perfis_ver on public.perfis for select to authenticated
  using (id = auth.uid() or public.meu_papel() in ('admin','colegiado','lider'));

drop policy if exists perfis_criar on public.perfis;
create policy perfis_criar on public.perfis for insert to authenticated
  with check (id = auth.uid() and papel = 'membro' and status = 'pendente' and not novo and lider_de = '{}');

drop policy if exists perfis_editar_proprio on public.perfis;
create policy perfis_editar_proprio on public.perfis for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists perfis_admin_edita on public.perfis;
create policy perfis_admin_edita on public.perfis for update to authenticated
  using (public.meu_papel() = 'admin') with check (public.meu_papel() = 'admin');

-- Quem não é admin não pode mudar papel, status ou liderança
create or replace function public.proteger_perfil() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(public.meu_papel(), '') <> 'admin' then
    new.papel := old.papel; new.status := old.status; new.lider_de := old.lider_de;
    new.novo := old.novo; new.tel := old.tel;
  end if;
  return new;
end $$;
drop trigger if exists proteger_perfil_trg on public.perfis;
create trigger proteger_perfil_trg before update on public.perfis
  for each row execute function public.proteger_perfil();

-- Lista para membros ativos: sem endereço, profissão, batismo e telefone oculto
create or replace view public.perfis_lista with (security_invoker = false) as
select p.id,
  case when p.dados->>'telVisivel' = 'nao' then null else p.tel end as tel,
  p.papel, p.status, p.lider_de, p.novo, p.criado,
  p.dados - 'endereco' - 'profissao' - 'batismoData' - 'batismoLocal' - 'tel2' - 'casamento' as dados
from public.perfis p
where p.status = 'ativo' and public.sou_ativo();

-- Apagar cadastro (admin): remove também o login
create or replace function public.admin_excluir_usuario(alvo uuid) returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  if public.meu_papel() <> 'admin' then raise exception 'apenas administrador'; end if;
  if alvo = auth.uid() then raise exception 'não é possível excluir a si mesmo'; end if;
  delete from auth.users where id = alvo;
end $$;

-- Registros --------------------------------------------------------------
-- leitura
drop policy if exists reg_ver on public.registros;
create policy reg_ver on public.registros for select to authenticated using (
  public.sou_ativo() and (
    colecao in ('devocionais','avisos','albuns','financas')
    or (colecao = 'recs' and (dados->>'status' = 'aprovada' or autor = auth.uid() or public.meu_papel() = 'admin'))
    or (colecao = 'visitas' and public.meu_papel() in ('admin','colegiado','lider'))
    or (colecao in ('pedidos','vinculos') and public.meu_papel() = 'admin')
  )
);

-- escrita (insert / update / delete) por coleção e papel
create or replace function public.pode_escrever(col text) returns boolean
language sql stable security definer set search_path = public as $$
  select case col
    when 'devocionais' then public.meu_papel() in ('admin','colegiado')
    when 'avisos'      then public.meu_papel() in ('admin','colegiado','lider','comunicacao')
    when 'albuns'      then public.meu_papel() in ('admin','comunicacao')
    when 'visitas'     then public.meu_papel() in ('admin','colegiado','lider')
    when 'financas'    then public.meu_papel() = 'admin'
    when 'vinculos'    then public.meu_papel() = 'admin'
    when 'recs'        then public.sou_ativo()
    when 'pedidos'     then public.sou_ativo()
    else false end
$$;

drop policy if exists reg_inserir on public.registros;
create policy reg_inserir on public.registros for insert to authenticated
  with check (public.pode_escrever(colecao) and autor = auth.uid()
    and (colecao <> 'recs' or public.meu_papel() = 'admin' or dados->>'status' = 'pendente'));

drop policy if exists reg_editar on public.registros;
create policy reg_editar on public.registros for update to authenticated
  using (public.pode_escrever(colecao) and (colecao not in ('recs','pedidos') or public.meu_papel() = 'admin'))
  with check (public.pode_escrever(colecao));

drop policy if exists reg_apagar on public.registros;
create policy reg_apagar on public.registros for delete to authenticated
  using (public.pode_escrever(colecao) and (colecao not in ('recs','pedidos') or public.meu_papel() = 'admin'));

-- Acesso da API (o projeto foi criado sem concessão automática)
revoke all on public.perfis, public.registros from anon;
grant select, insert, update on public.perfis to authenticated;
grant select, insert, update, delete on public.registros to authenticated;
grant select on public.perfis_lista to authenticated;
grant execute on function public.admin_excluir_usuario(uuid) to authenticated;

-- Redefinir senha (somente administrador): gera senha temporaria e marca troca obrigatoria
create or replace function public.admin_redefinir_senha(alvo uuid, nova text)
returns void language plpgsql security definer set search_path = public, extensions, auth as $$
begin
  if coalesce(public.meu_papel(), '') <> 'admin' then raise exception 'sem permissao'; end if;
  if nova !~ '^(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z0-9]{8,20}$' then raise exception 'senha invalida'; end if;
  update auth.users set encrypted_password = crypt(nova, gen_salt('bf')), updated_at = now() where id = alvo;
  update public.perfis set dados = coalesce(dados, '{}'::jsonb) || '{"trocarSenha":true}'::jsonb where id = alvo;
end $$;
revoke all on function public.admin_redefinir_senha(uuid, text) from public, anon;
grant execute on function public.admin_redefinir_senha(uuid, text) to authenticated;

-- v2: servicos ("Primeiro os da fe"), pedidos de oracao com destino, midia (imagens de devocional)
alter table public.registros drop constraint if exists registros_colecao_check;
alter table public.registros add constraint registros_colecao_check check (colecao in ('devocionais','avisos','visitas','recs','pedidos','albuns','financas','vinculos','servicos'));
create or replace function public.em_ministerio(m text) returns boolean language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.perfis where id = auth.uid() and status = 'ativo' and ((dados->'mins') ? m or m = any(lider_de)))
$$;
create or replace function public.pode_escrever(col text) returns boolean
language sql stable security definer set search_path = public as $$
  select case col
    when 'devocionais' then public.meu_papel() in ('admin','colegiado')
    when 'avisos'      then public.meu_papel() in ('admin','colegiado','lider','comunicacao')
    when 'albuns'      then public.meu_papel() in ('admin','comunicacao')
    when 'visitas'     then public.meu_papel() in ('admin','colegiado','lider')
    when 'financas'    then public.meu_papel() = 'admin'
    when 'vinculos'    then public.meu_papel() = 'admin'
    when 'recs'        then public.sou_ativo()
    when 'pedidos'     then public.sou_ativo()
    when 'servicos'    then public.sou_ativo()
    else false end
$$;
drop policy if exists reg_ver on public.registros;
create policy reg_ver on public.registros for select to authenticated using (
  public.sou_ativo() and (
    colecao in ('devocionais','avisos','albuns','financas','servicos')
    or (colecao = 'recs' and (dados->>'status' = 'aprovada' or autor = auth.uid() or public.meu_papel() = 'admin'))
    or (colecao = 'visitas' and public.meu_papel() in ('admin','colegiado','lider'))
    or (colecao = 'vinculos' and public.meu_papel() = 'admin')
    or (colecao = 'pedidos' and (
         public.meu_papel() = 'admin' or autor = auth.uid()
         or dados->>'destino' = 'igreja'
         or (dados->>'destino' = 'pastor' and public.meu_papel() = 'colegiado')
         or (coalesce(dados->>'destino','intercessao') = 'intercessao' and public.em_ministerio('Intercessão'))))
  )
);
drop policy if exists reg_editar on public.registros;
create policy reg_editar on public.registros for update to authenticated
  using (public.pode_escrever(colecao) and (colecao not in ('recs','pedidos','servicos') or public.meu_papel() = 'admin' or (colecao = 'servicos' and autor = auth.uid())))
  with check (public.pode_escrever(colecao));
drop policy if exists reg_apagar on public.registros;
create policy reg_apagar on public.registros for delete to authenticated
  using (public.pode_escrever(colecao) and (
    colecao not in ('recs','pedidos','servicos') or public.meu_papel() = 'admin'
    or (colecao = 'servicos' and autor = auth.uid())
    or (colecao = 'pedidos' and (autor = auth.uid()
         or (dados->>'destino' = 'pastor' and public.meu_papel() = 'colegiado')
         or (coalesce(dados->>'destino','intercessao') = 'intercessao' and public.em_ministerio('Intercessão'))))));
insert into storage.buckets (id, name, public) values ('midia','midia',true) on conflict (id) do nothing;
drop policy if exists midia_enviar on storage.objects;
create policy midia_enviar on storage.objects for insert to authenticated
  with check (bucket_id = 'midia' and public.meu_papel() in ('admin','colegiado','comunicacao','lider'));
drop policy if exists midia_apagar on storage.objects;
create policy midia_apagar on storage.objects for delete to authenticated
  using (bucket_id = 'midia' and public.meu_papel() in ('admin','colegiado','comunicacao','lider'));

-- ===== v3: notificações push =====
create table if not exists public.push_subs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  endpoint text not null unique,
  sub jsonb not null,
  criado timestamptz default now()
);
alter table public.push_subs enable row level security;
drop policy if exists ps_ver on public.push_subs;
create policy ps_ver on public.push_subs for select to authenticated using (user_id = auth.uid());
drop policy if exists ps_inserir on public.push_subs;
create policy ps_inserir on public.push_subs for insert to authenticated with check (user_id = auth.uid());
drop policy if exists ps_editar on public.push_subs;
create policy ps_editar on public.push_subs for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists ps_apagar on public.push_subs;
create policy ps_apagar on public.push_subs for delete to authenticated using (user_id = auth.uid());

-- ===== v3b: usuário troca o próprio telefone (login) =====
create or replace function public.proteger_perfil() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(public.meu_papel(), '') <> 'admin' then
    new.papel := old.papel; new.status := old.status; new.lider_de := old.lider_de;
    new.novo := old.novo;
    if coalesce(current_setting('ibr.troca_tel', true), '') <> '1' then new.tel := old.tel; end if;
  end if;
  return new;
end $$;
create or replace function public.trocar_telefone(novo text)
returns void language plpgsql security definer set search_path = public, auth as $$
declare em text := novo || '@membros-ibr.app';
begin
  if auth.uid() is null then raise exception 'sem sessao'; end if;
  if novo !~ '^[0-9]{10,11}$' then raise exception 'telefone invalido'; end if;
  if exists(select 1 from public.perfis where tel = novo and id <> auth.uid())
     or exists(select 1 from auth.users where email = em and id <> auth.uid()) then raise exception 'telefone em uso'; end if;
  perform set_config('ibr.troca_tel', '1', true);
  update auth.users set email = em, updated_at = now() where id = auth.uid();
  update auth.identities set identity_data = jsonb_set(identity_data, '{email}', to_jsonb(em)), provider_id = em, updated_at = now() where user_id = auth.uid() and provider = 'email';
  update public.perfis set tel = novo where id = auth.uid();
end $$;
revoke all on function public.trocar_telefone(text) from public, anon;
grant execute on function public.trocar_telefone(text) to authenticated;

-- v3c: permissões (necessárias para push)
grant select, insert, update, delete on public.push_subs to authenticated, service_role;
grant select on public.perfis, public.registros to service_role;

-- v4: doacoes ("Estou doando") + curtidas e visualizacoes do devocional
alter table public.registros drop constraint if exists registros_colecao_check;
alter table public.registros add constraint registros_colecao_check check (colecao in ('devocionais','avisos','visitas','recs','pedidos','albuns','financas','vinculos','servicos','doacoes'));
create or replace function public.pode_escrever(col text) returns boolean
language sql stable security definer set search_path = public as $$
  select case col
    when 'devocionais' then public.meu_papel() in ('admin','colegiado')
    when 'avisos'      then public.meu_papel() in ('admin','colegiado','lider','comunicacao')
    when 'albuns'      then public.meu_papel() in ('admin','comunicacao')
    when 'visitas'     then public.meu_papel() in ('admin','colegiado','lider')
    when 'financas'    then public.meu_papel() = 'admin'
    when 'vinculos'    then public.meu_papel() = 'admin'
    when 'recs'        then public.sou_ativo()
    when 'pedidos'     then public.sou_ativo()
    when 'servicos'    then public.sou_ativo()
    when 'doacoes'     then public.sou_ativo()
    else false end
$$;
drop policy if exists reg_ver on public.registros;
create policy reg_ver on public.registros for select to authenticated using (
  public.sou_ativo() and (
    colecao in ('devocionais','avisos','albuns','financas','servicos','doacoes')
    or (colecao = 'recs' and (dados->>'status' = 'aprovada' or autor = auth.uid() or public.meu_papel() = 'admin'))
    or (colecao = 'visitas' and public.meu_papel() in ('admin','colegiado','lider'))
    or (colecao = 'vinculos' and public.meu_papel() = 'admin')
    or (colecao = 'pedidos' and (
         public.meu_papel() = 'admin' or autor = auth.uid()
         or dados->>'destino' = 'igreja'
         or (dados->>'destino' = 'pastor' and public.meu_papel() = 'colegiado')
         or (coalesce(dados->>'destino','intercessao') = 'intercessao' and public.em_ministerio('Intercessão'))))
  )
);
drop policy if exists reg_editar on public.registros;
create policy reg_editar on public.registros for update to authenticated
  using (public.pode_escrever(colecao) and (colecao not in ('recs','pedidos','servicos','doacoes') or public.meu_papel() = 'admin' or (colecao in ('servicos','doacoes') and autor = auth.uid())))
  with check (public.pode_escrever(colecao));
drop policy if exists reg_apagar on public.registros;
create policy reg_apagar on public.registros for delete to authenticated
  using (public.pode_escrever(colecao) and (
    colecao not in ('recs','pedidos','servicos','doacoes') or public.meu_papel() = 'admin'
    or (colecao in ('servicos','doacoes') and autor = auth.uid())
    or (colecao = 'pedidos' and (autor = auth.uid()
         or (dados->>'destino' = 'pastor' and public.meu_papel() = 'colegiado')
         or (coalesce(dados->>'destino','intercessao') = 'intercessao' and public.em_ministerio('Intercessão'))))));

create table if not exists public.devo_interacoes (
  devo_id text not null,
  user_id uuid not null default auth.uid(),
  curtiu boolean not null default false,
  visto_em timestamptz not null default now(),
  primary key (devo_id, user_id)
);
alter table public.devo_interacoes enable row level security;
revoke all on public.devo_interacoes from anon, authenticated;
grant select, insert, update, delete on public.devo_interacoes to service_role;

create or replace function public.devo_stats() returns table(devo_id text, curtidas bigint, vistos bigint, eu_curti boolean)
language sql stable security definer set search_path = public as $$
  select i.devo_id, count(*) filter (where i.curtiu), count(*), coalesce(bool_or(i.curtiu and i.user_id = auth.uid()), false)
  from public.devo_interacoes i where public.sou_ativo() group by i.devo_id
$$;
create or replace function public.devo_ver(id text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.sou_ativo() then return; end if;
  insert into public.devo_interacoes(devo_id, user_id) values (id, auth.uid()) on conflict do nothing;
end $$;
create or replace function public.devo_curtir(id text, curtir boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.sou_ativo() then return; end if;
  insert into public.devo_interacoes(devo_id, user_id, curtiu) values (id, auth.uid(), curtir)
  on conflict (devo_id, user_id) do update set curtiu = excluded.curtiu;
end $$;
revoke all on function public.devo_stats(), public.devo_ver(text), public.devo_curtir(text, boolean) from public, anon;
grant execute on function public.devo_stats(), public.devo_ver(text), public.devo_curtir(text, boolean) to authenticated;

-- v4b: membros ativos podem enviar fotos de doacoes e indicacoes
drop policy if exists midia_enviar_membros on storage.objects;
create policy midia_enviar_membros on storage.objects for insert to authenticated
  with check (bucket_id = 'midia' and public.sou_ativo() and (name like 'doacoes/%' or name like 'indicacoes/%'));

-- v5: equipes de evangelismo e calendário editável (eventos)
alter table public.registros drop constraint if exists registros_colecao_check;
alter table public.registros add constraint registros_colecao_check check (colecao in ('devocionais','avisos','visitas','recs','pedidos','albuns','financas','vinculos','servicos','doacoes','equipes','eventos'));
create or replace function public.pode_escrever(col text) returns boolean
language sql stable security definer set search_path = public as $$
  select case col
    when 'devocionais' then public.meu_papel() in ('admin','colegiado')
    when 'avisos'      then public.meu_papel() in ('admin','colegiado','lider','comunicacao')
    when 'albuns'      then public.meu_papel() in ('admin','comunicacao')
    when 'visitas'     then public.meu_papel() in ('admin','colegiado','lider')
    when 'financas'    then public.meu_papel() = 'admin'
    when 'vinculos'    then public.meu_papel() = 'admin'
    when 'equipes'     then public.meu_papel() = 'admin'
    when 'eventos'     then public.meu_papel() in ('admin','colegiado')
    when 'recs'        then public.sou_ativo()
    when 'pedidos'     then public.sou_ativo()
    when 'servicos'    then public.sou_ativo()
    when 'doacoes'     then public.sou_ativo()
    else false end
$$;
drop policy if exists reg_ver on public.registros;
create policy reg_ver on public.registros for select to authenticated using (
  public.sou_ativo() and (
    colecao in ('devocionais','avisos','albuns','financas','servicos','doacoes','equipes','eventos')
    or (colecao = 'recs' and (dados->>'status' = 'aprovada' or autor = auth.uid() or public.meu_papel() = 'admin'))
    or (colecao = 'visitas' and public.meu_papel() in ('admin','colegiado','lider'))
    or (colecao = 'vinculos' and public.meu_papel() = 'admin')
    or (colecao = 'pedidos' and (
         public.meu_papel() = 'admin' or autor = auth.uid()
         or dados->>'destino' = 'igreja'
         or (dados->>'destino' = 'pastor' and public.meu_papel() = 'colegiado')
         or (coalesce(dados->>'destino','intercessao') = 'intercessao' and public.em_ministerio('Intercessão'))))
  )
);
-- calendário público (visitantes sem login também veem a agenda)
drop policy if exists reg_ver_eventos_publico on public.registros;
create policy reg_ver_eventos_publico on public.registros for select to anon using (colecao = 'eventos');
grant select on public.registros to anon;
create index if not exists registros_eventos_data_idx on public.registros ((dados->>'data')) where colecao = 'eventos';

-- carga inicial das 6 equipes e do calendário de dez/2026 feita uma vez pelo SQL Editor (03/12/2026)
