-- Lote 1 (aplicado no projeto): hierarquia admin/programador no banco, autoria de anotacoes, grants e indice unico.
create or replace function public.eh_programador() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.meu_perfil() = 'programador', false)
$$;
revoke execute on function public.eh_programador() from public, anon;
grant  execute on function public.eh_programador() to authenticated;

drop policy if exists credenciais_insert on public.credenciais;
create policy credenciais_insert on public.credenciais for insert to authenticated
  with check (public.eh_admin() and (perfil <> 'programador' or public.eh_programador()));
drop policy if exists credenciais_update on public.credenciais;
create policy credenciais_update on public.credenciais for update to authenticated
  using (public.eh_admin() and (perfil <> 'programador' or public.eh_programador()))
  with check (public.eh_admin() and (perfil <> 'programador' or public.eh_programador()));

drop policy if exists anotacoes_insert on public.anotacoes;
create policy anotacoes_insert on public.anotacoes for insert to authenticated
  with check (usuario_id = public.meu_usuario_id());

revoke insert, update on public.credenciais from authenticated;
grant update (perfil, status) on public.credenciais to authenticated;
revoke truncate, trigger, references on all tables in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon;
revoke update on all sequences in schema public from authenticated;
revoke insert, update, delete on public.monitoramento_atividade from anon, authenticated;
create unique index if not exists credenciais_usuario_lower_uk on public.credenciais (lower(usuario));
