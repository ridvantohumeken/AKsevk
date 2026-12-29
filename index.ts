import { createClient } from 'npm:@supabase/supabase-js@2';
const cors = { 'Access-Control-Allow-Origin':'https://ridvantohumeken.github.io', 'Access-Control-Allow-Headers':'authorization, apikey, content-type', 'Access-Control-Allow-Methods':'POST, OPTIONS', 'Content-Type':'application/json' };
const respond=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:cors});
Deno.serve(async(req)=>{
 if(req.method==='OPTIONS') return new Response(null,{headers:cors});
 if(req.method!=='POST'||req.headers.get('origin')!=='https://ridvantohumeken.github.io') return respond({error:'Forbidden'},403);
 try {
  const url=Deno.env.get('SUPABASE_URL')!;
  const service=Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const publishable=Deno.env.get('SUPABASE_ANON_KEY')!;
  const token=(req.headers.get('Authorization')||'').replace(/^Bearer\s+/i,'');
  if(!token) return respond({error:'Authentication required'},401);
  const admin=createClient(url,service,{auth:{autoRefreshToken:false,persistSession:false}});
  const viewer=createClient(url,publishable,{auth:{autoRefreshToken:false,persistSession:false}});
  const {data:{user},error:authError}=await viewer.auth.getUser(token);
  if(authError||!user) return respond({error:'Invalid session'},401);
  const {data:administrator,error:roleError}=await admin.from('app_admins').select('user_id').eq('user_id',user.id).maybeSingle();
  if(roleError||!administrator) return respond({error:'Admin permission required'},403);
  const body=await req.json();
  const action=body?.action;
  if(action==='list'){
   const users:unknown[]=[];
   for(let page=1;page<=20;page++){
    const {data,error}=await admin.auth.admin.listUsers({page,perPage:100});
    if(error) throw error;
    users.push(...data.users.map(u=>({id:u.id,email:u.email})));
    if(data.users.length<100) break;
   }
   const {data:permissions,error}=await admin.from('user_permissions').select('user_id,can_view,can_edit,can_delete,can_approve');
   if(error) throw error;
   return respond({users:users.map((u:any)=>({...u,permissions:permissions?.find(p=>p.user_id===u.id)||{can_view:false,can_edit:false,can_delete:false,can_approve:false}}))});
  }
  const perms=body?.permissions;
  if(!perms||typeof perms!=='object'||['can_view','can_edit','can_delete','can_approve'].some(k=>typeof perms[k]!=='boolean')) return respond({error:'Invalid permissions'},400);
  const normalized={can_view:perms.can_view,can_edit:perms.can_edit,can_delete:perms.can_delete,can_approve:perms.can_approve};
  if(action==='invite'){
   const email=String(body.email||'').trim().toLowerCase();
   if(!/^[^\s@]+@akkim\.com\.tr$/.test(email)||email.length>254) return respond({error:'Only Akkim company email addresses'},400);
   const {data,error}=await admin.auth.admin.inviteUserByEmail(email,{redirectTo:'https://ridvantohumeken.github.io/AKsevk/'});
   if(error) return respond({error:error.message},400);
   const {error:permError}=await admin.from('user_permissions').upsert({user_id:data.user.id,...normalized},{onConflict:'user_id'});
   if(permError) return respond({error:'Invitation sent, permission save failed: '+permError.message},500);
   return respond({ok:true});
  }
  if(action==='update'){
   const id=String(body.user_id||'');
   if(!/^[0-9a-f-]{36}$/i.test(id)) return respond({error:'Invalid user ID'},400);
   const {data:isAdmin}=await admin.from('app_admins').select('user_id').eq('user_id',id).maybeSingle();
   if(isAdmin) return respond({error:'Administrator permissions cannot be changed here'},403);
   const {error}=await admin.from('user_permissions').upsert({user_id:id,...normalized},{onConflict:'user_id'});
   if(error) throw error;
   return respond({ok:true});
  }
  return respond({error:'Unknown action'},400);
 }catch(e){console.error(e);return respond({error:'Operation failed. Check function logs.'},500)}
});
