// Hosted HML-only probe. No live operation occurs on import or in push CI.
import {pathToFileURL} from 'node:url';
export const BASE='https://jdwddzodccebgaskzpnd.supabase.co';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const sha=/^[a-f0-9]{40}$/;
const check=(ok,code)=>{if(!ok)throw Error(code)};
const fields=['A','B'];
// An expected Auth code still needs provider-log correlation before any final verdict.
const revokedCodes=new Set(['refresh_token_not_found','session_not_found']);
export function validateConfig(e){
 check(e.KCHAT_NEXT_HML_URL===BASE,'HML_URL_DENIED');
 check(/^sb_publishable_[A-Za-z0-9_-]+$/.test(e.KCHAT_NEXT_HML_PUBLISHABLE_KEY||''),'PUBLIC_KEY_REQUIRED');
 check(e.CC524_LIVE_APPROVAL==='APPROVED_HML_DISPOSABLE_LOCAL_LOGOUT','LIVE_APPROVAL_REQUIRED');
 check(e.CC524_SESSION_POLICY==='MULTIPLE_SESSIONS_CONFIRMED','SESSION_POLICY_NOT_CONFIRMED');
 check(/^[0-9]+$/.test(e.CC524_APPROVAL_COMMENT_ID||'')&&/^[0-9]+$/.test(e.CC524_POLICY_COMMENT_ID||''),'AUDIT_REFERENCES_REQUIRED');
 check(sha.test(e.CC524_REVIEWED_SHA||'')&&e.CC524_REVIEWED_SHA===e.GITHUB_SHA,'REVIEWED_SHA_REQUIRED');
 check(/^[0-9]+$/.test(e.CC524_FIXTURE_BINDING_COMMENT_ID||''),'FIXTURE_BINDING_REQUIRED');
 const users=fields.map(label=>{
  const prefix='CC524_HML_USER_'+label;
  const email=e[prefix+'_EMAIL'],password=e[prefix+'_PASSWORD'],userId=e[prefix+'_ID'],org=e['CC524_HML_ORG_'+label];
  check(email==='cc524-session-fixture-'+label.toLowerCase()+'@hml.invalid'&&typeof password==='string'&&password.length>0&&uuid.test(userId||'')&&uuid.test(org||''),'FIXTURE_CONFIGURATION_DENIED');
  return {label,email,password,userId,org};
 });
 check(users[0].org.toLowerCase()!==users[1].org.toLowerCase(),'FIXTURE_ORGS_NOT_DISTINCT');
 check(users[0].userId.toLowerCase()!==users[1].userId.toLowerCase(),'FIXTURE_IDENTITIES_NOT_DISTINCT');
 return {key:e.KCHAT_NEXT_HML_PUBLISHABLE_KEY,users,reviewedSha:e.CC524_REVIEWED_SHA,approval:e.CC524_APPROVAL_COMMENT_ID,policy:e.CC524_POLICY_COMMENT_ID,binding:e.CC524_FIXTURE_BINDING_COMMENT_ID};
}
function claims(token){
 try{return JSON.parse(Buffer.from(token.split('.')[1],'base64url').toString('utf8'))}catch{throw Error('JWT_CLAIMS_INVALID')}
}
function countOf(r){
 const m=/^(?:\d+-\d+|\*)\/(\d+)$/.exec(r.headers.get('content-range')||'');
 return m?Number(m[1]):null;
}
export async function runGate(env,{transport=fetch,emit=record=>console.log(JSON.stringify(record)),clock=()=>Date.now()}={}){
 const cfg=validateConfig(env),sessions=[],seen=new Set(),records=[];
 const note=(caseId,status,extra={})=>{const record={case:caseId,status,utc:new Date(clock()).toISOString(),...extra};records.push(record);emit(record)};
 const request=(path,{method='GET',token,body,head=false}={})=>{
  check(path.startsWith('/auth/v1/')||path.startsWith('/rest/v1/'),'PATH_DENIED');
  return transport(BASE+path,{method:head?'HEAD':method,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000),headers:{apikey:cfg.key,...(token?{authorization:'Bearer '+token}:{}),...(head?{Prefer:'count=exact'}:{}),...(body?{'content-type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});
 };
 const query=(table,select,params={})=>'/rest/v1/'+table+'?'+new URLSearchParams({select,...params});
 async function head(label,token,table,select,params){
  const r=await request(query(table,select,params),{token,head:true});
  const count=countOf(r);note(label,r.status,{count});return {status:r.status,count};
 }
 async function logout(s){
  check(s.verified&&s.state==='open','LOCAL_LOGOUT_NOT_ELIGIBLE');
  s.state='logout_uncertain';
  try{
   const r=await request('/auth/v1/logout?scope=local',{method:'POST',token:s.access});
   note(s.label+'_LOCAL_LOGOUT',r.status);check(r.status===204,'LOCAL_LOGOUT_NOT_CONFIRMED');s.state='closed';
  }catch{note(s.label+'_CLEANUP','RECONCILIATION_REQUIRED',{reason:'LOGOUT_EFFECT_UNCERTAIN'});throw Error('LOCAL_LOGOUT_EFFECT_UNCERTAIN')}
 }
 try{
  for(const u of cfg.users){
   const start=Math.floor(clock()/1000);
   let s;
   try{
    const res=await request('/auth/v1/token?grant_type=password',{method:'POST',body:{email:u.email,password:u.password}});
    note(u.label+'_PASSWORD_LOGIN',res.status);check(res.status===200,'FIXTURE_LOGIN_FAILED');
    const data=await res.json(),c=claims(data.access_token||''),received=Math.floor(clock()/1000);
    check(c.sub===u.userId&&uuid.test(c.sub||'')&&uuid.test(c.session_id||'')&&c.role==='authenticated'&&c.iss===BASE+'/auth/v1'&&Number.isInteger(c.iat)&&c.iat>=start-30&&c.iat<=received+30&&Number.isInteger(c.exp)&&c.exp>Math.max(received,c.iat)&&typeof data.refresh_token==='string'&&data.refresh_token.length>0&&data.user?.email===u.email&&data.user?.id===c.sub&&!seen.has(c.session_id),'FRESH_FIXTURE_SESSION_REQUIRED');
    seen.add(c.session_id);
    s={label:u.label,org:u.org,access:data.access_token,refresh:data.refresh_token,sub:c.sub,exp:c.exp,verified:false,state:'login_uncertain'};sessions.push(s);
    const user=await request('/auth/v1/user',{token:s.access});note(u.label+'_AUTH_USER',user.status);check(user.status===200,'AUTH_USER_FAILED');
    const identity=await user.json();check(identity.id===s.sub&&identity.email===u.email,'IDENTITY_MISMATCH');
    s.verified=true;s.state='open';
    note(u.label+'_SESSION_FRESHNESS','PROVIDER_CORRELATION_REQUIRED',{iatUtc:new Date(c.iat*1000).toISOString(),accessExpiresUtc:new Date(c.exp*1000).toISOString()});
   }catch{note(u.label+'_CLEANUP','RECONCILIATION_REQUIRED',{reason:'LOGIN_EFFECT_OR_IDENTITY_UNCERTAIN'});throw Error('LOGIN_RECONCILIATION_REQUIRED')}
   const own=await head(u.label+'_ACTIVE_MEMBERSHIP',s.access,'organization_members','organization_id',{user_id:'eq.'+s.sub,status:'eq.active'});
   const expected=await head(u.label+'_EXPECTED_MEMBERSHIP',s.access,'organization_members','organization_id',{user_id:'eq.'+s.sub,status:'eq.active',organization_id:'eq.'+u.org});
   check(own.status===200&&own.count===1&&expected.status===200&&expected.count===1,'MEMBERSHIP_NOT_EXCLUSIVE');
  }
  check(sessions[0].sub!==sessions[1].sub,'FIXTURE_IDENTITIES_NOT_DISTINCT');
  // Both own witnesses must exist before any negative can count as an isolation test.
  for(const s of sessions){const own=await head(s.label+'_OWN_WITNESS',s.access,'channel_connections','organization_id',{organization_id:'eq.'+s.org});check(own.status===200&&own.count>0,'PAIRED_FIXTURE_MISSING')}
  for(let i=0;i<sessions.length;i++){
   const s=sessions[i],other=sessions[1-i];
   const cross=await head(s.label+'_CROSS_'+other.label,s.access,'channel_connections','organization_id',{organization_id:'eq.'+other.org});
   check(cross.status===200&&cross.count===0,'CROSS_TENANT_DENIAL_NOT_PROVEN');
   const denied=await head(s.label+'_RESTRICTED_COLUMN',s.access,'channel_connections','token_secret_ref',{organization_id:'eq.'+s.org});
   check(denied.status===403,'COLUMN_DENIAL_NOT_PROVEN');
  }
  const [a,b]=sessions;
  await logout(a);
  let refresh;
  try{refresh=await request('/auth/v1/token?grant_type=refresh_token',{method:'POST',body:{refresh_token:a.refresh}})}
  catch{a.state='refresh_uncertain';note('A_CLEANUP','RECONCILIATION_REQUIRED',{reason:'REFRESH_EFFECT_UNCERTAIN'});throw Error('REFRESH_EFFECT_UNCERTAIN')}
  if(refresh.ok){a.state='refresh_uncertain';note('A_REFRESH_AFTER_LOCAL_LOGOUT',refresh.status,{classification:'UNEXPECTED_ACCEPTANCE'});note('A_CLEANUP','RECONCILIATION_REQUIRED',{reason:'REFRESH_ACCEPTED_AFTER_LOGOUT'});try{await refresh.body?.cancel()}catch{}throw Error('REFRESH_UNEXPECTED_ACCEPTANCE')}
  let reason='UNCLASSIFIED';
  try{const data=await refresh.json();if(revokedCodes.has(data?.error_code))reason=data.error_code}catch{}
  note('A_REFRESH_AFTER_LOCAL_LOGOUT',refresh.status,{reason,classification:[400,401,403].includes(refresh.status)&&reason!=='UNCLASSIFIED'?'EXPECTED_DENIAL_OBSERVED_PROVIDER_CORRELATION_REQUIRED':'DENIAL_UNCLASSIFIED'});
  check([400,401,403].includes(refresh.status)&&reason!=='UNCLASSIFIED','REFRESH_DENIAL_CAUSE_NOT_PROVEN');
  const residual=await head('A_ACCESS_AFTER_LOCAL_LOGOUT',a.access,'channel_connections','organization_id',{organization_id:'eq.'+a.org});
  check([200,401,403].includes(residual.status),'ACCESS_RESIDUAL_INDETERMINATE');
  note('A_ACCESS_RESIDUAL_CLASSIFICATION',residual.status,{count:residual.count,accessExpiresUtc:new Date(a.exp*1000).toISOString(),classification:residual.status===200&&residual.count>0?'VALID_UNTIL_EXPIRY_OR_SERVER_GATE':residual.status===200&&residual.count===0?'NO_VISIBLE_ROWS':residual.status===200?'INDETERMINATE':'REJECTED'});
  check(residual.status!==200||residual.count!==null,'ACCESS_RESIDUAL_COUNT_UNKNOWN');
  const unaffected=await head('B_DISPOSABLE_UNAFFECTED',b.access,'channel_connections','organization_id',{organization_id:'eq.'+b.org});
  check(unaffected.status===200&&unaffected.count>0,'OTHER_DISPOSABLE_SESSION_AFFECTED');
  await logout(b);
  note('HOSTED_GATE_OBSERVATIONS','PENDING_PROVIDER_CORRELATION',{sha:cfg.reviewedSha,approval:cfg.approval,policy:cfg.policy,binding:cfg.binding,pairedContracts:1,untestedContracts:11,immediateJwtRevocationClaimed:false});
  return records;
 }finally{
  // Only fresh sessions created in this process; never global logout.
  for(const s of sessions){if(s.state==='open'&&s.verified){try{await logout(s)}catch{note(s.label+'_CLEANUP','BLOCKED')}}}
 }
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 runGate(process.env).catch(()=>{console.error('CC524_HOSTED_GATE_BLOCKED_OR_FAILED; inspect sanitized case receipts; no secret output');process.exitCode=1});
}
