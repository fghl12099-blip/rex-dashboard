import crypto from "node:crypto";
const cb="Path=/; HttpOnly; Secure; SameSite=Lax";
const sign=(v,s)=>crypto.createHmac("sha256",s).update(v).digest("base64url");
const getCookie=(e,n)=>{const h=e.headers.cookie||e.headers.Cookie||"";const x=h.split(";").map(v=>v.trim()).find(v=>v.startsWith(n+"="));return x?decodeURIComponent(x.slice(n.length+1)):"";};
const out=(statusCode,body="",headers={})=>({statusCode,body,headers});
export async function handler(e){
 const p=(e.path||"").replace(/\/+$/,""),m=e.httpMethod;
 const {DISCORD_CLIENT_ID:id,DISCORD_CLIENT_SECRET:secret,DISCORD_REDIRECT_URI:redirect,SESSION_SECRET:key,OWNER_DISCORD_ID:owner}=process.env;
 if(!id||!secret||!redirect||!key||!owner)return out(503,"Auth environment variables are missing.");
 if(p.endsWith("/login")&&m==="GET"){
  const state=crypto.randomBytes(24).toString("hex"),u=new URL("https://discord.com/oauth2/authorize");
  u.searchParams.set("client_id",id);u.searchParams.set("redirect_uri",redirect);u.searchParams.set("response_type","code");u.searchParams.set("scope","identify");u.searchParams.set("state",state);
  return out(302,"",{Location:u.toString(),"Set-Cookie":`rex_state=${state}; ${cb}; Max-Age=600`});
 }
 if(p.endsWith("/callback")&&m==="GET"){
  const q=new URLSearchParams(e.rawQuery||""),state=q.get("state"),code=q.get("code");
  if(!state||state!==getCookie(e,"rex_state")||!code)return out(400,"OAuth state check failed.");
  const tr=await fetch("https://discord.com/api/oauth2/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:id,client_secret:secret,grant_type:"authorization_code",code,redirect_uri:redirect})});
  if(!tr.ok)return out(502,"Discord token exchange failed.");const t=await tr.json();
  const ur=await fetch("https://discord.com/api/users/@me",{headers:{Authorization:`${t.token_type} ${t.access_token}`}});
  if(!ur.ok)return out(502,"Discord user lookup failed.");const user=await ur.json();
  if(user.id!==owner)return out(302,"",{Location:"/?login=not-authorized","Set-Cookie":`rex_state=; ${cb}; Max-Age=0`});
  const payload=Buffer.from(JSON.stringify({id:user.id,username:user.username,exp:Date.now()+604800000})).toString("base64url"),session=payload+"."+sign(payload,key);
  return out(302,"",{Location:"/","Set-Cookie":[`rex_session=${encodeURIComponent(session)}; ${cb}; Max-Age=604800`,`rex_state=; ${cb}; Max-Age=0`]});
 }
 if(p.endsWith("/me")&&m==="GET"){
  const [payload,sig]=getCookie(e,"rex_session").split(".");
  if(!payload||!sig||sign(payload,key)!==sig)return out(200,JSON.stringify({authenticated:false}),{"Content-Type":"application/json","Cache-Control":"no-store"});
  try{const d=JSON.parse(Buffer.from(payload,"base64url").toString());if(d.exp<Date.now()||d.id!==owner)throw 0;return out(200,JSON.stringify({authenticated:true,user:{id:d.id,username:d.username}}),{"Content-Type":"application/json","Cache-Control":"no-store"});}catch{return out(200,JSON.stringify({authenticated:false}),{"Content-Type":"application/json","Cache-Control":"no-store"});}
 }
 if(p.endsWith("/logout")&&m==="POST")return out(200,'{"ok":true}',{"Content-Type":"application/json","Set-Cookie":`rex_session=; ${cb}; Max-Age=0`});
 return out(404,"Not found");
}
