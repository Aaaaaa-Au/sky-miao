const http=require('http'),fs=require('fs'),path=require('path');
const files={'/':'index.html','/index.html':'index.html','/events.json':'events.json'};
const crypto=require('crypto');
const {KV_URL,KV_NAMESPACE,KV_TOKEN}=process.env;
async function kv(method,key,body){
  const r=await fetch(`${KV_URL}/v1/ns/${KV_NAMESPACE}/values/${encodeURIComponent(key)}`,{method,headers:{Authorization:`Bearer ${KV_TOKEN}`},body});
  if(r.status===404)return null;
  if(!r.ok)throw new Error('KV '+method+' '+r.status);
  return method==='GET'?r.text():true;
}
const userKey=n=>'user-'+Buffer.from(n).toString('hex');
const scrypt=(p,salt)=>new Promise((ok,no)=>crypto.scrypt(p,salt,64,(e,k)=>e?no(e):ok(k)));
const sha=t=>crypto.createHash('sha256').update(t).digest('hex');
const tries=new Map(),sent=new Map();let day='',total=0;
const codeKey=n=>'code-'+Buffer.from(n).toString('hex');
const isMail=n=>n.length<=80&&/^[^\s@<>,;"']+@[^\s@<>,;"']+\.[A-Za-z]{2,}$/.test(n);
async function sendCode(email){
  const key=process.env.BREVO_API_KEY||await kv('GET','BREVO_API_KEY'),from=process.env.SENDER_EMAIL||await kv('GET','SENDER_EMAIL');
  if(!key||!from)throw new Error('mail not configured');
  const code=String(crypto.randomInt(100000,1000000));
  await kv('PUT',codeKey(email),JSON.stringify({h:sha(code),exp:Date.now()+600000,n:0}));
  const r=await fetch('https://api.brevo.com/v3/smtp/email',{method:'POST',headers:{'api-key':key.trim(),'content-type':'application/json'},
    body:JSON.stringify({sender:{email:from.trim(),name:'光遇小助手'},to:[{email}],subject:'光遇小助手验证码',textContent:`你的验证码是 ${code}，10 分钟内有效。如果不是你本人操作，请忽略。`})});
  if(!r.ok)throw new Error('brevo '+r.status+' '+(await r.text()).slice(0,200));
}
async function checkCode(email,code){
  const raw=await kv('GET',codeKey(email)),c=raw?JSON.parse(raw):null;
  if(!c||c.exp<Date.now()||c.n>=5)return false;
  if(c.h!==sha(String(code||'').trim())){c.n++;await kv('PUT',codeKey(email),JSON.stringify(c));return false}
  await kv('DELETE',codeKey(email));return true;
}
setInterval(()=>tries.clear(),600000).unref();
async function api(req,res,url){
  const send=(code,obj)=>{res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(obj))};
  try{
    if(req.method!=='POST')return send(405,{error:'方法不支持'});
    if(!KV_URL||!KV_TOKEN)return send(503,{error:'数据库还没有配置'});
    let body='';
    for await(const c of req){body+=c;if(body.length>2000)return send(413,{error:'内容太长'})}
    const d=JSON.parse(body||'{}');
    if(['/api/code','/api/register','/api/login','/api/reset'].includes(url)){
      const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',')[0];
      const n=(tries.get(ip)||0)+1;tries.set(ip,n);
      if(n>30)return send(429,{error:'尝试太多次，请稍后再试'});
      let name=String(d.name||'').trim();if(name.includes('@'))name=name.toLowerCase();
      if(url==='/api/code'){
        if(!isMail(name))return send(400,{error:'邮箱格式不对'});
        const today=new Date().toISOString().slice(0,10);if(today!==day){day=today;total=0;sent.clear()}
        const last=sent.get(name)||{t:0,n:0};
        if(Date.now()-last.t<60000)return send(429,{error:'请 1 分钟后再获取'});
        if(last.n>=5||total>=250)return send(429,{error:'今天发送次数已达上限'});
        sent.set(name,{t:Date.now(),n:last.n+1});total++;
        await sendCode(name);
        return send(200,{ok:true});
      }
      const pw=String(d.password||'');
      if(!name||name.length>80)return send(400,{error:'请输入邮箱'});
      if(pw.length<6||pw.length>64)return send(400,{error:'密码为 6～64 位'});
      const token=crypto.randomBytes(32).toString('hex');
      const old=await kv('GET',userKey(name)),u=old?JSON.parse(old):null;
      if(url==='/api/login'){
        const [salt,hash]=u?u.pass.split(':'):['x','00'.repeat(64)];
        const k=await scrypt(pw,salt);
        if(!crypto.timingSafeEqual(k,Buffer.from(hash,'hex'))||!u)return send(401,{error:'邮箱或密码错误'});
      }else{
        if(!isMail(name))return send(400,{error:'邮箱格式不对'});
        if(url==='/api/register'&&u)return send(409,{error:'这个邮箱已经注册过了'});
        if(url==='/api/reset'&&!u)return send(404,{error:'这个邮箱还没有注册'});
        if(!await checkCode(name,d.code))return send(400,{error:'验证码错误或已过期'});
      }
      let pass=u&&u.pass;
      if(url!=='/api/login'){const salt=crypto.randomBytes(16).toString('hex');pass=salt+':'+(await scrypt(pw,salt)).toString('hex')}
      if(u&&u.token)await kv('DELETE','token-'+u.token);
      await kv('PUT',userKey(name),JSON.stringify({created:new Date().toISOString(),...u,pass,token:sha(token)}));
      await kv('PUT','token-'+sha(token),name);
      return send(200,{name,token});
    }
    if(url==='/api/delete'){
      const t=sha(String(d.token||'')),name=await kv('GET','token-'+t);
      if(!name)return send(401,{error:'请重新登录'});
      await kv('DELETE',userKey(name));await kv('DELETE','token-'+t);
      return send(200,{ok:true});
    }
    send(404,{error:'接口不存在'});
  }catch(e){console.error(e.message);send(500,{error:'服务器出错了，请稍后再试'})}
}
http.createServer((req,res)=>{
  const url=req.url.split('?')[0];
  if(url==='/health'){res.end('ok');return}
  if(url.startsWith('/api/'))return api(req,res,url);
  let name=files[url];
  if(!name){try{const f=decodeURIComponent(url.slice(1));if(/^[^\/\\]+\.(jpg|png)$/.test(f))name=f}catch(e){}}
  if(!name){res.statusCode=404;return res.end('Not found')}
  fs.readFile(path.join(__dirname,name),(err,data)=>{
    if(err){res.statusCode=404;return res.end('Not found')}
    res.setHeader('Content-Type',name.endsWith('.json')?'application/json; charset=utf-8':name.endsWith('.jpg')?'image/jpeg':name.endsWith('.png')?'image/png':'text/html; charset=utf-8');
    res.setHeader('Cache-Control','no-cache');
    res.end(data);
  });
}).listen(process.env.PORT||3000,'0.0.0.0');
