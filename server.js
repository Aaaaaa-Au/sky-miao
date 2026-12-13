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
const tries=new Map();setInterval(()=>tries.clear(),600000).unref();
async function api(req,res,url){
  const send=(code,obj)=>{res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(obj))};
  try{
    if(req.method!=='POST')return send(405,{error:'方法不支持'});
    if(!KV_URL||!KV_TOKEN)return send(503,{error:'数据库还没有配置'});
    let body='';
    for await(const c of req){body+=c;if(body.length>2000)return send(413,{error:'内容太长'})}
    const d=JSON.parse(body||'{}');
    if(url==='/api/register'||url==='/api/login'){
      const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',')[0];
      const n=(tries.get(ip)||0)+1;tries.set(ip,n);
      if(n>30)return send(429,{error:'尝试太多次，请稍后再试'});
      const name=String(d.name||'').trim(),pw=String(d.password||'');
      if(!/^[A-Za-z0-9_\u4e00-\u9fff]{2,16}$/.test(name))return send(400,{error:'用户名为 2～16 位中文、字母、数字或下划线'});
      if(pw.length<6||pw.length>64)return send(400,{error:'密码为 6～64 位'});
      const token=crypto.randomBytes(32).toString('hex');
      const old=await kv('GET',userKey(name)),u=old?JSON.parse(old):null;
      if(url==='/api/register'){
        if(u)return send(409,{error:'这个用户名已经有人用了'});
        const salt=crypto.randomBytes(16).toString('hex'),hash=(await scrypt(pw,salt)).toString('hex');
        await kv('PUT',userKey(name),JSON.stringify({pass:salt+':'+hash,token:sha(token),created:new Date().toISOString()}));
      }else{
        const [salt,hash]=u?u.pass.split(':'):['x','00'.repeat(64)];
        const k=await scrypt(pw,salt);
        if(!crypto.timingSafeEqual(k,Buffer.from(hash,'hex'))||!u)return send(401,{error:'用户名或密码错误'});
        if(u.token)await kv('DELETE','token-'+u.token);
        await kv('PUT',userKey(name),JSON.stringify({...u,token:sha(token)}));
      }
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
