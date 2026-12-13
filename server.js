const http=require('http'),fs=require('fs'),path=require('path');
const files={'/':'index.html','/index.html':'index.html','/events.json':'events.json'};
http.createServer((req,res)=>{
  const url=req.url.split('?')[0];
  if(url==='/health'){res.end('ok');return}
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
