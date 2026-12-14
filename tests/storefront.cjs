// Standalone Docker integration test. No production config, mounts or external URLs.
const assert=require('node:assert/strict')
const http=require('node:http')
const {execFileSync,spawnSync}=require('node:child_process')
const {randomBytes}=require('node:crypto')
const {setTimeout:sleep}=require('node:timers/promises')
const key=randomBytes(24).toString('hex')
const network='waf-shop-'+randomBytes(5).toString('hex')
const image=process.env.WAF_IMAGE||'thewaf:local'
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',env:{...process.env,WAF_UI_SECRET:key}}).trim()
const port=(id,n)=>'http://'+docker('port',id,n+'/tcp')
const containers=[]
function run(...args){
 const id=docker('run','--rm','-d','--network',network,...args)
 containers.push(id)
 return id
}

function shop(){
 const http=require('node:http')
 let count=0,last
 http.createServer(async(req,res)=>{
  res.setHeader('content-type','application/json')
  const path=req.url.split('?')[0]
  if(path==='/metrics')return res.end(JSON.stringify({count,last}))
  const chunks=[]
  for await(const b of req)chunks.push(b)
  const trace=req.headers['x-trace-id']
  last={trace,method:req.method,url:req.url}
  count++
  res.setHeader('x-origin','shop')
  if(trace)res.setHeader('x-trace-id',trace)
  if(path==='/catalog')return res.end('{"sku":"A42","price":1500}')
  if(path==='/checkout'){
   res.statusCode=201
   return res.end(JSON.stringify({bytes:Buffer.concat(chunks).length,cart:req.headers['x-cart']}))
  }
  if(path==='/login')res.statusCode=401
  if(path==='/empty')res.statusCode=204
  if(path==='/maintenance')res.statusCode=503
  res.end(JSON.stringify({path}))
 }).listen(3000)
}
const rules=[
 {Name:'Review orders',Action:'log',Expr:'http.request.uri.path eq "/orders"'},
 {Name:'Paused accounts',Action:'block',Expr:'http.request.uri.path eq "/orders" and any(http.request.cookies["Account"][*] eq "paused")'},
 {Name:'Checkout maintenance',Action:'block',Expr:'http.request.method eq "POST" and http.request.uri.path eq "/checkout" and any(http.request.headers["x-store"][*] eq "closed")'},
 {Name:'Login quota',Action:'rate',Limit:3,Period:60,By:'ip',Exceed:'429',Duration:60,Max:300,Expr:'http.request.method eq "POST" and http.request.uri.path eq "/login"'},
 {Name:'Back office',Action:'block',Expr:'http.request.uri.path matches r"^/staff(/.*)?$"'},
 {Name:'Order writes',Action:'block',Expr:'http.request.uri.path eq "/orders" and http.request.method in {"DELETE" "PUT"}'}
]
const policy=rules.map(r=>JSON.stringify(r)).join('\n')
const headers={'X-WAF-Key':key,'Content-Type':'application/json'}
let admin,app,proxy,waf
async function api(method,path,body,status=200){
 const result=await fetch(admin+path,{method,headers,body:JSON.stringify(body)})
 assert.equal(result.status,status,method+' '+path)
 return status===204?null:result.json()
}
const stats=async()=> (await fetch(app+'/metrics')).json()
let serial=0
async function check(path,status,opts={}){
 const before=(await stats()).count
 const trace='shop-'+(++serial)
 const reply=await fetch(proxy+path,{...opts,headers:{'X-Trace-ID':trace,...opts.headers}})
 const body=await reply.text()
 const after=await stats()
 assert.equal(reply.status,status,path)
 const rejected=[403,429].includes(status)
 assert.equal(after.count-before,rejected?0:1,trace+' '+path)
 assert.equal(reply.headers.get('x-origin'),rejected?null:'shop')
 if(!rejected){
  assert.equal(after.last.trace,trace)
  assert.equal(reply.headers.get('x-trace-id'),trace)
  assert.equal(after.last.url,path)
  assert.equal(after.last.method,opts.method||'GET')
 }
 console.log(trace,opts.method||'GET',path.split('?')[0],status,'origin hits',after.count-before)
 return {reply,body}
}
function memory(){
 const raw=docker('exec',waf,'sh','-c','grep -E "VmRSS|RssAnon|Threads" /proc/1/status; echo "FD: $(ls /proc/1/fd | wc -l)"')
 return Object.fromEntries([...raw.matchAll(/(\w+):\s+(\d+)/g)].map(([,name,n])=>[name,Number(n)]))
}
async function bench(base,n,concurrency){
 const agent=new http.Agent({keepAlive:true,maxSockets:concurrency})
 const times=[]
 let next=0
 async function worker(){
  while(next++<n){
   const started=performance.now()
   await new Promise((resolve,reject)=>{
    const req=http.get(base+'/catalog',{agent},res=>{
     res.on('error',reject).on('end',()=>res.statusCode===200&&res.headers['x-origin']==='shop'?resolve():reject(Error('unexpected benchmark response')))
     res.resume()
    })
    req.setTimeout(5000,()=>req.destroy(Error('timeout'))).on('error',reject)
   })
   times.push(performance.now()-started)
  }
 }
 const start=performance.now()
 try{await Promise.all(Array.from({length:concurrency},worker))}finally{agent.destroy()}
 const elapsed=performance.now()-start
 assert.equal(times.length,n)
 times.sort((a,b)=>a-b)
 const ms=p=>+times[Math.ceil(p*n)-1].toFixed(3)
 return {rps:Math.round(n*1000/elapsed),p50:ms(.5),p95:ms(.95),p99:ms(.99)}
}
async function benchmark(){
 const plain=run('-p','127.0.0.1::8080',image,'reverse-proxy','--from',':8080','--to','http://shop:3000')
 const paths=[['direct',app],['caddy',port(plain,8080)],['waf',proxy]]
 await sleep(500)
 const start=(await stats()).count
 for(const [,base] of paths)await bench(base,500,12)
 console.log('Warm',memory())
 for(let i=0;i<3;i++){
  for(const [name,base] of paths)console.log('Round',i+1,name,await bench(base,5000,12))
  paths.push(paths.shift())
  console.log('Resources',memory())
 }
 assert.equal((await stats()).count-start,46500)
 // Exercise real compiler replacement and isolated debugger instances under traffic.
 const batches=process.argv.includes('--soak')?30:3
 for(let round=0;round<batches;round++){
  await Promise.all([bench(proxy,2000,12),(async()=>{
   for(let i=0;i<40;i++){
    await api('PUT','/policy',{Source:policy+'\n# revision '+i})
    await api('POST','/simulate',{URL:'https://shop.test/orders',Repeat:5})
   }
  })()])
  console.log('Reload batch',round+1,memory())
 }
 assert.equal((await stats()).count-start,46500+2000*batches)
 await sleep(batches>3?10000:2500)
 console.log('Idle',memory())
}
async function exercise(){
 const mock=run('--network-alias','shop','-p','127.0.0.1::3000',process.env.SHOP_IMAGE||'node:26.13.1-bookworm-slim','node','-e','('+shop.toString()+')()')
 waf=run('-p','127.0.0.1::8080','-p','127.0.0.1::9090','-e','UPSTREAM=shop:3000','-e','WAF_UI_SECRET',image)
 app=port(mock,3000)
 admin=port(waf,9090)+'/api/v1'
 proxy=port(waf,8080)
 for(let i=0;i<60;i++){
  try{await stats();if((await fetch(admin+'/rules',{headers})).ok)break}catch{}
  await sleep(100)
 }
 await api('PUT','/policy',{Source:policy})
 await api('PATCH','/settings',{Mode:'block'})
 const canary='shop-private-marker'
 await check('/catalog?sort=price&category=a%2Fb&category=c',200)
 await check('/catalog',200,{method:'HEAD'})
 await check('/staffing',200)
 await check('/staff/reports',403)
 await check('/orders',200)
 const paused={headers:{Cookie:'Account=paused; Cart='+canary,Authorization:'Bearer '+canary}}
 await check('/orders?ref='+canary,403,paused)
 await check('/orders',403,{method:'DELETE'})
 const trace=await api('POST','/simulate',{URL:'https://shop.test/orders',Headers:'Cookie: Account=paused'})
 assert.deepEqual(trace[0].trace,['1 log','2 block'])
 console.log('Order decision',trace[0])
 const payload=JSON.stringify({id:'A42',quantity:2,note:'delivery ✓'})
 const opts={method:'POST',body:payload,headers:{'Content-Type':'application/json','X-Cart':'cart-7'}}
 const checkout=await check('/checkout',201,opts)
 assert.deepEqual(JSON.parse(checkout.body),{bytes:Buffer.byteLength(payload),cart:'cart-7'})
 await check('/checkout',403,{...opts,headers:{'X-Store':'closed'}})
 await check('/empty',204)
 await check('/maintenance',503)
 await check('/login',401)
 for(let i=0;i<3;i++)await check('/login',401,{method:'POST'})
 const limited=await check('/login',429,{method:'POST'})
 assert(Number(limited.reply.headers.get('retry-after'))>0)
 await check('/catalog',200)
 const clients=await api('GET','/clients')
 assert.equal(clients.length,1)
 await api('DELETE','/clients/'+encodeURIComponent(clients[0].IP),null,204)
 await check('/login',401,{method:'POST'})
 await api('PUT','/policy',{Source:'invalid rule'},422)
 await check('/staff/reports',403)
 const events=await api('GET','/events')
 assert(events.some(e=>e.Name==='Paused accounts'&&e.Status===403))
 assert(!JSON.stringify(events).includes(canary))
 if(process.argv.includes('--bench')||process.argv.includes('--soak'))await benchmark()
 const observed={...rules[3],Expr:'http.request.uri.path eq "/login"',Limit:2,ResponseCodes:'401,404',ResponseHeader:'X-Origin',ResponseValue:'shop'}
 const advanced=[
  JSON.stringify(observed),
  'http.request.body.mime eq "application/json" and lookup_json_integer(http.request.body.raw, "quantity") gt 10',
  'any(http.request.body.form["region"][*] eq "closed")',
  'any(http.request.body.multipart.filenames[*] eq "sample.bin")',
  'url_decode(http.request.uri.query, "r") eq "item=blue"',
  'has_key(http.request.headers, "x-paused")',
  'http.request.uri.path.extension eq "draft"'
 ].join('\n')
 await api('PUT','/policy',{Source:advanced})
 await check('/catalog?item=%2562lue',403)
 await check('/catalog',403,{headers:{'X-Paused':''}})
 await check('/catalog.draft',403)
 await check('/checkout',403,{...opts,body:'{"quantity":12}'})
 await check('/checkout',403,{method:'POST',body:new URLSearchParams({region:'closed'})})
 const multipart=new FormData()
 multipart.set('file',new Blob(['sample']),'sample.bin')
 await check('/checkout',403,{method:'POST',body:multipart})
 const big='a'.repeat(160000)
 assert.equal(JSON.parse((await check('/checkout',201,{method:'POST',body:big})).body).bytes,big.length)
 await check('/login',401)
 await check('/login',401)
 await check('/login',429)
 await check('/catalog',200)
 const appLog=spawnSync('docker',['logs',mock],{encoding:'utf8'})
 assert.equal(appLog.status,0)
 assert.equal(appLog.stderr.trim(),'','mock application logged an error')
 const logResult=spawnSync('docker',['logs',waf],{encoding:'utf8'})
 assert.equal(logResult.status,0)
 const logs=logResult.stdout+'\n'+logResult.stderr
 assert(!logs.includes(canary)&&!logs.includes(key),'private value in container log')
 const entries=logs.trim().split('\n').filter(line=>line.trim()).map(line=>JSON.parse(line))
 console.log('Startup warnings', [...new Set(entries.filter(e=>e.level==='warn').map(e=>e.msg))])
 const errors=entries.filter(e=>['error','fatal','panic'].includes(e.level?.toLowerCase()))
 console.log('Log levels',entries.reduce((a,e)=>{a[e.level]=(a[e.level]||0)+1;return a},{}))
 assert.equal(errors.length,0,'unexpected Docker errors')
 assert(entries.some(e=>e.reason==='rate'&&e.status===429))
 console.log('Storefront PASS')
}
;(async()=>{
 docker('network','create',network)
 try{await exercise()}finally{
  for(const id of containers.reverse())docker('rm','-f',id)
  docker('network','rm',network)
 }
})().catch(err=>{console.error(err);process.exitCode=1})
