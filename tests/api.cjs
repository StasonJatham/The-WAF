// Run only against an isolated container. Every operation must have a successful response.
const {execFileSync}=require('node:child_process')
const assert=require('node:assert/strict')
const {chromium}=require('playwright')
const fs=require('node:fs')
const key=require('node:crypto').randomBytes(24).toString('hex')
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',env:{...process.env,WAF_UI_SECRET:key}}).trim()
const spec=JSON.parse(fs.readFileSync('assets/openapi.json'))
const covered=new Set(),exchanges=[]
let admin,origin,container,browser
async function start(){
 admin='http://'+docker('port',container,'9090/tcp')
 origin='http://'+docker('port',container,'8080/tcp')
 for(let i=0;i<60;i++){
  try{if((await fetch(admin)).ok)return}catch{}
  await new Promise(resolve=>setTimeout(resolve,100))
 }
 throw Error('Editor failed to start')
}
async function call(method,path,status,body,etag,secret=key){
 const headers={'X-WAF-Key':secret,'Content-Type':'application/json'}
 if(etag)headers['If-Match']=etag
 const res=await fetch(admin+'/api/v1'+path,{method,headers,body:JSON.stringify(body)})
 const text=await res.text()
 assert.equal(res.status,status,method+' '+path+' '+text.slice(0,200))
 assert(!text.includes(key))
 const data=text?JSON.parse(text):undefined
 const route=path.split('?')[0].replace(/^\/lists\/.+/,'/lists/{name}').replace(/^\/rules\/.+/,'/rules/{id}').replace(/^\/clients\/.+/,'/clients/{ip}')
 exchanges.push([route,method.toLowerCase(),status,body,data])
 if(status>=400)assert(data.error)
 else {
  const op=spec.paths[route][method.toLowerCase()]
  assert(op.responses[status],op.operationId+' returned undocumented status')
  covered.add(op.operationId)
 }
 return {data,etag:res.headers.get('etag'),location:res.headers.get('location'),token:res.headers.get('x-has-log-token')}
}
async function live(path,status){
 const res=await fetch(origin+path)
 assert.equal(res.status,status,path)
 return res.text()
}
;(async()=>{
 try{
  container=docker('run','-d','-e','WAF_UI_SECRET','-p','127.0.0.1::9090','-p','127.0.0.1::8080',process.env.WAF_IMAGE||'thewaf:local')
  await start()
  await call('GET','/rules',401,undefined,null,'wrong')
  await call('POST','/rules',401,{},null,'')
  await call('GET','/openapi.json',401,undefined,null,'')
  assert.deepEqual((await call('GET','/openapi.json',200)).data,spec)
  browser=await chromium.launch()
  const page=await browser.newPage({viewport:{width:375,height:844}})
  page.setDefaultTimeout(5000)
  await page.goto(admin+'/docs')
  await page.fill('#key',key)
  await page.click('#auth button')
  await page.waitForSelector('#download:visible')
  await page.fill('#filter','simulate')
  assert.equal(await page.locator('#paths details:visible').count(),1)
  await page.click('#paths details:visible summary')
  assert.equal(await page.inputValue('#key'),'')
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  const initial=await call('GET','/policy',200)
  const list=await call('GET','/rules',200)
  assert.equal(list.data.length,3)
  assert(list.data.every(x=>x.ID&&x.Expr&&x.Action==='block'))
  await live('/rest-test',200)
  const rule={Name:'REST demo',Action:'block',Expr:'http.request.uri.path eq "/rest-test"'}
  const created=await call('POST','/rules?position=1',201,rule,list.etag)
  const url='/rules/'+created.data.ID
  assert.equal(created.location,'/api/v1'+url)
  assert.equal((await call('GET','/rules',200)).data[0].ID,created.data.ID)
  assert.deepEqual((await call('GET',url,200)).data,created.data)
  await live('/rest-test',403)
  await call('POST','/rules',422,{...rule,Name:'REST copy',Disabled:true})
  await call('POST','/rules',422,{...rule,Name:'  Rest   DEMO ',Expr:'ssl'})
  await call('PATCH',url,422,{Expr:list.data[0].Expr})
  const duplicate={Source:rule.Expr+'\n'+JSON.stringify(rule)}
  await call('POST','/policy/validate',422,duplicate)
  await call('PUT','/policy',422,duplicate)
  await call('PATCH',url,412,{Disabled:true},list.etag)
  await call('PATCH',url,400,{Unknown:true})
  await call('PATCH',url,422,{Expr:'not a valid expression'})
  await call('POST','/rules',422,{...rule,Action:'rate'})
  await call('DELETE','/rules/nonexistent',404)
  await call('PUT',url,422,{...rule,Action:'unknown'})
  assert.equal((await call('GET',url,200)).etag,created.etag)
  await live('/rest-test',403)
  await call('PATCH',url+'?position=4',200,{Disabled:true},created.etag)
  assert.equal((await call('GET','/rules',200)).data[3].ID,created.data.ID)
  await live('/rest-test',200)
  const rate={...rule,Action:'rate',By:'ip',Limit:1,Period:60,Duration:300,Max:600,Exceed:'429'}
  await call('PUT',url,200,rate)
  const test=await call('POST','/simulate',200,{URL:'https://example.test/rest-test',Repeat:2})
  assert.deepEqual(test.data.map(r=>r.status),[0,429])
  await live('/rest-test',200)
  await live('/rest-test',429)
  assert((await call('GET','/events',200)).data.some(x=>x.Status===429&&x.Name===rule.Name))
  const client=(await call('GET','/clients',200)).data[0]
  await call('DELETE','/clients/'+encodeURIComponent(client.IP),204)
  assert.equal((await call('GET','/clients',200)).data.length,0)
  await live('/rest-test',200)
  await page.goto(admin)
  await page.fill('#key',key)
  await page.click('#login button')
  await page.click('#browse')
  await page.click('#list button:nth-child(4)')
  await page.fill('#ruleName','Renamed in UI')
  await page.click('#save')
  await page.waitForSelector('#status:has-text("Saved")')
  assert.equal((await call('GET',url,200)).data.Name,'Renamed in UI')
  const cfg=await call('GET','/settings',200)
  const patch={BlockPage:{BLOCK_TITLE:'API block'},Modes:{sensitive_file:'block'}}
  await call('POST','/settings/validate',200,patch)
  await call('POST','/settings/validate',422,{Gray:'3',Black:'2'})
  await live('/.git/config',200)
  const changed=await call('PATCH','/settings',200,patch,cfg.etag)
  await call('PATCH','/settings',412,{Mode:'off'},cfg.etag)
  assert((await live('/.git/config',403)).includes('API block'))
  const token=await call('PUT','/settings',200,{...cfg.data,Endpoint:'https://logs.example.test/',Token:'private-value'},changed.etag)
  assert.equal(token.token,'true')
  assert(!JSON.stringify(token.data).includes('private-value'))
  assert(!('Token' in (await call('GET','/settings',200)).data))
  await call('PATCH','/settings?clearToken=true',200,{Endpoint:''})
  await call('DELETE','/settings',200)
  await live('/.git/config',200)
  docker('restart',container)
  await start()
  assert.equal((await call('GET',url,200)).data.Name,'Renamed in UI')
  await call('DELETE',url,204)
  await call('GET',url,404)
  await live('/rest-test',200)
  await live('/rest-test',200)
  docker('restart',container)
  await start()
  await call('GET',url,404)
  assert.equal((await call('GET','/rules',200)).data.length,3)
  await call('PATCH','/rules/'+list.data[0].ID,200,{Name:'Legacy rule'})
  assert.equal((await call('GET','/rules/'+list.data[0].ID,200)).data.Name,'Legacy rule')
  const single={Source:JSON.stringify(rule)}
  await call('POST','/policy/validate',200,single)
  await call('POST','/policy/validate',422,{Source:'invalid'})
  await call('PUT','/policy',200,single)
  await live('/rest-test',403)
  const last=(await call('GET','/rules',200)).data[0]
  await call('DELETE','/rules/'+last.ID,409)
  await call('PUT','/policy',200,initial.data)
  await live('/rest-test',200)
  for(const Expr of ['ip.src.country eq "DE"','waf.utc.hour eq 28','cidr(ip.src, 40) eq 192.0.2.0','url_decode(http.request.uri.query, "xyz") eq "x"']){
   await call('POST','/rules',422,{Action:'block',Expr})
  }
  const jsonRule={Action:'block',Expr:'lookup_json_integer(http.request.body.raw, "/order/quantity") gt 2'}
  const bodyProbe={URL:'https://shop.test/checkout',Method:'POST',Body:JSON.stringify({order:{quantity:3}}),Source:JSON.stringify(jsonRule)}
  assert.equal((await call('POST','/simulate',200,bodyProbe)).data[0].status,403)
  await call('POST','/simulate',422,{...bodyProbe,ResponseStatus:0})
  const office={Name:'office',Type:'ip',Values:['192.0.2.0/24']}
  await call('GET','/lists',401,undefined,null,'wrong')
  await call('POST','/lists',422,{...office,Values:['bad']})
  const listRev=(await call('POST','/lists',201,office)).etag
  assert.deepEqual((await call('GET','/lists',200)).data,[office])
  await call('POST','/lists',422,office)
  const ref=await call('POST','/rules',201,{Expr:'ip.src in $office',Action:'block'})
  await call('DELETE','/lists/office',412,undefined,listRev)
  await call('DELETE','/lists/office',422)
  const probe={URL:'https://example.test/office',IP:'192.0.2.1'}
  assert.equal((await call('POST','/simulate',200,probe)).data[0].status,403)
  await call('PUT','/lists/office',200,{...office,Values:['198.51.100.0/24']})
  assert.equal((await call('POST','/simulate',200,probe)).data[0].status,0)
  assert.deepEqual((await call('GET','/lists/office',200)).data.Values,['198.51.100.0/24'])
  await call('DELETE','/rules/'+ref.data.ID,204)
  await call('DELETE','/lists/office',204)
  await call('GET','/lists/office',404)
  const responseRate={Action:'rate',Expr:'http.request.uri.path eq "/office"',Limit:2,Period:60,By:'ip',Duration:60,Max:60,Exceed:'429',ResponseCodes:'401,404',ResponseHeader:'X-Result',ResponseValue:'deny'}
  await call('POST','/rules',422,{...responseRate,ResponseCodes:'401,401'})
  await call('POST','/rules',422,{...responseRate,ResponseCodes:'600'})
  await call('POST','/rules',201,responseRate)
  const simulation={...probe,ResponseStatus:401,ResponseHeaders:'X-Result: deny',Repeat:3}
  assert.deepEqual((await call('POST','/simulate',200,simulation)).data.map(x=>x.status),[0,0,429])
  await call('PUT','/policy',200,initial.data)
  for(const entry of Object.values(spec.paths))for(const op of Object.values(entry))assert(covered.has(op.operationId),op.operationId)
  execFileSync(process.env.WAF_PYTHON||'python3',['tests/contract.py'],{input:JSON.stringify(exchanges),stdio:['pipe','inherit','inherit']})
  console.log(covered.size+' OpenAPI operations, live CRUD, persistence, rollback, UI and auth PASS')
 }finally{
  if(browser)await browser.close()
  if(container)docker('rm','-f',container)
 }
})().catch(err=>{console.error(err);process.exitCode=1})
