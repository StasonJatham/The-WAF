// Run against a disposable container and dynamically assigned loopback ports.
const {chromium}=require('playwright')
const {execFileSync}=require('node:child_process')
const assert=require('node:assert/strict')
const key=require('node:crypto').randomBytes(24).toString('hex')
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',env:{...process.env,WAF_UI_SECRET:key}}).trim()
let origin,admin,container
async function restart(){
 docker('restart',container)
 origin='http://'+docker('port',container,'8080/tcp')
 admin='http://'+docker('port',container,'9090/tcp')
 for(let i=0;i<60;i++){
  try{if((await fetch(admin)).ok)return}catch{}
  await new Promise(resolve=>setTimeout(resolve,100))
 }
 throw Error('editor did not start')
}
async function policy(draft){
 const response=await fetch(admin+(draft?'/save':'/rules'),{
  method:draft?'POST':'GET',headers:{'X-WAF-Key':key},body:JSON.stringify(draft)
 })
 assert.equal(response.status,200)
 return response.json()
}
async function status(url,expected,opts={}){
 const r=await fetch(origin+url,opts)
 assert.equal(r.status,expected,url)
 await r.text()
}
;(async()=>{
 const b=await chromium.launch()
 try{
 container=docker('run','-d','-e','WAF_UI_SECRET','-p','127.0.0.1::9090','-p','127.0.0.1::8080','thewaf:local')
 await restart()
 assert.equal((await fetch(admin+'/rules')).status,401)
 const saved=await policy()
 const p=await b.newPage({viewport:{width:1366,height:900}})
 p.setDefaultTimeout(5000)
 const errors=[]
 p.on('pageerror',err=>errors.push(err.message))
 p.on('dialog',dialog=>dialog.accept())
 const click=s=>p.click(s)
 const wait=s=>p.waitForSelector(s)
 const shot=name=>p.screenshot({path:process.env.SCREENSHOTS+'/'+name+'.png',fullPage:true})
 const valid=()=>wait('#test:enabled')
 const save=async()=>{
  await wait('#save:enabled')
  const t=performance.now()
  await click('#save')
  await wait('#status:has-text("Saved")')
  console.log('save ms',Math.round(performance.now()-t))
 }
 const login=async()=>{
  await p.goto(admin)
  await p.fill('#key',key)
  await click('#login button')
  await valid()
 }
 const test=async(url,text)=>{
  await p.fill('#url','https://example.test'+url)
  await click('#test')
  await wait('#result:has-text("'+text+'")')
 }
 await login()
 for(let i=1;i<=3;i++){
  await click('#list button:nth-child('+i+')')
  assert.equal(await p.locator('.condition').count(),i===2?2:1)
 }
 await click('#add')
 await click('#more')
 await valid()
 await test('/example','Rule 4 matched')
 await p.selectOption('#method','POST')
 await test('/example','Allowed')
 await p.selectOption('#method','GET')
 await click('[aria-label="Remove condition 2"]')
 await p.fill('#conditions input','/live-create')
 await valid()
 await test('/live-create','Rule 4 matched')
 await status('/live-create',200)
 await save()
 await status('/live-create',403)
 assert((await policy()).includes('/live-create'))
 await click('#up')
 await save()
 await test('/live-create','Rule 3 matched')
 await p.fill('#conditions input','/live-update')
 await save()
 await status('/live-create',200)
 await status('/live-update',403)
 await status('/demo/private',403,{method:'POST'})
 await status('/hello',403,{headers:{'X-Waf-Test':'block'}})
 await status('/other',200)
 await restart()
 await login()
 await status('/live-update',403)
 await click('#list button:nth-child(3)')
 await click('#manual')
 for(const val of ['http.unknown eq "foo"','http.request.uri.path matches "["','http.request.uri.path eq 123','http.request.method eq "GET" and','(http.host eq "broken"','', '# foo','http.host eq "a"\nhttp.host eq "b"']){
  const t=performance.now()
  await p.fill('#expr',val)
  await wait('#status.error')
  assert(await p.isDisabled('#save'))
  assert(await p.isDisabled('#test'))
  await status('/live-update',403)
  console.log('error visible',Math.round(performance.now()-t),(await p.innerText('#status')).slice(0,55))
 }
 await p.fill('#expr','http.request.uri.path eq "/live-update"')
 await valid()
 await click('#remove')
 await save()
 await status('/live-update',200)
 assert.equal((await policy()),saved)
 console.log('CRUD, order, restart and broken rules PASS')
 const large=saved+Array.from({length:10000},(_,i)=>'http.request.uri.path eq "/bulk/'+i+'"\n').join('')
 await policy({Source:large,Base:saved})
 await restart()
 let start=performance.now()
 await login()
 console.log('load ms',Math.round(performance.now()-start))
 assert.equal(await p.innerText('#count'),'Rules (10003)')
 assert.equal(await p.locator('#list button').count(),30)
 await click('#next')
 await wait('#list button:has-text("Rule 31")')
 start=performance.now()
 await p.fill('#search','/bulk/9999')
 await wait('#list button:has-text("Rule 10003")')
 console.log('search ms',Math.round(performance.now()-start))
 await click('#list button')
 await status('/bulk/9999',403)
 await status('/bulk/99990',200)
 await click('#manual')
 const times=[]
 for(let i=0;i<5;i++){
 start=performance.now()
 await p.fill('#expr','http.request.uri.path matches "['+i+'"')
 await wait('#status.error')
 times.push(Math.round(performance.now()-start))
 assert((await p.innerText('#status')).includes('Rule 10003'))
 }
 console.log('10k invalid feedback ms',times)
 await p.fill('#expr','http.request.uri.path eq "/changed"')
 await valid()
 await test('/changed','Rule 10003 matched')
 await test('/bulk/9999','Allowed')
 await save()
 await status('/changed',403)
 await p.selectOption('#method','POST')
 await test('/demo/private','Rule 2 matched')
 await click('summary')
 await p.fill('#headers','X-Waf-Test: block')
 await test('/other','Rule 3 matched')
 await p.fill('#headers','')
 await click('summary')
 await status('/bulk/9999',200)
 await p.fill('#search','')
 await click('#list button:nth-child(2)')
 // A page can fit while a native select silently clips its label.
 for(const width of [320,375,390,430,525,580,596,640,739,740,768,820,900,1024,1180,1366,1920]){
  await p.setViewportSize({width,height:900})
  const clipped=await p.evaluate(()=>{
   const ctx=document.createElement('canvas').getContext('2d')
   const issues=[]
   if(document.documentElement.scrollWidth>innerWidth)issues.push('page')
   for(const el of document.querySelectorAll('select')){
    const style=getComputedStyle(el)
    ctx.font=style.fontSize+' '+style.fontFamily
    const usable=el.clientWidth-parseFloat(style.paddingLeft)-parseFloat(style.paddingRight)-20
    for(const option of el.options){
     if(ctx.measureText(option.text).width>usable)issues.push(option.text)
    }
   }
   return issues
  })
  assert.deepEqual(clipped,[],width+'px clips '+clipped.join(', '))
  if(process.env.SCREENSHOTS&&[390,596,768,900,1920].includes(width))await shot('size'+width)
 }
 await p.setViewportSize({width:390,height:844})
 await click('#browse')
 await p.fill('#search','/changed')
 await click('#list button')
 assert(await p.isHidden('#directory'))
 assert.equal(await p.innerText('#title'),'Rule 10003')
 await p.fill('#conditions input','/phone')
 await valid()
 await test('/phone','Rule 10003 matched')
 await save()
 await status('/phone',403)
 await p.setViewportSize({width:768,height:1024})
 await p.fill('#search','/phone')
 await click('#list button')
 await p.selectOption('#conditions select >> nth=1','matches')
 await p.fill('#conditions input','[')
 await wait('#status.error')
 assert(await p.isDisabled('#save'))
 await p.fill('#conditions input','^/tablet$')
 await save()
 await status('/tablet',403)
 await status('/phone',200)
 console.log('17 layout widths, phone and tablet editing PASS')
 console.log('browser errors',errors)
 assert.equal(errors.length,0)
 }finally{await b.close();if(container)docker('rm','-f',container)}
})().catch(err=>{console.error(err);process.exitCode=1})
