import assert from "node:assert/strict";
import test from "node:test";
import {match,serve} from "./worker.mjs";
const BASE="https://ai-commander.hcsi.cc";
const req=(path,other={})=>new Request(BASE+path,other);
test("only exact public versioned GET release files are intercepted",()=>{
  for (const path of ["/install/v0.3.2/linux.sh","/install/v0.3.2/windows.ps1","/install/v0.3.2/windows-repair.ps1","/install/v0.3.2/packages/ai-commander-v0.3.2-linux-x86_64-agent.tar.gz","/install/v0.3.2/packages/ai-commander-v0.3.2-windows-x64-agent.zip","/install/v0.3.2/packages/ai-commander-v0.3.2-linux-x86_64-server.tar.gz"]) assert.ok(match(req(path)),path);
  for (const path of ["/install/linux.sh","/install/windows-release.json","/install/official-release.json","/install/v0.3.2/official-release.json","/install/v0.3.2/SHA256SUMS","/install/v0.3.2/packages/unknown","/install/v0.3.2/packages/ai-commander-v0.3.3-linux-x86_64-agent.tar.gz","/install/v0.03.2/linux.sh","/install/v0.3.2-preview/linux.sh","/install/v0.3.2/linux.sh?lang=zh","/install/v0.3.2/linux.sh/","/mcp","/oauth/authorize","/"]) assert.equal(match(req(path)),undefined,path);
  assert.equal(match(req("/install/v0.3.2/linux.sh",{method:"HEAD"})),undefined);
  assert.equal(match(req("/install/v0.3.2/linux.sh",{headers:{"Range":"bytes=0-5"}})),undefined);
});
test("immutable cache hits still gate on live release, R2 misses use origin",async()=>{
  let active="v0.3.2", cached=null, lookups=0, reads=0, fallbacks=0, pending=[];
  const origin=async(request)=>{
    assert.equal(new URL(request.url).hostname,"ai-commander.hcsi.cc");
    if (request.url.endsWith("/install/linux-release.json")) {lookups++; assert.equal(request.cache,"no-store");return Response.json({version:active});}
    fallbacks++; return new Response("origin");
  };
  const edgeCache={match:async()=>cached?.clone(),put:async(k,v)=>{assert.match(v.headers.get("cache-control"),/immutable/);cached=v;}};
  const ctx={waitUntil:p=>pending.push(p)};
  const env={RELEASES:{get:async(key)=>{
    reads++; assert.equal(key,"v0.3.2/linux.sh");
    return {size:3,body:"123",customMetadata:{sha256:"a".repeat(64)}};
  }}};
  let response=await serve(req("/install/v0.3.2/linux.sh"),env,ctx,origin,edgeCache);
  assert.equal(await response.text(),"123");
  assert.equal(response.headers.get("cache-control"),"no-store");
  assert.equal(response.headers.get("x-aic-download-source"),"r2");
  await Promise.all(pending);
  response=await serve(req("/install/v0.3.2/linux.sh"),env,ctx,origin,edgeCache);
  assert.equal(await response.text(),"123");assert.equal(reads,1);assert.equal(lookups,2);
  active="v0.3.1";
  response=await serve(req("/install/v0.3.2/linux.sh"),env,ctx,origin,edgeCache);
  assert.equal(await response.text(),"origin");assert.equal(reads,1);
  active="v0.3.2";cached=null;env.RELEASES.get=async()=>null;
  response=await serve(req("/install/v0.3.2/linux.sh"),env,ctx,origin,edgeCache);
  assert.equal(await response.text(),"origin");assert.equal(fallbacks,2);
  response=await serve(req("/install/official-release.json"),env,ctx,origin,edgeCache);
  assert.equal(await response.text(),"origin");assert.equal(lookups,4);
});

test("custom host remains explicit and uses its own live metadata", async () => {
  const base="https://downloads.example.invalid";
  const request=new Request(base+"/install/v0.3.2/linux.sh");
  assert.equal(match(request),undefined);
  assert.equal(match(request,"downloads.example.invalid").key,"v0.3.2/linux.sh");
  const returned=await serve(request,{RELEASE_HOST:"downloads.example.invalid",RELEASES:{get:async()=>null}},
    {waitUntil(){}},async request=>{
      if (request.url.endsWith("linux-release.json")){
        assert.equal(new URL(request.url).origin,base);
        return new Response(JSON.stringify({version:"v0.3.2"}),{headers:{"Content-Type":"application/json"}});
      }
      return new Response("fallback");
    },{match:async()=>null});
  assert.equal(await returned.text(),"fallback");
});

test("platform release activation is independent, including previously cached bytes",async()=>{
  const versions={linux:"v0.3.10",windows:"v0.3.9",cloud:"v0.3.11"};
  const reads=[];
  const origin=async request=>{
    const m=new URL(request.url).pathname.match(/^\/install\/(linux|windows|cloud)-release\.json$/);
    return m?Response.json({version:versions[m[1]]}):new Response("origin",{status:404});
  };
  const env={RELEASES:{get:async key=>{reads.push(key);return {size:2,body:"ok",customMetadata:{sha256:"a".repeat(64)}};}}};
  const cache={match:async()=>null,put:async()=>{}},ctx={waitUntil(){}};
  assert.equal(await (await serve(req("/install/v0.3.10/linux.sh"),env,ctx,origin,cache)).text(),"ok");
  assert.equal((await serve(req("/install/v0.3.10/windows.ps1"),env,ctx,origin,cache)).status,404);
  assert.equal(await (await serve(req("/install/v0.3.11/packages/ai-commander-v0.3.11-linux-x86_64-server.tar.gz"),env,ctx,origin,cache)).text(),"ok");
  assert.equal((await serve(req("/install/v0.3.11/linux.sh"),env,ctx,origin,cache)).status,404);
  assert.deepEqual(reads,["v0.3.10/linux.sh","cloud/v0.3.11/packages/ai-commander-v0.3.11-linux-x86_64-server.tar.gz"]);
});

test("historical keys are fixed per component; future objects resolve only to new prefix", async()=>{
  const paths=[
    ["v0.3.10","linux.sh","agent/linux","linux",true],
    ["v0.3.11","linux.sh","agent/linux","linux",false],
    ["v0.3.11","windows.ps1","agent/windows","windows",true],
    ["v0.3.12","windows.ps1","agent/windows","windows",false],
    ["v0.3.11","windows-repair.ps1","agent/windows","windows",true],
    ["v0.3.12","windows-repair.ps1","agent/windows","windows",false],
    ["v0.3.10","packages/ai-commander-v0.3.10-linux-x86_64-agent.tar.gz","agent/linux","linux",true],
    ["v0.3.11","packages/ai-commander-v0.3.11-linux-x86_64-agent.tar.gz","agent/linux","linux",false],
    ["v0.3.11","packages/ai-commander-v0.3.11-windows-x64-agent.zip","agent/windows","windows",true],
    ["v0.3.12","packages/ai-commander-v0.3.12-windows-x64-agent.zip","agent/windows","windows",false],
    ["v0.3.10","packages/ai-commander-v0.3.10-linux-x86_64-server.tar.gz","cloud","cloud",true],
    ["v0.3.11","packages/ai-commander-v0.3.11-linux-x86_64-server.tar.gz","cloud","cloud",false],
  ];
  for (const [version,leaf,prefix,component,historical] of paths) {
    const flat=version+"/"+leaf,newKey=prefix+"/"+flat;
    const expectedKey=historical?flat:newKey;
    const url="/install/"+version+"/"+leaf;
    const item=match(req(url));
    assert.deepEqual([item.key,item.component],[expectedKey,component]);
    // Both keys intentionally exist with different bytes. Only the canonical
    // immutable layout for this component/version can ever be read.
    const reads=[];
    const env={RELEASES:{get:async key=>{
      reads.push(key);
      return {size:3,body:key===flat?"old":"new",customMetadata:{sha256:"a".repeat(64)}};
    }}};
    const origin=async request=>{
      assert.ok(request.url.endsWith(component+"-release.json"));
      return Response.json({version:"v0.3.12"});
    };
    const response=await serve(req(url),env,{waitUntil(){}},origin,{match:async()=>null,put:async()=>{}});
    assert.equal(await response.text(),historical?"old":"new");
    assert.equal(response.headers.get("Cache-Control"),"no-store");
    assert.equal(response.headers.get("X-AIC-Download-Source"),"r2");
    assert.deepEqual(reads,[expectedKey]);
    // Missing canonical object returns origin, even if alternate conflicting
    // bytes are present. This also prevents an old object shadowing a future release.
    const missingReads=[];
    env.RELEASES.get=async key=>{
      missingReads.push(key);
      return key===expectedKey?null:{size:3,body:"bad",customMetadata:{sha256:"a".repeat(64)}};
    };
    const missingOrigin=async request=>request.url.endsWith(component+"-release.json")?Response.json({version:"v0.3.12"}):new Response("origin");
    assert.equal(await (await serve(req(url),env,{waitUntil(){}},missingOrigin,{match:async()=>null})).text(),"origin");
    assert.deepEqual(missingReads,[expectedKey]);
  }
});

test("malformed or unavailable new object fails to origin, never falls through to legacy bytes", async()=>{
  for (const object of [{size:0,body:"",customMetadata:{sha256:"a".repeat(64)}},
                        {size:3,body:"bad",customMetadata:{sha256:"bad"}},new Error("R2 unavailable")]) {
    const reads=[];
    const env={RELEASES:{get:async key=>{reads.push(key);if(object instanceof Error)throw object;return object}}};
    const origin=async request=>request.url.endsWith("linux-release.json")?Response.json({version:"v0.3.11"}):new Response("signed Cloud origin");
    const response=await serve(req("/install/v0.3.11/linux.sh"),env,{waitUntil(){}},origin,{match:async()=>null,put:async()=>{throw Error("must not cache")}});
    assert.equal(await response.text(),"signed Cloud origin");
    assert.deepEqual(reads,["agent/linux/v0.3.11/linux.sh"]);
  }
});

test("legacy-only read has the same live gate, including Cloud legacy metadata",async()=>{
  let live="v0.3.9", cached=null;
  const metaReads=[], r2Reads=[];
  const origin=async request=>{
    const path=new URL(request.url).pathname;
    metaReads.push(path);
    if(path==="/install/cloud-release.json")return new Response("old relay",{status:404});
    if(path==="/install/linux-release.json")return Response.json({version:live});
    return new Response("origin",{status:404});
  };
  const env={RELEASES:{get:async key=>{
    r2Reads.push(key);assert.ok(!key.startsWith("cloud/"));
    return {size:3,body:"old",customMetadata:{sha256:"1".repeat(64)}};
  }}};
  const pending=[],ctx={waitUntil:p=>pending.push(p)},cache={match:async()=>cached?.clone(),put:async(k,r)=>{cached=r}};
  const old=req("/install/v0.3.9/packages/ai-commander-v0.3.9-linux-x86_64-server.tar.gz");
  assert.equal(await (await serve(old,env,ctx,origin,cache)).text(),"old");
  await Promise.all(pending);
  assert.deepEqual(r2Reads,["v0.3.9/packages/ai-commander-v0.3.9-linux-x86_64-server.tar.gz"]);
  live="v0.3.8";
  assert.equal((await serve(old,env,ctx,origin,cache)).status,404);
  assert.equal((await serve(req("/install/v0.3.10/packages/ai-commander-v0.3.10-linux-x86_64-server.tar.gz"),env,ctx,origin,cache)).status,404);
  assert.equal(r2Reads.length,1);
  assert.equal(metaReads.filter(p=>p==="/install/linux-release.json").length,2);
});
