// NetworkMonitor v1.0.0 — Surge iOS 6 / Mac 6.12+
// Read-only diagnostics. No MITM, no credentials, no rule or policy changes.
(async function panel(http,api,network,utils,surge,done,delayTimer){
  const sleep=ms=>new Promise(r=>delayTimer(r,ms));
  const call=(path,args={})=>new Promise(resolve=>{
    let ended=false; const finish=v=>{if(!ended){ended=true;resolve(v||{});}};
    delayTimer(()=>finish({}),3500);
    try{api("GET",path,args,finish);}catch(e){finish({});}
  });
  const req=(url,policy,method="get",timeout=5)=>new Promise(resolve=>{
    const start=Date.now(); let ended=false;
    const finish=(error,response,data)=>{if(!ended){ended=true;resolve({ok:!error&&!!response,status:response&&response.status,body:typeof data==="string"?data:"",ms:Date.now()-start});}};
    delayTimer(()=>finish("timeout"),(timeout+1)*1000);
    try{http[method]({url,policy,timeout,"auto-cookie":false,"auto-redirect":false,headers:{"Accept":"application/json, text/plain","Cache-Control":"no-cache"}},finish);}catch(e){finish(String(e));}
  });
  const json=r=>{try{return JSON.parse(r.body);}catch(e){return {};}};
  const clean=(v,n=85)=>String(v==null?"":v).replace(/[\r\n\t]/g," ").slice(0,n);
  const lookup=(method,ip)=>{try{return clean(utils[method](ip));}catch(e){return "";}};
  const ipFrom=r=>{const ip=r.body.trim();return r.ok&&r.status===200&&/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]+$/i.test(ip)?ip:"";};
  const testURL="https://www.gstatic.com/generate_204";
  const base="https://dnsleak.dev";
  async function dnsProbe(policy){
    const start=json(await req(base+"/api/new",policy));
    const id=start.testId;
    const hosts=Array.isArray(start.hostnames)?start.hostnames.filter(h=>typeof h==="string"&&/^[a-z0-9-]+\.t\.dnsleak\.dev$/i.test(h)).slice(0,24):[];
    if(typeof id!=="string"||!/^[a-z0-9-]+$/i.test(id)||!hosts.length)return {label:"测试服务不可用"};
    // These random names intentionally trigger DNS resolution; HTTPS certificate failures are expected.
    // Never disable TLS validation. The selected proxy may perform the resolution remotely.
    await Promise.all(hosts.map(h=>req("https://"+h+"/",policy,"head",3)));
    await sleep(1100);
    let report=json(await req(base+"/api/result/"+encodeURIComponent(id),policy));
    if((Number(report.lookups)||0)<hosts.length){
      await sleep(900);
      const retry=json(await req(base+"/api/result/"+encodeURIComponent(id),policy, "get",3));
      if(Number(retry.lookups)>=Number(report.lookups||0))report=retry;
    }
    const resolvers=Array.isArray(report.resolvers)?report.resolvers.filter(r=>r&&r.role!=="observer"):[];
    const groups=Array.isArray(report.groups)?report.groups:[];
    const providers=groups.map(g=>clean(g.label)).filter(Boolean);
    const resolverIPs=resolvers.map(r=>r.ip||r.address).filter(Boolean).map(x=>clean(x,48));
    const count=Number(report.lookups)||0;
    const status=report.verdict&&report.verdict.status;
    return {label:count?`${count}/${hosts.length} 次 · ${status==="split"?"解析器分散":status==="no_leak"?"服务未发现分散":"结论不确定"}`:"未观测到解析器",providers:[...new Set(providers)].slice(0,3),ips:[...new Set(resolverIPs)].slice(0,3),split:status==="split",partial:count<hosts.length};
  }
  try{
    const [policies,rules,outbound]=await Promise.all([call("/v1/policies",{include_external:true}),call("/v1/profiles/section",{name:"Rule"}),call("/v1/outbound")]);
    const local=(Array.isArray(policies.proxies)?policies.proxies:[]).filter(n=>typeof n==="string"&&!/^(DIRECT|REJECT(?:-DROP|-TINYGIF)?|COMPATIBILITY|HYBRID)$/i.test(n)).map(n=>({name:n,id:n}));
    const external=(Array.isArray(policies["external-policies"])?policies["external-policies"]:[]).filter(n=>n&&typeof n.identifier==="string").map(n=>({name:clean(n.name||n.identifier),id:n.identifier}));
    const nodes=[...local,...external].filter((n,i,a)=>a.findIndex(x=>x.id===n.id)===i);
    let decisions={};try{decisions=surge.selectGroupDetails().decisions||{};}catch(e){}
    const groupNames=Array.isArray(policies["policy-groups"])?policies["policy-groups"]:[];
    const group=groupNames.includes("PROXY")||Object.prototype.hasOwnProperty.call(decisions,"PROXY")?"PROXY":null;
    // No unforced external requests: do not silently fall back to DIRECT.
    let selected=group?decisions[group]:null;
    let path=group|| (nodes[0]&&nodes[0].id);
    let pathLabel=group|| (nodes[0]&&nodes[0].name);
    let leaf=selected; const visited=new Set();
    while(leaf&&decisions[leaf]&&!visited.has(leaf)){visited.add(leaf);leaf=decisions[leaf];}
    if(leaf&&/^(DIRECT|REJECT.*)$/i.test(leaf))path=null;
    const eligible=nodes.slice(0,8);
    const results=await Promise.all([
      path?req("https://api.ipify.org/",path):Promise.resolve({}),
      path?req("https://api6.ipify.org/",path):Promise.resolve({}),
      path?dnsProbe(path):Promise.resolve({label:"未测试（无可用代理策略）"}),
      Promise.all(eligible.map(async n=>{const r=await req(testURL,n.id,"head",5);return {name:n.name,ok:r.ok&&r.status===204,ms:r.ms,status:r.status};})),
      path?req("https://claude.ai/",path,"head",5):Promise.resolve({})
    ]);
    const [v4,v6,dns,lat,claude]=results;
    const ipv4=ipFrom(v4),ipv6=ipFrom(v6);
    const geo=ipv4||ipv6;
    const org=geo?lookup("ipaso",geo):"", region=geo?lookup("geoip",geo):"", asn=geo?lookup("ipasn",geo):"";
    const configured=Array.isArray(network.dns)?network.dns.map(x=>clean(x,48)).filter(Boolean).slice(0,3).join(", "):"";
    const ruleText=typeof rules.content==="string"?rules.content:"";
    const stun=ruleText?(/^\s*PROTOCOL\s*,\s*STUN\s*,\s*REJECT(?:-DROP|-TINYGIF)?(?:\s*(?:,|#|$))/im.test(ruleText)?"配置含拒绝规则":"主规则未发现显式拒绝"):"规则未读取";
    const mode=({rule:"规则",proxy:"全局代理",direct:"直连"})[outbound.mode]||"未知";
    const lines=[
      `模式：${mode} ｜ 探测：${clean(pathLabel||"未找到代理")}${selected?" → "+clean(leaf||selected):""}`,
      `IPv4：${ipv4||"未取得"}`,
      `IPv6：${ipv6||"未取得（不代表已禁用）"}`,
      `地区：${region||"未知"}${asn?" · AS"+asn.replace(/^AS/i,""):""}${org?" · "+org:""}`,
      `系统 DNS：${configured||"未读取"}`,
      `实际 DNS（探测路径）：${dns.label}`,
      ...(dns.providers&&dns.providers.length?["解析器："+dns.providers.join(" / ")]:[]),
      ...(dns.ips&&dns.ips.length?["解析IP："+dns.ips.join(" / ")]:[]),
      ...(dns.partial?["DNS 样本不完整，不可判定无泄漏"]:[]),
      `WebRTC：未实测 ｜ STUN：${stun}`,
      `Claude：${claude.ok?"HTTP "+claude.status+" · "+claude.ms+" ms":"未取得响应"}`,
      "代理延迟（HTTPS HEAD · 204）：",
      ...(lat.length?lat.map(r=>`${clean(r.name,42)}：${r.ok?r.ms+" ms":r.status?"HTTP "+r.status:"超时/失败"}`):["没有读取到节点"]),
      ...(nodes.length>eligible.length?[`仅测前 ${eligible.length}/${nodes.length} 个节点`]:[]),
      "更新："+new Date().toLocaleTimeString("zh-CN",{hour12:false})
    ];
    const warning=!geo||dns.split||dns.partial||!path||!lat.length||lat.some(r=>!r.ok);
    done({title:"网络安全与代理延迟",content:lines.join("\n"),style:warning?"alert":"info"});
  }catch(e){done({title:"网络安全与代理延迟",content:"检测失败："+clean(e,150),style:"error"});}
})($httpClient,$httpAPI,typeof $network==='undefined'?{}:$network,typeof $utils==='undefined'?{}:$utils,typeof $surge==='undefined'?{}:$surge,$done,setTimeout);
