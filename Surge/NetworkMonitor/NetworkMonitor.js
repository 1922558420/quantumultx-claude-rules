// NetworkMonitor v2.3.0 — Surge iOS 6 / Mac 6.12+
// Read-only diagnostics. No MITM, no credentials, no rule or policy changes.
(async function panel(http,api,network,utils,surge,done,delayTimer){
  const sleep=ms=>new Promise(r=>delayTimer(r,ms));
  const call=(path,args={})=>new Promise(resolve=>{
    let ended=false; const finish=v=>{if(!ended){ended=true;resolve(v||{});}};
    delayTimer(()=>finish({}),3500);
    try{
      const query=Object.keys(args).map(k=>encodeURIComponent(k)+"="+encodeURIComponent(args[k])).join("&");
      api("GET",path+(query?(path.includes("?")?"&":"?")+query:""),{},finish);
    }catch(e){finish({});}
  });
  const req=(url,policy,method="get",timeout=5)=>new Promise(resolve=>{
    const start=Date.now(); let ended=false;
    const finish=(error,response,data)=>{if(!ended){ended=true;resolve({ok:!error&&!!response,status:response&&response.status,body:typeof data==="string"?data:"",ms:Date.now()-start});}};
    delayTimer(()=>finish("timeout"),(timeout+1)*1000);
    try{http[method]({url,policy,timeout,"auto-cookie":false,"auto-redirect":false,headers:{"Accept":"application/json","Cache-Control":"no-cache"}},finish);}catch(e){finish(String(e));}
  });
  const json=r=>{try{return JSON.parse(r.body);}catch(e){return {};}};
  const clean=(v,n=85)=>String(v==null?"":v).replace(/[\r\n\t]/g," ").slice(0,n);
  const lookup=(method,ip)=>{try{return clean(utils[method](ip));}catch(e){return "";}};
  const ipFrom=r=>{const ip=String(r.body||'').trim();return r.ok&&r.status===200&&/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]+$/i.test(ip)?ip:"";};
  const testURL="https://www.gstatic.com/generate_204";
  const base="https://dnsleak.dev";
  async function dnsProbe(policy){
    const startResponse=await req(base+"/api/new",policy);
    const start=json(startResponse);
    const id=start.testId;
    const hosts=Array.isArray(start.hostnames)?start.hostnames.filter(h=>typeof h==="string"&&/^[a-z0-9-]+\.t\.dnsleak\.dev$/i.test(h)).slice(0,24):[];
    if(typeof id!=="string"||!/^[a-z0-9-]+$/i.test(id)||!hosts.length)return {label:"测试服务不可用（"+(startResponse.status?"HTTP "+startResponse.status:"连接失败")+"；"+(startResponse.status===200?"返回格式不符":"未建立测试")+"）"};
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
    // ECS must be explicitly reported by a test service; absence of a field is not "no leak".
    const ecsValues=[];
    for(const r of resolvers){
      for(const key of ["ecs","clientSubnet","client_subnet","ednsClientSubnet"]){
        const v=r[key];
        if(typeof v==="string" && /^[0-9a-f.:]+\/\d{1,3}$/i.test(v))ecsValues.push(v);
      }
    }
    const ecs=[...new Set(ecsValues)].slice(0,3);
    const status=report.verdict&&report.verdict.status;
    const resolverDetails=resolvers.map(r=>({ip:clean(r.ip||r.address,48),cc:clean(r.countryCode||"",3),anycast:r.anycast===true})).filter(r=>r.ip);
    const ecsChecked=resolvers.length>0&&resolvers.every(r=>Object.prototype.hasOwnProperty.call(r,"ecs"));
    return {label:count?`${count}/${hosts.length} 次 · ${status==="split"?"解析器分散":status==="no_leak"?"服务未发现分散":"结论不确定"}`:"未观测到解析器",providers:[...new Set(providers)].slice(0,3),ips:[...new Set(resolverIPs)].slice(0,3),split:status==="split",partial:count<hosts.length,ecs:ecs,ecsChecked,verdict:status,resolverDetails};
  }
  try{
    let [policies,rules,outbound,general,recent,active]=await Promise.all([call("/v1/policies",{include_external:true}),call("/v1/profiles/section",{name:"Rule"}),call("/v1/outbound"),call("/v1/profiles/section",{name:"General"}),call("/v1/requests/recent"),call("/v1/requests/active")]);
    // Older builds or internal section APIs may fail; fall back to the sanitized current profile.
    if(typeof rules.content!=="string"||typeof general.content!=="string"){
      const p=await call("/v1/profiles/current",{sensitive:0});
      const raw=typeof p.profile==="string"?p.profile:typeof p.originalProfile==="string"?p.originalProfile:"";
      const section=name=>{const lines=raw.split(/\r?\n/);const index=lines.findIndex(x=>x.trim().toLowerCase()==="["+name.toLowerCase()+"]");if(index<0)return null;const tail=lines.slice(index+1);const next=tail.findIndex(x=>/^\s*\[.+\]\s*$/.test(x));return {content:tail.slice(0,next<0?tail.length:next).join("\n")};};
      if(typeof rules.content!=="string")rules=section("Rule")||rules;
      if(typeof general.content!=="string")general=section("General")||general;
    }
    const local=(Array.isArray(policies.proxies)?policies.proxies:[]).filter(n=>typeof n==="string"&&!/^(DIRECT|REJECT(?:-DROP|-TINYGIF)?|COMPATIBILITY|HYBRID)$/i.test(n)).map(n=>({name:n,id:n}));
    const external=(Array.isArray(policies["external-policies"])?policies["external-policies"]:[]).filter(n=>n&&typeof n.identifier==="string").map(n=>({name:clean(n.name||n.identifier),id:n.identifier}));
    const nodes=[...local,...external].filter((n,i,a)=>a.findIndex(x=>x.id===n.id)===i);
    // Resolve the currently selected leaf of the PROXY group. Never guess the first node.
    let decisions={};try{decisions=surge.selectGroupDetails().decisions||{};}catch(e){}
    const groupNames=Array.isArray(policies["policy-groups"])?policies["policy-groups"]:[];
    const group=[...Object.keys(decisions),...groupNames].find(n=>typeof n==="string"&&n.toUpperCase()==="PROXY")||null;
    let selected=null,leaf=null,path=null;
    let pathLabel=group||"PROXY 策略组未读取";
    const visited=new Set();
    let cursor=group;
    while(cursor&&!visited.has(cursor)&&visited.size<8){
      visited.add(cursor);
      let choice=typeof decisions[cursor]==="string"?decisions[cursor]:null;
      if(!choice){
        const r=await call("/v1/policy_groups/select",{group_name:cursor});
        choice=typeof r.policy==="string"?r.policy:null;
      }
      if(!choice)break;
      if(!selected)selected=choice;
      leaf=choice;
      if(/^(DIRECT|REJECT(?:-DROP|-TINYGIF)?|COMPATIBILITY|HYBRID)$/i.test(choice))break;
      if(nodes.some(n=>n.id===choice)){path=choice;break;}
      cursor=choice;
    }
    const current=nodes.find(n=>n.id===path);
    const eligible=current?[current]:[];
    const results=await Promise.all([
      path?req("https://api4.ipify.org/",path):Promise.resolve({}),
      path?req("https://api6.ipify.org/",path):Promise.resolve({}),
      path?dnsProbe(path):Promise.resolve({label:"未测试（无可用代理策略）"}),
      Promise.all(eligible.map(async n=>{const r=await req(testURL,n.id,"head",5);return {name:n.name,id:n.id,ok:r.ok&&r.status===204,ms:r.ms,status:r.status};})),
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
    const config={};const generalText=typeof general.content==="string"?general.content:"";
    for(const line of generalText.split(/\r?\n/)){const m=line.match(/^\s*([a-z0-9-]+)\s*=\s*([^#;]*?)\s*$/i);if(m)config[m[1].toLowerCase()]=m[2].trim();}
    const setting=(key,def)=>generalText?(config[key]||def||"未配置"):"未读取";
    const encrypted=config["encrypted-dns-server"]||config["doh-server"]||"";
    const encTypes=[...new Set(encrypted.split(",").map(x=>x.trim().split("://")[0].toLowerCase()).filter(x=>["https","h3","quic","tls","tcp"].includes(x)))];
    const encLabel=generalText?(encTypes.length?encTypes.map(x=>({https:"DoH",h3:"DoH3",quic:"DoQ",tls:"DoT",tcp:"TCP(未加密)"}[x])).join("/"):"未发现加密 DNS 配置"):"未读取";
    const follow=setting("encrypted-dns-follow-outbound-mode",config["doh-follow-outbound-mode"]||"false");
    const cert=setting("encrypted-dns-skip-cert-verification",config["doh-skip-cert-verification"]||"false");
    const hijack=setting("hijack-dns");
    const quic=setting("block-quic","per-policy");
    const quicRule=/^\s*PROTOCOL\s*,\s*QUIC\s*,\s*REJECT(?:-DROP|-TINYGIF)?(?:\s*(?:,|#|$))/im.test(ruleText);
    const udp443Rule=/^\s*AND\s*,\s*\(.*\(\s*PROTOCOL\s*,\s*UDP\s*\).*\(\s*DEST-PORT\s*,\s*443\s*\).*\)\s*,\s*REJECT/im.test(ruleText)||/^\s*AND\s*,\s*\(.*\(\s*DEST-PORT\s*,\s*443\s*\).*\(\s*PROTOCOL\s*,\s*UDP\s*\).*\)\s*,\s*REJECT/im.test(ruleText);
    const ip6Rule=/^\s*IP-CIDR6\s*,\s*2000::\/3\s*,\s*REJECT(?:-DROP|-TINYGIF)?(?:\s*(?:,|#|$))/im.test(ruleText);
    let tz="未知",locale="未知";
    try{const opts=Intl.DateTimeFormat().resolvedOptions();tz=opts.timeZone||"未知";locale=opts.locale||"未知";}catch(e){}
    const offset=-new Date().getTimezoneOffset();const offsetText="UTC"+(offset>=0?"+":"-")+String(Math.floor(Math.abs(offset)/60)).padStart(2,"0")+":"+String(Math.abs(offset)%60).padStart(2,"0");
    const cell=network["cellular-data"]||{}, wifi=network.wifi||{};
    const carrier=clean(cell.carrier||"",45), radio=clean(cell.radio||"",25);
    const iface=clean((network.v4||{}).primaryInterface||(network.v6||{}).primaryInterface||"未知",24);
    const access=wifi.ssid||wifi.bssid?"Wi-Fi":carrier||radio?"蜂窝":"未知";
    // Never display or transmit SSID/BSSID, local addresses, precise location, or credentials.
    const cc=x=>{const v=String(x||"").toUpperCase();return /^[A-Z]{2}$/.test(v)&&!["XX","ZZ","EU","AP","A1","A2"].includes(v)?v:"";};
    const flag=x=>{const c=cc(x);return c?String.fromCodePoint(...Array.from(c,ch=>127397+ch.charCodeAt(0)))+" "+c:"地区未知";};
    const tzMap={"Asia/Singapore":"SG","Asia/Shanghai":"CN","Asia/Chongqing":"CN","Asia/Hong_Kong":"HK","Asia/Taipei":"TW","Asia/Tokyo":"JP","Asia/Seoul":"KR","Europe/London":"GB","Europe/Paris":"FR","Europe/Berlin":"DE","Europe/Istanbul":"TR","America/New_York":"US","America/Los_Angeles":"US","America/Chicago":"US","America/Toronto":"CA","Australia/Sydney":"AU","Asia/Bangkok":"TH","Asia/Kuala_Lumpur":"MY","Asia/Jakarta":"ID","Asia/Manila":"PH","Asia/Dubai":"AE","Asia/Kolkata":"IN"};
    const langCC=cc((locale.match(/(?:-|_)([A-Z]{2})(?:-|_|$)/)||[])[1]);
    const nodeCC=name=>{const m=String(name||"").match(/[\u{1F1E6}-\u{1F1FF}]{2}/u);if(m)return cc(Array.from(m[0],c=>String.fromCharCode(c.codePointAt(0)-127397)).join(""));return "";};
    const expected=nodeCC(leaf||pathLabel);
    const ipRegion=ip=>cc(lookup("geoip",ip));
    const privateIP=ip=>/^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|::1$)/i.test(ip);
    const systemIPs=Array.isArray(network.dns)?network.dns.map(x=>clean(x,48)).filter(Boolean).slice(0,3):[];
    const details=(dns.resolverDetails||[]).slice(0,3).map(r=>({...r,cc:cc(r.cc)||ipRegion(r.ip)}));
    const dnsRegions=[...new Set(details.map(r=>r.cc).filter(Boolean))];
    const geoMatches=Boolean(cc(region)&&(!expected||cc(region)===expected));
    const dnsOK=dns.verdict==="no_leak"&&!dns.partial&&details.length>0;
    const dnsRegionOK=dnsOK&&details.every(r=>!r.anycast&&r.cc&&r.cc===cc(region));
    const ecsOK=dnsOK&&dns.ecsChecked&&!(dns.ecs||[]).length;
    const reqList=x=>Array.isArray(x)?x:Array.isArray(x.requests)?x.requests:null;
    const recentRows=reqList(recent),activeRows=reqList(active);
    const records=[...(recentRows||[]),...(activeRows||[])].filter((r,i,a)=>r&&typeof r==="object"&&(r.id==null||a.findIndex(x=>x&&x.id===r.id)===i));
    const hostOf=r=>{const raw=String(r.host||r.hostname||r.URL||r.url||"");const m=raw.match(/^(?:[a-z]+:\/\/)?([^\/:?#\s]+)(?::\d+)?(?:[\/?#]|$)/i);return m?m[1].toLowerCase().replace(/\.$/,""):"";};
    const isClaude=r=>/(^|\.)(claude\.ai|claude\.com|anthropic\.com|claudeusercontent\.com)$/.test(hostOf(r));
    const disposition=r=>{
      const val=r.finalPolicy||r.final_policy||r.policyName||r.policy;
      if(typeof val!=="string")return "unknown";
      let p=val;const seen=new Set();
      // Only label explicitly recorded DIRECT as direct. Do not infer historical decisions from current group selection.
      if(/^DIRECT$/i.test(p))return "direct";
      if(/^REJECT/i.test(p))return "reject";
      if(nodes.some(n=>n.id===p||n.name===p))return "proxy";
      return "unknown";
    };
    const claudeRows=records.filter(isClaude), directCount=claudeRows.filter(r=>disposition(r)==="direct").length, proxied=claudeRows.filter(r=>disposition(r)==="proxy").length, unknown=claudeRows.filter(r=>disposition(r)==="unknown").length;
    const logsLabel=!(recentRows||activeRows)?"记录接口未读取":!claudeRows.length?"无近期样本":claudeRows.length+" 条 · 直连 "+directCount+" · 代理 "+proxied+" · 未知 "+unknown;
    const lines=["🟢 通过本项检查 / 🔴 风险或未知"];
    const add=(ok,label,value)=>lines.push((ok?"🟢 ":"🔴 ")+label+"： "+value);
    const head=label=>lines.push("","── "+label+" ──");
    head("出口与设备");
    add(Boolean(path)&&["rule","proxy"].includes(outbound.mode),"代理模式",mode+" / "+clean(pathLabel||"无代理")+(selected?" → "+clean(leaf||selected):""));
    add(Boolean(ipv4)&&geoMatches,"IPv4",ipv4?ipv4+" · "+flag(ipRegion(ipv4)):"未取得");
    add(Boolean(ipv6)&&Boolean(ipRegion(ipv6))&&(!expected||ipRegion(ipv6)===expected),"IPv6",ipv6?ipv6+" · "+flag(ipRegion(ipv6)):"未取得（不代表禁用）");
    add(geoMatches,"出口地区",flag(region)+(expected&&cc(region)!==expected?" · 与节点标记不符":"")+(asn?" · AS"+asn.replace(/^AS/i,""):"")+(org?" · "+org:""));
    add(Boolean(tzMap[tz]&&tzMap[tz]===cc(region)),"时区",tz+" ("+offsetText+") · "+flag(tzMap[tz]));
    add(Boolean(langCC&&langCC===cc(region)),"脚本语言",locale+" · "+flag(langCC)+"（语言地区非定位）");
    add(access!=="未知","网络",access+" / "+iface+"（地区不适用）");
    add(false,"蜂窝", (carrier||"未读取运营商")+(radio?" · "+radio:"")+" · 归属地区未确认");
    head("DNS");
    if(!systemIPs.length)add(false,"系统 DNS","未读取");
    for(const ip of systemIPs){const r=ipRegion(ip);add(Boolean(r&&r===cc(region)),"系统 DNS",ip+" · "+(privateIP(ip)?"本地地址（地区未知）":flag(r))+"（仅系统配置）");}
    add(dnsOK,"实际 DNS",dns.label);
    if(dns.providers&&dns.providers.length)add(dnsOK,"解析器",dns.providers.join(" / "));
    for(const d of details)add(dnsOK&&Boolean(d.cc)&&!d.anycast&&d.cc===cc(region),"解析 IP",d.ip+" · "+flag(d.cc)+(d.anycast?"（Anycast 数据库归属）":""));
    add(dnsRegionOK,"解析器地区",dnsRegions.length?dnsRegions.map(flag).join(" / ")+(details.some(d=>d.anycast)?" · Anycast 位置不确定":""):"未知");
    if(dns.partial)add(false,"DNS 样本","不完整");
    add(ecsOK,"ECS",dns.ecs&&dns.ecs.length?dns.ecs.map(x=>x+" · "+flag(ipRegion(x.split("/")[0]))).join(" / "):ecsOK?"本次样本未报告网段":"未验证");
    add(encTypes.length>0&&encTypes.every(x=>x!=="tcp"),"加密 DNS",encLabel+"（配置）");
    add(follow.toLowerCase()==="true","DNS 随分流",follow);
    add(cert.toLowerCase()==="false","DNS 证书跳过校验",cert);
    add(hijack.includes("*:53"),"DNS 劫持",hijack.includes("*:53")?"含通配 53 端口":hijack==="未配置"||hijack==="未读取"?hijack:"部分地址（配置）");
    head("协议与分流");
    add(quic==="all"||quic==="all-proxy"||quicRule,"QUIC",quic+(quicRule?" · 含拒绝规则":""));
    add(udp443Rule,"UDP 443",udp443Rule?"含拒绝规则":"未确认拦截");
    const fallback=setting("udp-policy-not-supported-behaviour","REJECT");
    add(fallback.toUpperCase()==="REJECT","UDP 回退",fallback);
    const vif=setting("ipv6-vif","disabled");
    add(vif==="always"||vif==="auto","IPv6 VIF",vif+(ip6Rule?" · 含公网拒绝规则":"")+"（配置）");
    const icmp=setting("icmp-forwarding","true");
    add(icmp.toLowerCase()==="false","ICMP 转发",icmp);
    const allnet=setting("include-all-networks","未显式配置");
    add(allnet.toLowerCase()==="true","全网络接管",allnet);
    add(stun==="配置含拒绝规则","STUN",stun);
    add(false,"WebRTC","浏览器未实测（不能判定无泄漏）");
    add(Boolean(claude.ok&&claude.status>=200&&claude.status<400),"Claude",claude.ok?"HTTP "+claude.status+" · "+claude.ms+" ms · "+flag(region):"未取得响应");
    add(Boolean(claudeRows.length&&directCount===0&&unknown===0&&proxied===claudeRows.length),"Claude 分流",logsLabel+"（近期样本）");
    add(false,"GPS / 浏览器 / TLS 指纹","未实测");
    head("当前节点延迟 · HTTPS 204");
    if(!lat.length)add(false,"当前节点","无法确认所选代理，已跳过测速");
    for(const r of lat){const loc=r.id===path&&cc(region)?flag(region):nodeCC(r.name)?flag(nodeCC(r.name))+"（名称标记）":"地区未知";add(r.ok&&r.ms<=500&&loc!=="地区未知",clean(r.name,42), (r.ok?r.ms+" ms":r.status?"HTTP "+r.status:"超时/失败")+" · "+loc);}
    lines.push("","更新："+new Date().toLocaleTimeString("zh-CN",{hour12:false}));
    const result={title:"网络安全与代理延迟 V2.3",content:lines.join("\n"),style:lines.some(x=>x.startsWith("🔴 "))?"alert":"info"};
    try{$persistentStore.write(JSON.stringify({schema:1,updatedAt:Date.now(),content:result.content}),"NetworkMonitorWidgetSnapshot");}catch(e){}
    done(result);
  }catch(e){done({title:"网络安全与代理延迟",content:"检测失败："+clean(e,150),style:"error"});}
})($httpClient,$httpAPI,typeof $network==='undefined'?{}:$network,typeof $utils==='undefined'?{}:$utils,typeof $surge==='undefined'?{}:$surge,$done,setTimeout);
