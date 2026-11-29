// NetworkMonitor v2.0.0 — Surge iOS 6 / Mac 6.12+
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
  const ipFrom=r=>{const ip=String(r.body||'').trim();return r.ok&&r.status===200&&/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]+$/i.test(ip)?ip:"";};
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
    return {label:count?`${count}/${hosts.length} 次 · ${status==="split"?"解析器分散":status==="no_leak"?"服务未发现分散":"结论不确定"}`:"未观测到解析器",providers:[...new Set(providers)].slice(0,3),ips:[...new Set(resolverIPs)].slice(0,3),split:status==="split",partial:count<hosts.length,ecs:ecs};
  }
  try{
    const [policies,rules,outbound,general,recent,active]=await Promise.all([call("/v1/policies",{include_external:true}),call("/v1/profiles/section",{name:"Rule"}),call("/v1/outbound"),call("/v1/profiles/section",{name:"General"}),call("/v1/requests/recent"),call("/v1/requests/active")]);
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
    // Only use a concrete, known proxy. Unknown group chains may include DIRECT.
    if(group && leaf && nodes.some(n=>n.id===leaf)){path=leaf;pathLabel=group;}
    else if(group && leaf && /^(DIRECT|REJECT.*)$/i.test(leaf)){path=null;}
    else if(group){path=nodes[0]&&nodes[0].id;pathLabel=nodes[0]&&nodes[0].name;selected=null;leaf=null;}
    const eligible=nodes.slice(0,8);
    const results=await Promise.all([
      path?req("https://api4.ipify.org/",path):Promise.resolve({}),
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
    const dnsRegions=[...new Set((dns.ips||[]).map(ip=>lookup("geoip",ip)).filter(Boolean))];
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
    const lines=[
      `模式：${mode} ｜ 探测：${clean(pathLabel||"未找到代理")}${selected?" → "+clean(leaf||selected):""}`,
      `IPv4：${ipv4||"未取得"}`,
      `IPv6：${ipv6||"未取得（不代表已禁用）"}`,
      "── 出口与设备环境 ──",
      `地区：${region||"未知"}${asn?" · AS"+asn.replace(/^AS/i,""):""}${org?" · "+org:""}`,
      `IPv6 地区：${ipv6?lookup("geoip",ipv6)||"未知":"未取得"}`,
      `时区：${tz} (${offsetText})`,
      `脚本区域语言：${locale}（非浏览器语言）`,
      `网络：${access} / ${iface}`,
      `蜂窝：${carrier||"未读取"}${radio?" · "+radio:""}`,
      "── DNS 实测与配置 ──",
      `系统 DNS：${configured||"未读取"}`,
      `实际 DNS（探测路径）：${dns.label}`,
      ...(dns.providers&&dns.providers.length?["解析器："+dns.providers.join(" / ")]:[]),
      ...(dns.ips&&dns.ips.length?["解析IP："+dns.ips.join(" / ")]:[]),
      ...(dns.partial?["DNS 样本不完整，不可判定无泄漏"]:[]),
      `解析器地区：${dnsRegions.join(" / ")||"未知"}`,
      `ECS：${dns.ecs&&dns.ecs.length?"检测到 "+dns.ecs.join(" / "):"未验证（不能判定无暴露）"}`,
      `加密 DNS：${encLabel} ｜ 随分流：${follow}`,
      `DNS 证书跳过校验：${cert}`,
      `DNS 劫持：${hijack==="*:53"?"全部 53 端口（配置）":hijack.includes("*:53")?"含通配 53 端口":hijack==="未配置"||hijack==="未读取"?hijack:"部分地址（配置）"}`,
      "── 协议与分流检查 ──",
      `QUIC：${quic}${quicRule?" · 含拒绝规则":""}`,
      `UDP 443：${udp443Rule?"含拒绝规则":"未确认拦截"} ｜ 回退：${setting("udp-policy-not-supported-behaviour","REJECT")}`,
      `IPv6 VIF：${setting("ipv6-vif","disabled")}${ip6Rule?" · 含公网拒绝规则":""}`,
      `ICMP 转发：${setting("icmp-forwarding","true")}`,
      `全网络接管：${setting("include-all-networks","未显式配置")}`,
      `WebRTC：未实测 ｜ STUN：${stun}`,
       `Claude：${claude.ok?"HTTP "+claude.status+" · "+claude.ms+" ms":"未取得响应"}`,
      `Claude 近期分流：${logsLabel}`,
      "GPS/浏览器指纹/TLS 指纹：未实测",
      "代理延迟（HTTPS HEAD · 204）：",
      ...(lat.length?lat.map(r=>`${clean(r.name,42)}：${r.ok?r.ms+" ms":r.status?"HTTP "+r.status:"超时/失败"}`):["没有读取到节点"]),
      ...(nodes.length>eligible.length?[`仅测前 ${eligible.length}/${nodes.length} 个节点`]:[]),
      "更新："+new Date().toLocaleTimeString("zh-CN",{hour12:false})
    ];
    const warning=!geo||dns.split||dns.partial||!path||!lat.length||lat.some(r=>!r.ok)||directCount>0||outbound.mode==="direct"||cert.toLowerCase()==="true"||setting("udp-policy-not-supported-behaviour","REJECT").toUpperCase()==="DIRECT"||Boolean(dns.ecs&&dns.ecs.length);
    done({title:"网络安全与代理延迟 V2",content:lines.join("\n"),style:warning?"alert":"info"});
  }catch(e){done({title:"网络安全与代理延迟",content:"检测失败："+clean(e,150),style:"error"});}
})($httpClient,$httpAPI,typeof $network==='undefined'?{}:$network,typeof $utils==='undefined'?{}:$utils,typeof $surge==='undefined'?{}:$surge,$done,setTimeout);
