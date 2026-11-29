// Scriptable — Surge Network Monitor Widget v1.0
// No remote executable downloads. API key stays in Keychain.
await (async function widgetMain(){
  const KEY="network-monitor.local-api-key.v1", CACHE="network-monitor.widget-cache.v1";
  const URL="http://127.0.0.1:6171";
  const widget=new ListWidget();
  widget.backgroundColor=new Color("#111827");widget.setPadding(12,12,10,12);
  widget.refreshAfterDate=new Date(Date.now()+15*60*1000);
  const color={green:new Color("#4ADE80"),red:new Color("#FB7185"),muted:new Color("#9CA3AF"),white:new Color("#F3F4F6")};
  function text(parent,value,size,c,bold=false){const t=parent.addText(String(value));t.font=bold?Font.boldSystemFont(size):Font.systemFont(size);t.textColor=c;t.lineLimit=1;t.minimumScaleFactor=.65;return t;}
  async function api(key,path,body,timeout=8){
    const r=new Request(URL+path);r.method=body?"POST":"GET";r.headers={"X-Key":key,"Accept":"application/json","Content-Type":"application/json"};
    r.timeoutInterval=timeout;r.onRedirect=()=>null;
    if(body)r.body=JSON.stringify(body);
    const raw=await r.loadString();
    if(r.response.statusCode!==200)throw Error("本机 API HTTP "+r.response.statusCode);
    return JSON.parse(raw);
  }
  function valid(x){return x&&x.schema===1&&typeof x.content==="string"&&x.content.length<16000&&Number.isFinite(x.updatedAt)&&x.updatedAt>0&&x.updatedAt<=Date.now()+60000;}
  // Accept both structured script results and console output; exact response envelope varies.
  function extract(x,depth=0){
    if(depth>10||x==null)return null;
    if(valid(x))return x;
    if(typeof x==="string"){
      const m=x.match(/NM_WIDGET_V1:([A-Za-z0-9_.!~*'()%\-]+)/);
      if(m){try{const d=JSON.parse(decodeURIComponent(m[1]));if(valid(d))return d;}catch(e){}}
      try{const d=JSON.parse(x);return extract(d,depth+1);}catch(e){return null;}
    }
    if(typeof x==="object"){for(const v of Object.values(x)){const d=extract(v,depth+1);if(d)return d;}}
    return null;
  }
  async function setup(){
    const a=new Alert();a.title="Surge 本机 API";a.message="输入配置中 http-api 的密码（@ 前面部分）。仅保存到本机 Keychain。";a.addSecureTextField("API 密码","");a.addAction("保存");a.addCancelAction("取消");
    if(await a.presentAlert()===0){const k=a.textFieldValue(0).trim();if(k)Keychain.set(KEY,k);}
  }
  const inApp=config.runsInApp&&!config.runsInWidget;
  if(inApp){
    if(!Keychain.contains(KEY))await setup();
    else{const a=new Alert();a.title="网络监控";a.addAction("预览小组件");a.addAction("修改 API 密码");a.addAction("主动刷新 Surge（需定时模块）");a.addCancelAction("取消");const i=await a.presentSheet();if(i===1)await setup();else if(i===2){try{await api(Keychain.get(KEY),"/v1/scripting/cron/evaluate",{script_name:"NetworkMonitorWidgetRefresh"},45);}catch(e){const b=new Alert();b.title="主动刷新失败";b.message="请确认定时模块已经启用，或在 Surge 原面板手动刷新。";b.addAction("确定");await b.presentAlert();}}else if(i<0){Script.complete();return;}}
  }
  let snapshot=null,error="";
  try{
    if(!Keychain.contains(KEY))throw Error("请先在 Scriptable 内运行并输入密码");
    const key=Keychain.get(KEY);
    const reader='var raw=$persistentStore.read("NetworkMonitorWidgetSnapshot");var data=raw?JSON.parse(raw):null;console.log("NM_WIDGET_V1:"+encodeURIComponent(JSON.stringify(data)));$done({snapshot:data});';
    const response=await api(key,"/v1/scripting/evaluate",{script_text:reader,mock_type:"cron",timeout:5});
    snapshot=extract(response);
    if(!snapshot)throw Error("无可读缓存：请刷新 Surge V2.2 面板");
    Keychain.set(CACHE,JSON.stringify(snapshot));
  }catch(e){error=String(e.message||e).slice(0,120);try{const saved=Keychain.contains(CACHE)?JSON.parse(Keychain.get(CACHE)):null;if(valid(saved))snapshot=saved;}catch(e){}}
  const family=config.widgetFamily||"large";
  const mode=String(args.widgetParameter||"overview").toLowerCase();
  const age=snapshot?Math.max(0,Math.floor((Date.now()-snapshot.updatedAt)/60000)):null;
  const stale=!!error||age===null||age>30;
  const parsed=snapshot?snapshot.content.split("\n").map(l=>{const m=l.match(/^(🟢|🔴)\s+([^：]+)：\s*(.*)$/u);return m?{ok:m[1]==="🟢",label:m[2],value:m[3]}:null;}).filter(Boolean):[];
  const find=(name)=>parsed.find(x=>x.label===name);
  const nodes=parsed.filter(x=>/\b\d+\s*ms\b/.test(x.value)&&!["Claude"].includes(x.label)&&!["代理模式"].includes(x.label));
  const overview=["出口地区","IPv4","IPv6","实际 DNS","解析器地区","时区","脚本语言","WebRTC","Claude","Claude 分流"];
  const dns=["实际 DNS","解析器","解析 IP","解析器地区","系统 DNS","ECS","加密 DNS","DNS 随分流","DNS 证书跳过校验","DNS 劫持"];
  const protocol=["STUN","WebRTC","QUIC","UDP 443","UDP 回退","IPv6 VIF","ICMP 转发","全网络接管","Claude","Claude 分流"];
  let selected;
  if(mode==="dns")selected=parsed.filter(x=>dns.includes(x.label));
  else if(mode==="protocol")selected=protocol.map(find).filter(Boolean);
  else if(mode==="nodes")selected=nodes;
  else selected=[...overview.map(find).filter(Boolean),...nodes];
  const short=family==="small",med=family==="medium";
  if(short&&mode==="overview")selected=[find("出口地区"),find("实际 DNS"),find("Claude"),...nodes.slice(0,1)].filter(Boolean);
  if(med&&mode==="overview")selected=[find("IPv4"),find("解析器地区"),find("WebRTC"),find("Claude 分流"),...nodes.slice(0,2)].filter(Boolean);
  const limit=short?4:med?6:13;
  const header=widget.addStack();header.centerAlignContent();text(header,short?"Surge":"Surge 网络监控",short?14:15,color.white,true);header.addSpacer();text(header,stale?"旧/未知":(parsed.some(x=>!x.ok)?"需检查":"通过"),10,stale||parsed.some(x=>!x.ok)?color.red:color.green,true);
  widget.addSpacer(5);
  if(!snapshot){
    const t=widget.addText(error||"尚无检测结果");t.font=Font.systemFont(12);t.textColor=color.red;t.lineLimit=4;
    widget.addSpacer();
    text(widget,"先在 Surge 刷新面板",10,color.muted);
  }else{
    for(const row of selected.slice(0,limit)){
      const line=widget.addStack();line.centerAlignContent();line.spacing=4;
      text(line,short?row.label.slice(0,7):row.label,short?10:11,color.muted,true);
      line.addSpacer(3);text(line,row.value,short?10:11,stale?color.muted:row.ok?color.green:color.red,true);
      widget.addSpacer(short?3:4);
    }
    widget.addSpacer();
    const d=new Date(snapshot.updatedAt);
    text(widget,(stale?"旧数据 · ":"更新 · ")+d.toLocaleTimeString("zh-CN",{hour:"2-digit",minute:"2-digit"})+" · "+age+" 分钟前",9,stale?color.red:color.muted);
    if(error&&!short)text(widget,error,9,color.red);
  }
  // Tapping the widget runs this local script; no credential is embedded in the URL.
  widget.url="scriptable:///run?scriptName="+encodeURIComponent(Script.name());
  Script.setWidget(widget);
  if(inApp){await widget.presentLarge();}
  Script.complete();
})();
