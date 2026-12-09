// BLACK PEARL 서버 — 외부 패키지 없이 Node.js(18+)만으로 동작합니다.
const http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto");
const PORT=process.env.PORT||3000,DIR=process.env.DATA_DIR||path.join(__dirname,"data"),FILE=path.join(DIR,"data.json");
const ENVPW=process.env.ADMIN_PASSWORD||"";
fs.mkdirSync(DIR,{recursive:true});
const S={notices:["t","b"],history:["y","t","b"],works:["t","c","p","u","b"],portfolio:["n","f","u","b"],schedule:["t","d","tm","b"],board:["n","t","b"],meetings:["t","d","b","r"],support:["ty","n","e","b"]};
const PUB=["notices","history","works","portfolio","schedule","board","meetings"],SUBMIT=["works","portfolio","board","support"];
const id=()=>crypto.randomBytes(6).toString("hex");
let DB=null;try{DB=JSON.parse(fs.readFileSync(FILE,"utf8"))}catch(e){}
if(!DB){DB={secret:crypto.randomBytes(32).toString("hex"),admin:null,inbox:[]};PUB.forEach(k=>DB[k]=[]);seed();save()}
function save(){const t=FILE+".tmp";fs.writeFileSync(t,JSON.stringify(DB));fs.renameSync(t,FILE)}
function seed(){const n=Date.now();
[["2022.06.03","천상더빙팀 창단","더빙에 대한 꿈과 열정을 가진 사람들이 모여 천상더빙팀을 창단하였습니다. 함께 다양한 더빙 활동을 시작하며 첫 발걸음을 내디뎠습니다."],
["2022.06.03 이후","팀 해체 · 새로운 시작을 준비하며","팀원들의 개인 사정으로 천상더빙팀은 해체하게 되었습니다. 비록 팀은 해체되었지만 더빙에 대한 꿈과 열정은 계속 이어졌습니다."],
["2022.10.22","블랙펄 더빙팀 창단","새로운 출발을 위해 블랙펄 더빙팀을 창단하였습니다. 다시 모인 열정과 목소리로 팀을 꾸려 새로운 더빙 활동을 시작하였습니다."],
["현재","꾸준한 모집과 더빙 활동","현재까지 꾸준히 팀원을 모집하며 다양한 더빙 작업을 진행하고 있습니다. 애니메이션, 게임, 웹툰 등 다양한 작품을 목소리로 표현하며 새로운 작품과 추억을 만들어가고 있습니다."]]
.forEach((h,i)=>DB.history.push({id:id(),y:h[0],t:h[1],b:h[2],ts:n+i}))}
// ── 비밀번호 / 세션 ──
const hp=(pw,s)=>crypto.scryptSync(pw,s,64).toString("hex");
const sha=x=>crypto.createHash("sha256").update(x).digest();
const eq=(a,b)=>crypto.timingSafeEqual(sha(String(a)),sha(String(b)));
function setPw(pw){const s=crypto.randomBytes(16).toString("hex");DB.admin={s,h:hp(pw,s)};DB.secret=crypto.randomBytes(32).toString("hex");save()}
function okPw(pw){if(ENVPW)return eq(pw,ENVPW);return !!DB.admin&&eq(hp(pw,DB.admin.s),DB.admin.h)}
const sign=v=>crypto.createHmac("sha256",DB.secret).update(v).digest("hex");
const mk=()=>{const e=Date.now()+7*864e5;return e+"."+sign(""+e)};
function isAdmin(req){const m=/(?:^|;\s*)bp=([^;]+)/.exec(req.headers.cookie||"");if(!m)return false;const[e,g]=m[1].split(".");return !!e&&!!g&&+e>Date.now()&&eq(g,sign(e))}
const RL={};function hit(k,max,ms){const n=Date.now(),a=(RL[k]||[]).filter(t=>n-t<ms);a.push(n);RL[k]=a;return a.length<=max}
const fails={};
// ── 유틸 ──
const send=(res,c,o,h)=>{res.writeHead(c,Object.assign({"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"},h||{}));res.end(JSON.stringify(o))};
const fail=(res,c,m)=>send(res,c,{error:m});
const body=req=>new Promise((ok,no)=>{let s="";req.on("data",d=>{s+=d;if(s.length>20000){no(new Error("요청이 너무 큽니다."));req.destroy()}});req.on("end",()=>{try{ok(s?JSON.parse(s):{})}catch(e){no(new Error("잘못된 요청입니다."))}})});
const clean=(k,b)=>{const o={};S[k].forEach(f=>{o[f]=String(b[f]==null?"":b[f]).trim().slice(0,2000)});return o};
const cookie=(req,v,age)=>"bp="+v+"; HttpOnly; SameSite=Strict; Path=/; Max-Age="+age+(req.headers["x-forwarded-proto"]=="https"?"; Secure":"");
const html=fs.readFileSync(path.join(__dirname,"public","index.html"));
http.createServer(async(req,res)=>{try{
 const u=new URL(req.url,"http://x"),p=u.pathname,m=req.method,ip=(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"").split(",")[0].trim();
 res.setHeader("X-Content-Type-Options","nosniff");res.setHeader("X-Frame-Options","DENY");res.setHeader("Referrer-Policy","same-origin");
 if(!p.startsWith("/api/")){if(p=="/"||p=="/index.html"){res.writeHead(200,{"Content-Type":"text/html; charset=utf-8"});return res.end(html)}res.writeHead(404);return res.end("Not found")}
 const o=req.headers.origin;if(m!="GET"&&o&&new URL(o).host!=req.headers.host)return fail(res,403,"허용되지 않은 요청입니다.");
 const adm=isAdmin(req),r=p.split("/");
 if(m=="GET"&&p=="/api/me")return send(res,200,{admin:adm,setup:!ENVPW&&!DB.admin});
 if(m=="POST"&&p=="/api/setup"){if(ENVPW||DB.admin)return fail(res,403,"이미 비밀번호가 설정되어 있습니다.");const b=await body(req);
  if(String(b.password||"").length<8)return fail(res,400,"비밀번호는 8자 이상이어야 합니다.");setPw(String(b.password));return send(res,200,{ok:1},{"Set-Cookie":cookie(req,mk(),604800)})}
 if(m=="POST"&&p=="/api/login"){const f=(fails[ip]||[]).filter(t=>Date.now()-t<6e5);if(f.length>=5)return fail(res,429,"시도 횟수가 많습니다. 10분 뒤 다시 시도해 주세요.");
  const b=await body(req);if(!okPw(String(b.password||""))){f.push(Date.now());fails[ip]=f;return fail(res,401,"비밀번호가 올바르지 않습니다.")}
  fails[ip]=[];return send(res,200,{ok:1},{"Set-Cookie":cookie(req,mk(),604800)})}
 if(m=="POST"&&p=="/api/logout")return send(res,200,{ok:1},{"Set-Cookie":cookie(req,"",0)});
 if(m=="GET"&&r[2]=="c"&&PUB.includes(r[3])&&!r[4])return send(res,200,{items:DB[r[3]]});
 if(m=="POST"&&r[2]=="submit"&&SUBMIT.includes(r[3])){if(!hit("s"+ip,10,36e5))return fail(res,429,"접수가 너무 많습니다. 잠시 후 다시 시도해 주세요.");
  const b=await body(req),d=clean(r[3],b);if(!d[S[r[3]][0]]||(r[3]=="support"&&!d.n))return fail(res,400,"필수 항목을 입력해 주세요.");
  DB.inbox.push(Object.assign({id:id(),kind:r[3],st:"대기",ts:Date.now()},d));save();return send(res,200,{ok:1})}
 if(!adm)return fail(res,401,"관리자 로그인이 필요합니다.");
 if(m=="POST"&&p=="/api/password"){if(ENVPW)return fail(res,400,"서버 환경변수로 설정된 비밀번호는 여기서 바꿀 수 없습니다.");const b=await body(req);
  if(!okPw(String(b.old||"")))return fail(res,401,"현재 비밀번호가 올바르지 않습니다.");if(String(b.password||"").length<8)return fail(res,400,"새 비밀번호는 8자 이상이어야 합니다.");
  setPw(String(b.password));return send(res,200,{ok:1},{"Set-Cookie":cookie(req,"",0)})}
 if(m=="GET"&&p=="/api/inbox")return send(res,200,{items:DB.inbox});
 if(r[2]=="inbox"&&r[3]){const i=DB.inbox.findIndex(x=>x.id==r[3]);if(i<0)return fail(res,404,"항목을 찾을 수 없습니다.");
  if(m=="DELETE"){DB.inbox.splice(i,1);save();return send(res,200,{ok:1})}
  if(m=="POST"&&r[4]=="approve"){const x=DB.inbox[i];if(PUB.includes(x.kind)){const d=clean(x.kind,x);DB[x.kind].push(Object.assign({id:id(),ts:x.ts},d));DB.inbox.splice(i,1)}else x.st="처리완료";save();return send(res,200,{ok:1})}}
 if(r[2]=="c"&&PUB.includes(r[3])){const L=DB[r[3]];
  if(m=="POST"&&!r[4]){const d=clean(r[3],await body(req));if(!d[S[r[3]][0]])return fail(res,400,"필수 항목을 입력해 주세요.");L.push(Object.assign({id:id(),ts:Date.now()},d));save();return send(res,200,{ok:1})}
  const i=L.findIndex(x=>x.id==r[4]);if(i<0)return fail(res,404,"항목을 찾을 수 없습니다.");
  if(m=="PUT"){const d=clean(r[3],await body(req));if(!d[S[r[3]][0]])return fail(res,400,"필수 항목을 입력해 주세요.");L[i]=Object.assign({id:L[i].id,ts:L[i].ts},d);save();return send(res,200,{ok:1})}
  if(m=="DELETE"){L.splice(i,1);save();return send(res,200,{ok:1})}}
 fail(res,404,"없는 주소입니다.")
}catch(e){try{fail(res,400,e.message||"오류가 발생했습니다.")}catch(x){}}}).listen(PORT,()=>console.log("BLACK PEARL 서버 실행 중: http://localhost:"+PORT));
