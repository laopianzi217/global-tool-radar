const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

const COOKIE_NAME = "gtr_session";
const SESSION_DURATION = 8 * 60 * 60;
const NEED_STATUSES = ["new", "reviewing", "validated", "published", "rejected"];

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}
function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64UrlDecode(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
async function getSigningKey(secret) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function createSession(secret) {
  const payload = { exp: Math.floor(Date.now() / 1000) + SESSION_DURATION };
  const data = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await getSigningKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return data + "." + base64UrlEncode(new Uint8Array(signature));
}
async function verifySession(request, secret) {
  if (!secret) return false;
  try {
    const header = request.headers.get("Cookie") || "";
    const item = header.split(";").map(v => v.trim()).find(v => v.startsWith(COOKIE_NAME + "="));
    if (!item) return false;
    const parts = item.slice(COOKIE_NAME.length + 1).split(".");
    if (parts.length !== 2) return false;
    const key = await getSigningKey(secret);
    if (!await crypto.subtle.verify("HMAC", key, base64UrlDecode(parts[1]), new TextEncoder().encode(parts[0]))) return false;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0])));
    return Number.isInteger(payload.exp) && payload.exp > Math.floor(Date.now() / 1000);
  } catch { return false; }
}
function isSameOrigin(request) {
  return request.headers.get("Origin") === new URL(request.url).origin;
}
async function requireAdmin(request, env) {
  return verifySession(request, env.AUTH_SECRET || "");
}


const FEEDBACK_WINDOW_MS = 24 * 60 * 60 * 1000;
const FEEDBACK_ENUMS = {
  experienced: ["yes", "no", "not_sure"],
  frequency: ["daily", "weekly", "monthly", "rarely"],
  impact: ["low", "medium", "high"],
  solution_interest: ["yes", "no", "not_sure"],
};
function feedbackJson(value) {
  return JSON.stringify({
    experienced: value.experienced,
    frequency: value.frequency,
    impact: value.impact,
    solution_interest: value.solution_interest,
    additional_comments: value.additional_comments || ""
  });
}
async function feedbackRespondentKey(visitorId, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const bytes = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(visitorId));
  return [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function verifyTurnstile(token, secret, remoteIp) {
  const form = new URLSearchParams({ secret, response: token });
  if (remoteIp) form.set("remoteip", remoteIp);
  const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form
  });
  if (!response.ok) return false;
  const result = await response.json();
  return result.success === true;
}

function classifyDemoItem(item) {
  const text = `${item.title || ""} ${item.content || ""}`.toLowerCase();

  if (/\b(email|inbox|email management|email reply|repetitive replies)\b/.test(text)) {
    return {
      title: "AI-assisted email management",
      description: "A rule-generated demo opportunity based on a sample item describing repetitive email management work.",
      category: "Productivity",
      problem: "Managing repetitive email messages and replies takes too much time.",
      target_audience: "Small business owners and knowledge workers",
      frequency_score: 70,
      demand_score: 75,
      urgency_score: 60,
    };
  }

  if (/\b(pdf|document|merge pdf|extract text|convert document)\b/.test(text)) {
    return {
      title: "Simplified PDF document processing",
      description: "A rule-generated demo opportunity based on a sample item describing PDF and document-processing difficulties.",
      category: "Document Tools",
      problem: "Common PDF tasks such as converting, merging, and extracting information can be cumbersome.",
      target_audience: "Students, office workers, and small businesses",
      frequency_score: 65,
      demand_score: 75,
      urgency_score: 65,
    };
  }

  if (/\b(task|tasks|synchroni[sz]e|cross[- ]platform|multiple apps|app integration)\b/.test(text)) {
    return {
      title: "Cross-platform task management",
      description: "A rule-generated demo opportunity based on a sample item describing task synchronization across applications.",
      category: "Productivity",
      problem: "Keeping tasks synchronized across multiple applications and platforms is difficult.",
      target_audience: "Remote teams and productivity-focused professionals",
      frequency_score: 65,
      demand_score: 70,
      urgency_score: 55,
    };
  }

  return null;
}


function classifyRealDemandItem(item) {
  const title = String(item.title || "").toLowerCase();
  const content = String(item.content || "").toLowerCase();
  let metadata = {};
  try { metadata = item.metadata ? JSON.parse(item.metadata) : {}; } catch {}
  const labels = Array.isArray(metadata.labels) ? metadata.labels.join(" ").toLowerCase() : "";
  const text = [title, content, labels].join(" ").slice(0, 5000);
  /** @type {Array<[string, RegExp]>} */
  const categories = [
    ["email_communication", /\b(email|inbox|imap|smtp|caldav|carddav|mailbox|sieve|managesieve|out-of-office|smime|tnef|mapi)\b/],
    ["document_tools", /\b(pdf|document|docx|ocr|scan|scanning|stirling)\b/],
    ["task_management", /\b(task|tasks|todo|to-do|kanban|pomodoro|habit|calendar event|recurring event|time blocking|vikunja|super productivity)\b/],
    ["automation_ai", /\b(workflow|automation|n8n|agent|mcp|llm|ai assistant)\b/],
    ["collaboration", /\b(team|multi.?user|family use|shared project|permissions|collaboration|login)\b/],
    ["developer_tools", /\b(api|oauth|database|postgres|vector store|developer|sdk|webhook)\b/]
  ];
  let category = "other";
  for (const entry of categories) {
    if (entry[1].test(text)) { category = entry[0]; break; }
  }
  const maintenance = /\b(dependabot|renovate|dependency dashboard|bump(?:ing)? dependencies|update (?:to|the) v?\d|version bump|lockfile|lint(?:ing)?|formatting|refactor(?:ing)?|code style|php module requirements|masterminds\/html5 is pinned)\b/i.test(title);
  const lowSignal = /\b(translation|translate|typo|documentation typo|chore|housekeeping|ci pipeline|github actions)\b/i.test(title);
  const featureSignal = /\b(support|add|ability|feature request|enhancement|implement|allow|option|would like|please add|can you add|possibility)\b/i.test(title);
  const problemSignal = /\b(fail(?:s|ed|ure)?|does not|doesn't|cannot|can't|unable|broken|missing|wrong|incorrect|not work|not working|not persist|ignore[sd]?|omit[sd]?|shift(?:s|ed)?|crash(?:es|ed)?|error|issue|keeps? on|unexpected|returns? only)\b/i.test(title);
  const technicalSignal = /\b(typeerror|deprecation|parse(?:r|ing)?|token(?:s|ization)?|header(?:s)?|attribute|destructur(?:e|ing)|stack trace|exception|php 9|postgres schema|(?:\w+_){1,}\w+)\b/i.test(title);
  let signalType = "low_relevance";
  let reason = "No clear end-user problem or feature-request signal was found in the title.";
  let confidence = 0.55;
  if (maintenance || lowSignal) {
    signalType = "technical_maintenance";
    reason = "Likely dependency, maintenance, documentation, or internal engineering work.";
    confidence = maintenance ? 0.9 : 0.78;
  } else if (technicalSignal && !/\b(user|customer|admin|settings|desktop|mobile|notification|login|calendar|task|pdf|email)\b/i.test(title)) {
    signalType = "technical_maintenance";
    reason = "Appears focused on an implementation-level parser, type, or protocol detail; validate user impact manually.";
    confidence = 0.76;
  } else if (featureSignal && problemSignal) {
    signalType = "user_problem";
    reason = "Combines a requested capability with a reported limitation or failure.";
    confidence = 0.88;
  } else if (problemSignal) {
    signalType = "user_problem";
    reason = "Reports a concrete failure, missing behavior, or incorrect result that may affect users.";
    confidence = 0.82;
  } else if (featureSignal) {
    signalType = "feature_request";
    reason = "Explicitly requests a capability, option, or enhancement.";
    confidence = 0.8;
  } else if (/\b(bug|regression|crash|broken)\b/i.test(title)) {
    signalType = "bug_report";
    reason = "Identifies a bug or regression; user impact needs manual review.";
    confidence = 0.7;
  }
  if (category === "other" && signalType !== "low_relevance" && signalType !== "technical_maintenance") confidence = Math.max(0.62, confidence - 0.08);
  const evidence = [];
  for (const term of ["support","add","ability","feature request","fails","does not","doesn't","unable","broken","missing","not working","not persist","error","bug","oauth","mcp"]) {
    if (title.includes(term)) evidence.push(term);
  }
  return { version:"v1", category, signal_type:signalType, confidence:Number(confidence.toFixed(2)), reason, evidence, screened_at:new Date().toISOString(), basis:"title_and_collected_metadata_only" };
}


function autoReviewTokens(value){return [...new Set(String(value||"").toLowerCase().replace(/https?:\/\/\S+/g," ").match(/[a-z0-9]{3,}/g)||[])].filter(x=>!["the","and","for","with","from","that","this","when","then","does","not","are","was","were","has","have","into","after","before","issue","please","would","could","should"].includes(x))}
function autoReviewSimilarity(a,b){const A=new Set(autoReviewTokens(a)),B=new Set(autoReviewTokens(b));if(!A.size||!B.size)return 0;let n=0;for(const x of A)if(B.has(x))n++;return n/(A.size+B.size-n)}

async function ensureProblemClusterNeedTable(env){await env.DB.prepare("CREATE TABLE IF NOT EXISTS problem_cluster_needs (cluster_id TEXT PRIMARY KEY, need_id INTEGER NOT NULL UNIQUE, member_ids TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run()}

async function runSimilarityReview(env,limit=200){
 const rows=await env.DB.prepare("SELECT r.id,r.title,r.item_url,r.metadata,s.name AS source_name FROM raw_items r LEFT JOIN sources s ON s.id=r.source_id WHERE (NOT json_valid(r.metadata) OR COALESCE(json_extract(r.metadata,'$.test_data'),0)<>1) ORDER BY r.id DESC LIMIT ?").bind(Math.max(20,Math.min(500,Number(limit)||200))).all();
 const items=(rows.results||[]).map(r=>{let metadata={};try{metadata=r.metadata?JSON.parse(r.metadata):{}}catch{}return {...r,metadata,category:String(metadata.screening?.category||"")}});
 let scanned=0,potentialDuplicateItems=0,pairs=0;
 const tokenCache=new Map(items.map(x=>[x.id,autoReviewTokens(x.title)]));
 const byId=new Map(items.map(x=>[x.id,x]));
 const adjacency=new Map(items.map(x=>[x.id,new Set()]));
 for(const item of items){
  const titleTokens=tokenCache.get(item.id)||[];const candidates=[];
  if(titleTokens.length>=3){
   for(const other of items){
    if(other.id===item.id)continue;
    if(item.category&&other.category&&item.category!=="other"&&other.category!=="other"&&item.category!==other.category)continue;
    const otherTokens=tokenCache.get(other.id)||[];
    const score=autoReviewSimilarity(item.title,other.title);
    const shared=titleTokens.filter(t=>otherTokens.includes(t)).length;
    if(score>=0.45&&shared>=3)candidates.push({id:other.id,title:String(other.title||"").slice(0,240),item_url:other.item_url||"",source_name:other.source_name||"Unknown",similarity:Number(score.toFixed(3)),shared_terms:shared});
   }
  }
  candidates.sort((a,b)=>b.similarity-a.similarity||a.id-b.id);
  const top=candidates.slice(0,3);
  item.metadata.similarity_review={version:"v1",status:top.length?"potential_duplicates":"no_match_found",checked_at:new Date().toISOString(),candidate_count:candidates.length,candidates:top,basis:"title_token_jaccard_same_or_unclassified_category",threshold:0.45};
  if(top.length)potentialDuplicateItems++;
  pairs+=top.length;
  for(const candidate of top){if(byId.has(candidate.id)){adjacency.get(item.id).add(candidate.id);adjacency.get(candidate.id).add(item.id)}}
 }
 const visited=new Set();const clusters=[];
 for(const item of items){
  if(visited.has(item.id)||!adjacency.get(item.id)?.size)continue;
  const stack=[item.id],members=[];visited.add(item.id);
  while(stack.length){const id=stack.pop();members.push(id);for(const next of adjacency.get(id)||[]){if(!visited.has(next)){visited.add(next);stack.push(next)}}}
  members.sort((a,b)=>a-b);if(members.length<2)continue;
  const clusterId="candidate-"+members.join("-");
  const memberDetails=members.map(id=>({id,title:String(byId.get(id)?.title||"").slice(0,240)}));
  const cluster={id:clusterId,status:"candidate",member_ids:members,members:memberDetails,generated_at:new Date().toISOString(),basis:"connected_components_of_title_similarity_candidates",human_confirmed:false};
  const priorCluster=members.map(id=>byId.get(id)?.metadata?.problem_cluster).find(p=>p&&p.id===clusterId&&Array.isArray(p.member_ids)&&p.member_ids.length===members.length&&p.member_ids.every((id,index)=>id===members[index]));
  if(priorCluster?.confirmation){cluster.confirmation=priorCluster.confirmation;cluster.human_confirmed=true;}
  if(priorCluster?.curation)cluster.curation=priorCluster.curation;
  clusters.push(cluster);for(const id of members)byId.get(id).metadata.problem_cluster=cluster;
 }
 for(const item of items){
  if(!adjacency.get(item.id)?.size)delete item.metadata.problem_cluster;
  await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(item.metadata),item.id).run();scanned++;
 }
 return {scanned,potential_duplicate_items:potentialDuplicateItems,matched_pairs:pairs,problem_clusters:clusters.length,clustered_items:clusters.reduce((n,c)=>n+c.member_ids.length,0),clusters:clusters.map(c=>({id:c.id,member_ids:c.member_ids})),limit:items.length,threshold:0.45,human_review_changed:false,raw_items_deleted:0};
}
async function runRuleBasedAutoReview(env, targetId=null){
 const baseQuery="SELECT r.id,r.title,r.content,r.item_url,r.metadata,r.review_status,s.name AS source_name,s.platform FROM raw_items r LEFT JOIN sources s ON s.id=r.source_id WHERE r.review_status='unreviewed' AND (NOT json_valid(r.metadata) OR COALESCE(json_extract(r.metadata,'$.test_data'),0)<>1) AND (NOT json_valid(r.metadata) OR json_extract(r.metadata,'$.auto_review.status') IS NULL OR json_extract(r.metadata,'$.auto_review.status') IN ('retry'))";
 const batch=targetId!==null?await env.DB.prepare(baseQuery+" AND r.id=? LIMIT 1").bind(targetId).all():await env.DB.prepare(baseQuery+" ORDER BY r.id DESC LIMIT 10").all();
 let processed=0,retry=0,unsupported=0;
 for(const item of batch.results||[]){
  let metadata={};try{metadata=item.metadata?JSON.parse(item.metadata):{}}catch{metadata={}}
  if(metadata.test_data===true||metadata.test_data===1)continue;
  const checkedAt=new Date().toISOString(),url=String(item.item_url||"");
  const match=url.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/issues\/(\d+)(?:[/?#].*)?$/i);
  if(String(item.platform||"").toLowerCase()!=="github"||!match){
   metadata.auto_review={version:"v1",status:"unsupported_source",checked_at:checkedAt,recommendation:"manual_review",confidence:0,reasons:["第一版仅支持可解析的 GitHub Issue URL；未对该来源作有效性判断。"],evidence:[]};
   await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(metadata),item.id).run();unsupported++;continue;
  }
  const owner=match[1],repo=match[2],number=match[3],headers={"Accept":"application/vnd.github+json","User-Agent":"GlobalToolRadar/1.0 (rule-based review)","X-GitHub-Api-Version":"2022-11-28",...(env.GITHUB_TOKEN?{Authorization:"Bearer "+env.GITHUB_TOKEN}:{})};
  try{
   const response=await fetch("https://api.github.com/repos/"+owner+"/"+repo+"/issues/"+number,{headers});
   if(!response.ok)throw new Error("GitHub API HTTP "+response.status+": "+(await response.text()).slice(0,500));
   const issue=await response.json();let comments=[];
   if(Number(issue.comments||0)>0){const cr=await fetch("https://api.github.com/repos/"+owner+"/"+repo+"/issues/"+number+"/comments?per_page=100",{headers});if(!cr.ok)throw new Error("GitHub comments API HTTP "+cr.status+": "+(await cr.text()).slice(0,400));const cj=await cr.json();if(Array.isArray(cj))comments=cj}
   const body=String(issue.body||"").slice(0,12000),commentText=comments.map(c=>String(c.body||"")).join("\n").slice(0,12000),combined=(String(item.title||"")+" "+body+" "+commentText).toLowerCase();
   const problem=/\b(bug|broken|fail|failure|does not|doesn't|cannot|can't|unable|incorrect|wrong|missing|not working|regression|crash|error|unexpected|issue)\b/.test(combined);
   const feature=/\b(feature request|please add|would like|support for|add an option|new feature|enhancement)\b/.test(combined);
   const maintenance=/\b(dependabot|dependency bump|update dependencies|refactor|lint|formatting|code style|ci pipeline|github actions)\b/.test(String(item.title||"").toLowerCase());
   const reproduction=/\b(reproduction|steps to reproduce|expected behavior|actual behavior|expected result|actual result|how to reproduce)\b/.test(combined);
   const version=/\b(version|v\d+\.\d+|build)\b/.test(combined),impact=/\b(user|users|customer|customers|admin|team|workflow|cannot|can't|unable|blocked)\b/.test(combined);
   const confirmation=comments.some(c=>/\b(same here|confirmed|reproduc|i can reproduce|also affected|me too)\b/i.test(String(c.body||"")));
   const maintainer=comments.some(c=>c.user?.type==="Bot"||/\b(maintainer|we will|we can|fixed in|released in|will be fixed|merged|implemented)\b/i.test(String(c.body||"")));
   const fixed=/\b(fixed in|resolved in|merged|patch released|released in|workaround implemented)\b/i.test(combined);
   const labels=Array.isArray(issue.labels)?issue.labels.map(x=>typeof x==="string"?x:String(x?.name||"")).filter(Boolean):[];
   let recommendation="manual_review",confidence=0.58;const reasons=[];
   if(maintenance&&!problem&&!feature){recommendation="rejected";confidence=0.82;reasons.push("标题更符合依赖更新或内部维护事项，未发现明确终端用户问题信号。")}
   else if(problem||feature){recommendation="accepted";confidence=0.72+(reproduction?0.08:0)+(confirmation?0.06:0)+(impact?0.04:0);reasons.push(problem?"正文或评论包含故障/错误行为信号。":"正文或评论包含明确功能请求信号。")}
   if(reproduction)reasons.push("发现复现步骤或预期/实际行为描述。");if(version)reasons.push("发现版本或构建信息。");if(impact)reasons.push("发现用户、团队或工作流影响描述。");if(confirmation)reasons.push("评论中有其他用户确认或复现信号。");if(maintainer)reasons.push("评论中存在维护者回应或处理信号。");if(fixed)reasons.push("正文或评论出现修复/合并/发布相关表述，需核对具体证据。");
   const state=String(issue.state||"unknown");
   if(state==="closed"&&!fixed){recommendation="manual_review";confidence=Math.min(confidence,0.68);reasons.push("Issue 已关闭，但未找到明确修复证据；不能仅凭 closed 判为无效。")}
   if(state==="closed"&&fixed)reasons.push("Issue 已关闭且存在修复相关表述；仍需人工确认修复是否实际发布。");
   const others=await env.DB.prepare("SELECT id,title,item_url FROM raw_items WHERE id<>? AND (NOT json_valid(metadata) OR COALESCE(json_extract(metadata,'$.test_data'),0)<>1) ORDER BY id DESC LIMIT 200").bind(item.id).all();
   let duplicate=null;for(const other of others.results||[]){if(other.item_url===url)continue;const score=autoReviewSimilarity(item.title+" "+body,other.title);if(score>0&&score>=(duplicate?.similarity||0))duplicate={id:other.id,title:other.title,similarity:Number(score.toFixed(2))}}
   if(duplicate&&duplicate.similarity>=0.78){recommendation="manual_review";reasons.push("与 Raw Item #"+duplicate.id+" 标题/正文关键词高度相似，疑似重复，需人工比对。")}else if(duplicate&&duplicate.similarity>=0.62)reasons.push("与 Raw Item #"+duplicate.id+" 存在部分关键词重合，可能相关。");
   confidence=Math.min(0.96,Math.max(0.5,confidence));
   /** @type {Array<Record<string, any>>} */
   const evidence=[{type:"source",url:issue.html_url||url},{type:"issue_state",value:state},{type:"labels",value:labels.slice(0,20)},{type:"body_signals",value:{reproduction,version,impact}},{type:"comment_signals",value:{count:comments.length,user_confirmation:confirmation,maintainer_response:maintainer,fixed_signal:fixed}}];
   if(duplicate)evidence.push({type:"possible_duplicate",id:duplicate.id,similarity:duplicate.similarity});
   const note=("规则自动审核建议（非人工结论）\n建议："+recommendation+"；规则评分："+Math.round(confidence*100)+"%\nIssue 状态："+state+"；评论数："+comments.length+"\n"+reasons.join("\n")+"\n请打开原始 Issue 核对上下文、修复状态和重复关系。").slice(0,3000);
   metadata.auto_review={version:"v1",status:"complete",checked_at:checkedAt,source:"github_issues_api",issue_state:state,recommendation,confidence:Number(confidence.toFixed(2)),confidence_type:"rule_score_not_probability",reasons,evidence,review_note:note,duplicate:duplicate?{id:duplicate.id,similarity:duplicate.similarity}:null};
   await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(metadata),item.id).run();processed++;
  }catch(e){metadata.auto_review={version:"v1",status:"retry",checked_at:checkedAt,recommendation:"manual_review",confidence:0,reasons:["获取 GitHub Issue 正文或评论失败；本次未作有效性判断。"],error:String(e?.message||e).slice(0,700)};await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(metadata),item.id).run();retry++;if(/HTTP (403|429)/.test(String(e?.message||e)))break}
 }
 const eligible=await env.DB.prepare("SELECT COUNT(*) AS total FROM raw_items r LEFT JOIN sources s ON s.id=r.source_id WHERE r.review_status='unreviewed' AND (NOT json_valid(r.metadata) OR COALESCE(json_extract(r.metadata,'$.test_data'),0)<>1) AND (NOT json_valid(r.metadata) OR json_extract(r.metadata,'$.auto_review.status') IS NULL OR json_extract(r.metadata,'$.auto_review.status') IN ('retry'))").first();
 return {processed,retry,unsupported,selected:(batch.results||[]).length,eligible_remaining:Number(eligible?.total||0),review_status_changed:false,review_note_changed:false};
}

function adminPage() {
return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Global Tool Radar | Admin</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1120;color:#e5e7eb;font:15px Arial,sans-serif}
.wrap{max-width:1120px;margin:auto;padding:28px 20px}.card{background:#111c2e;border:1px solid #263449;border-radius:12px;padding:20px}
.login{max-width:420px;margin:9vh auto}.muted{color:#94a3b8}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:14px;margin:20px 0}
.stat strong{display:block;font-size:28px;margin-top:9px}input,textarea,select{width:100%;padding:11px;margin:7px 0 14px;background:#0b1120;color:#fff;border:1px solid #334155;border-radius:7px}
button{padding:10px 14px;border:0;border-radius:7px;background:#2563eb;color:white;cursor:pointer;margin:3px}button.secondary{background:#334155}button.danger{background:#9f1239}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{text-align:left;padding:11px 8px;border-bottom:1px solid #263449;vertical-align:top}th{color:#94a3b8;font-size:13px}
.panel{margin-top:18px}.hidden{display:none}.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}.actions{white-space:nowrap}.msg{min-height:22px;color:#93c5fd}
@media(max-width:650px){.row{grid-template-columns:1fr}.tablewrap{overflow-x:auto}th,td{min-width:110px}}
</style></head><body><main class="wrap">
<section id="login" class="card login"><h1>Admin Login</h1><p class="muted">Global Tool Radar · Private Management Console</p>
<form id="loginForm"><label>Username</label><input name="username" autocomplete="username" required>
<label>Password</label><input name="password" type="password" autocomplete="current-password" required>
<button id="loginBtn" type="submit">Sign In</button></form><p id="loginMsg" class="msg"></p><a href="/" class="muted">Back to public website</a></section>
<section id="app" class="hidden"><header><div><h1>Global Tool Radar</h1><p class="muted">Private Management Console</p></div><button id="logout" class="secondary">Sign Out</button></header>
<div id="stats" class="grid"></div>
<section class="card panel"><header><h2>Sources Management</h2><div><button id="collectStackOverflow" class="secondary">Collect Stack Overflow</button><button id="collectGitHubIssues" class="secondary">Collect GitHub Issues</button><button id="newSource">+ Add Source</button></div></header>
<p class="muted">GitHub Issues collection uses an explicit repository allowlist. Edit the GitHub Issues source configuration as JSON, for example: {"repositories":["owner/repo"]}. Up to 5 repositories and 50 recent Issues per repository per run. Issue bodies are not stored.</p><p id="sourceMsg" class="msg"></p><p id="collectionMsg" class="msg"></p><div class="tablewrap"><table><thead><tr><th>ID</th><th>Source</th><th>Platform</th><th>Type</th><th>Status</th><th>Actions</th></tr></thead><tbody id="sourcesBody"></tbody></table></div>
<section id="sourceEditor" class="card panel hidden"><h3 id="sourceEditorTitle">Add Source</h3><form id="sourceForm"><input type="hidden" name="id">
<label>Name</label><input name="name" maxlength="200" required>
<div class="row"><div><label>Platform</label><input name="platform" maxlength="100" placeholder="e.g. Reddit" required></div><div><label>Source type</label><select name="source_type"><option value="website">Website</option><option value="rss">RSS</option><option value="api">API</option><option value="forum">Forum</option><option value="social">Social</option><option value="other">Other</option></select></div></div>
<label>Source URL</label><input name="source_url" type="url" maxlength="2000" placeholder="https://...">
<label>Configuration (JSON text, optional)</label><textarea name="config" rows="3" placeholder="{}"></textarea>
<div><label>Active</label><select name="is_active"><option value="1">Enabled</option><option value="0">Disabled</option></select></div>
<p id="sourceFormMsg" class="msg"></p><button type="submit">Save Source</button><button type="button" id="cancelSource" class="secondary">Cancel</button></form></section>
</section>
<section class="card panel"><header><h2>Raw Items Management</h2><div><button id="screenRawItems" class="secondary">Screen Unscreened Real Items</button><button id="autoReviewRawItems" class="secondary">Run Rule-based Auto Review (max 10)</button><button id="similarityReview" class="secondary">Find Similar / Duplicate Items (max 200)</button><label style="display:inline-block;margin:0 6px">Test one Raw Item ID <input id="autoReviewSingleId" type="number" min="1" step="1" value="78" style="width:90px;margin:0 4px;padding:9px"></label><button id="autoReviewSingle" class="secondary">Test Single Item</button><button id="refreshRawItems" class="secondary">Refresh</button></div></header>
<p class="muted">Original source fields are preserved. Screening and rule-based auto-review are advisory metadata only; neither changes Human Review status or review notes.</p>
<div class="card panel" style="margin:14px 0"><header><h3>Problem Clusters Overview</h3><button id="refreshProblemClusters" class="secondary">Refresh clusters</button></header><p class="muted">Candidate groups are based on title-token similarity. They are not confirmed duplicates and do not merge, delete, or change review decisions.</p><div style="max-width:320px;margin:10px 0"><label for="problemClusterConfirmationFilter">Confirmation result</label><select id="problemClusterConfirmationFilter"><option value="">All candidate clusters</option><option value="same_problem">Confirmed: same problem</option><option value="not_same_problem">Confirmed: different problems</option><option value="unconfirmed">Not confirmed</option></select></div><p id="problemClusterSummary" class="msg">Loading candidate clusters...</p><div class="tablewrap"><table><thead><tr><th>Candidate cluster</th><th>Members / original sources</th><th>Demand signals</th><th>Human review</th><th>Confirmation</th></tr></thead><tbody id="problemClustersBody"><tr><td colspan="5">Loading...</td></tr></tbody></table></div></div>
<div class="row"><div><label>Data type</label><select id="rawKindFilter"><option value="">All data</option><option value="real">Real data</option><option value="demo">DEMO test data</option></select></div><div><label>Processing status</label><select id="rawStatusFilter"><option value="">All statuses</option><option value="pending">pending</option><option value="processed">processed</option><option value="failed">failed</option></select></div></div>
<div class="row"><div><label>Source</label><select id="rawSourceFilter"><option value="">All sources</option></select></div><div><label>Search title/content</label><input id="rawSearch" placeholder="Search raw items"></div></div>
<div><label>Human review status</label><select id="rawReviewFilter"><option value="">All review statuses</option><option value="unreviewed">unreviewed</option><option value="accepted">accepted</option><option value="rejected">rejected</option><option value="duplicate">duplicate</option></select></div>
<div><label>Similarity review</label><select id="rawSimilarityFilter"><option value="">All similarity statuses</option><option value="potential_duplicates">Potential duplicates only</option></select></div>
<div><label>Problem clusters</label><select id="rawClusterFilter"><option value="">All items</option><option value="candidate">Candidate clusters only</option></select></div>
<div class="row"><div><label>Demand category</label><select id="rawCategoryFilter"><option value="">All categories</option><option value="email_communication">Email communication</option><option value="document_tools">Document tools</option><option value="task_management">Task management</option><option value="automation_ai">Automation & AI</option><option value="collaboration">Collaboration</option><option value="developer_tools">Developer tools</option><option value="other">Other</option></select></div><div><label>Signal type</label><select id="rawSignalFilter"><option value="">All signal types</option><option value="user_problem">User problem</option><option value="feature_request">Feature request</option><option value="bug_report">Bug report</option><option value="technical_maintenance">Technical maintenance</option><option value="low_relevance">Low relevance</option></select></div></div>
<div class="row"><div><label>Minimum screening confidence</label><select id="rawConfidenceFilter"><option value="">Any confidence</option><option value="0.5">50%+</option><option value="0.6">60%+</option><option value="0.7">70%+</option><option value="0.8">80%+</option><option value="0.9">90%+</option></select></div><div><label>Screening status</label><select id="rawScreeningFilter"><option value="">All screening statuses</option><option value="screened">Screened</option><option value="unscreened">Not screened</option></select></div></div>
<p id="rawListMsg" class="msg"></p><div class="tablewrap"><table><thead><tr><th>ID</th><th>Title</th><th>Source</th><th>Type</th><th>Processing</th><th>Review</th><th>Category / confidence</th><th>Signal type</th><th>Similarity candidates</th><th>Problem cluster</th><th>Collected</th><th>Action</th></tr></thead><tbody id="rawItemsBody"></tbody></table></div>
<section id="rawDetail" class="card panel hidden"><h3>Raw Item Details</h3><div id="rawDetailBody"></div><button id="closeRawDetail" class="secondary">Close</button></section></section>

<section class="card panel"><header><h2>User Feedback Management</h2><button id="refreshFeedback" class="secondary">Refresh Feedback</button></header>
<p class="muted">Review anonymous visitor feedback. Feedback approval controls public statistics; comment approval is separate and controls public display of the comment.</p>
<div class="row"><div><label>Filter by review status</label><select id="feedbackStatusFilter"><option value="pending">pending</option><option value="approved">approved</option><option value="rejected">rejected</option><option value="spam">spam</option><option value="all">all</option></select></div></div>
<p id="feedbackListMsg" class="msg"></p><div class="tablewrap"><table><thead><tr><th>ID</th><th>Need</th><th>Experience</th><th>Frequency</th><th>Impact</th><th>Solution</th><th>Feedback status</th><th>Comment status</th><th>Created</th><th>Action</th></tr></thead><tbody id="feedbackBody"></tbody></table></div>
<section id="feedbackDetail" class="card panel hidden"><h3 id="feedbackDetailTitle">Feedback Details</h3><div id="feedbackDetailBody"></div><label>Moderation note (optional)</label><textarea id="feedbackModerationNote" rows="2" maxlength="2000"></textarea><p id="feedbackActionMsg" class="msg"></p><button id="closeFeedbackDetail" class="secondary">Close details</button></section>
</section>

<section class="card panel"><header><h2>Needs Management</h2><div><button id="processDemo" class="secondary">Process Pending Demo Items</button><button id="newNeed">+ Add Need</button></div></header>
<p id="processMsg" class="msg"></p>
<div class="row"><div><label>Filter by status</label><select id="statusFilter"><option value="">All statuses</option><option>new</option><option>reviewing</option><option>validated</option><option>published</option><option>rejected</option></select></div>
<div><label>Search</label><input id="search" placeholder="Search title or description"></div></div>
<p id="listMsg" class="msg"></p><div class="tablewrap"><table><thead><tr><th>ID</th><th>Need</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead><tbody id="needsBody"></tbody></table></div>
</section>
<section id="editor" class="card panel hidden"><h2 id="editorTitle">Add Need</h2><form id="needForm"><input type="hidden" name="id">
<label>Title</label><input name="title" maxlength="250" required>
<label>Description</label><textarea name="description" rows="3"></textarea>
<div class="row"><div><label>Category</label><input name="category"></div><div><label>Target audience</label><input name="target_audience"></div></div>
<label>Problem</label><textarea name="problem" rows="3"></textarea>
<div class="row"><div><label>Frequency score (0–100)</label><input name="frequency_score" type="number" min="0" max="100" step="0.1"></div>
<div><label>Demand score (0–100)</label><input name="demand_score" type="number" min="0" max="100" step="0.1"></div></div>
<div class="row"><div><label>Urgency score (0–100)</label><input name="urgency_score" type="number" min="0" max="100" step="0.1"></div>
<div><label>Status</label><select name="status"><option>new</option><option>reviewing</option><option>validated</option><option>published</option><option>rejected</option></select></div></div>
<h3>Score rationale</h3><p class="muted">Required only when changing the corresponding score. Explain the evidence behind each change.</p>
<label>Frequency rationale</label><textarea name="frequency_rationale" rows="2" maxlength="2000" placeholder="Why does this score reflect how often the problem occurs?"></textarea>
<label>Demand rationale</label><textarea name="demand_rationale" rows="2" maxlength="2000" placeholder="What evidence shows users want a solution?"></textarea>
<label>Urgency rationale</label><textarea name="urgency_rationale" rows="2" maxlength="2000" placeholder="What is the impact or urgency for affected users?"></textarea>
<p id="formMsg" class="msg"></p><button type="submit">Save</button><button type="button" id="cancelEdit" class="secondary">Cancel</button><button type="button" id="viewScoreHistory" class="secondary hidden">View score history</button></form><div id="scoreHistoryPanel" class="hidden"><h3>Score history</h3><div id="scoreHistoryContent" class="tablewrap"></div></div></section>
<section class="card panel"><header><h2>Opportunities Management</h2><button id="refreshOpportunities" class="secondary">Refresh</button></header>
<p class="muted">Internal evaluation only. Approved opportunities are not published automatically.</p>
<div class="row"><div><label>Filter by status</label><select id="opportunityStatusFilter"><option value="">All statuses</option><option>draft</option><option>reviewing</option><option>approved</option><option>rejected</option></select></div><div><label>Search</label><input id="opportunitySearch" placeholder="Search opportunities"></div></div>
<p id="opportunityListMsg" class="msg"></p><div class="tablewrap"><table><thead><tr><th>ID</th><th>Opportunity</th><th>Need</th><th>Score</th><th>Status</th><th>Actions</th></tr></thead><tbody id="opportunitiesBody"></tbody></table></div>
<section id="opportunityEditor" class="card panel hidden"><h3 id="opportunityEditorTitle">Edit Opportunity</h3><form id="opportunityForm"><input type="hidden" name="id">
<label>Title</label><input name="title" maxlength="250" required>
<label>Description</label><textarea name="description" rows="3"></textarea>
<div class="row"><div><label>Product type</label><input name="product_type" maxlength="120"></div><div><label>Target market</label><input name="target_market" maxlength="250"></div></div>
<div class="row"><div><label>Competition (0–100; higher means more competition)</label><input name="competition_score" type="number" min="0" max="100" step="0.1" required></div><div><label>Feasibility (0–100)</label><input name="feasibility_score" type="number" min="0" max="100" step="0.1" required></div></div>
<div class="row"><div><label>Monetization potential (0–100)</label><input name="monetization_score" type="number" min="0" max="100" step="0.1" required></div><div><label>Status</label><select name="status"><option>draft</option><option>reviewing</option><option>approved</option><option>rejected</option></select></div></div>
<p class="muted">Opportunity score = ((100 − Competition) + Feasibility + Monetization) ÷ 3. Internal estimate only; not market validation.</p>
<label>Recommendation / review notes</label><textarea name="recommendation" rows="3" maxlength="5000"></textarea>
<p id="opportunityFormMsg" class="msg"></p><button type="submit">Save Opportunity</button><button type="button" id="cancelOpportunity" class="secondary">Cancel</button></form></section></section>
</section></main>
<script>
const $=id=>document.getElementById(id);
async function api(path,options={}){const r=await fetch(path,{...options,headers:{"Content-Type":"application/json",...(options.headers||{})}});const d=await r.json();if(!r.ok)throw new Error((d.error||"Request failed")+(d.api_error_detail?" | API detail: "+d.api_error_detail:""));return d}
function showApp(){ $("login").classList.add("hidden");$("app").classList.remove("hidden");loadAll() }
function showLogin(){ $("app").classList.add("hidden");$("login").classList.remove("hidden") }
async function checkSession(){try{const s=await api("/api/admin/session");if(s.authenticated)showApp()}catch{}}
$("loginForm").addEventListener("submit",async e=>{e.preventDefault();$("loginBtn").disabled=true;$("loginMsg").textContent="Signing in...";try{const f=new FormData(e.target);await api("/api/admin/login",{method:"POST",body:JSON.stringify({username:f.get("username"),password:f.get("password")})});e.target.reset();showApp()}catch(err){$("loginMsg").textContent=err.message}finally{$("loginBtn").disabled=false}});
$("logout").onclick=async()=>{try{await api("/api/admin/logout",{method:"POST"})}finally{showLogin()}};
$("statusFilter").onchange=loadNeeds;$("search").oninput=()=>{clearTimeout(window.searchDelay);window.searchDelay=setTimeout(loadNeeds,250)};
$("rawKindFilter").onchange=loadRawItems;$("rawStatusFilter").onchange=loadRawItems;$("rawReviewFilter").onchange=loadRawItems;$("rawSourceFilter").onchange=loadRawItems;$("rawCategoryFilter").onchange=loadRawItems;$("rawSignalFilter").onchange=loadRawItems;$("rawConfidenceFilter").onchange=loadRawItems;$("rawScreeningFilter").onchange=loadRawItems;$("rawSimilarityFilter").onchange=loadRawItems;$("rawSearch").oninput=()=>{clearTimeout(window.rawSearchDelay);window.rawSearchDelay=setTimeout(loadRawItems,250)};$("refreshRawItems").onclick=loadRawItems;$("refreshProblemClusters").onclick=loadProblemClusters;$("problemClusterConfirmationFilter").onchange=loadProblemClusters;$("problemClustersBody").addEventListener("click",async e=>{const b=e.target.closest("button[data-cluster-confirm]");if(!b)return;const decision=b.dataset.clusterConfirm,clusterId=b.dataset.clusterId;if(!clusterId||!["same_problem","not_same_problem"].includes(decision))return;const label=decision==="same_problem"?"same problem":"different problems";if(!window.confirm("Record this cluster as "+label+"? This will not merge or delete any Raw Items."))return;b.disabled=true;try{const result=await api("/api/admin/problem-clusters/"+encodeURIComponent(clusterId)+"/confirmation",{method:"POST",body:JSON.stringify({decision})});await loadProblemClusters();$("problemClusterSummary").textContent="Saved manual decision for "+result.member_count+" member(s): "+(decision==="same_problem"?"same problem.":"different problems.")}catch(err){$("problemClusterSummary").textContent=err.message}finally{b.disabled=false}});$("problemClustersBody").addEventListener("click",async e=>{const b=e.target.closest("button[data-cluster-save]");if(!b)return;const row=b.closest("tr"),clusterId=b.dataset.clusterSave,problem_summary=row.querySelector("[data-cluster-summary]")?.value||"",core_need=row.querySelector("[data-cluster-need]")?.value||"",category=row.querySelector("[data-cluster-category]")?.value||"other";b.disabled=true;try{const result=await api("/api/admin/problem-clusters/"+encodeURIComponent(clusterId)+"/curation",{method:"POST",body:JSON.stringify({problem_summary,core_need,category})});await loadProblemClusters();$("problemClusterSummary").textContent="Saved cluster details for "+result.member_count+" member(s)."}catch(err){$("problemClusterSummary").textContent=err.message}finally{b.disabled=false}});$("problemClustersBody").addEventListener("click",async e=>{const b=e.target.closest("button[data-cluster-create-need]");if(!b)return;const clusterId=b.dataset.clusterCreateNeed;if(!clusterId||!window.confirm("Create a Need draft from this confirmed problem cluster? Raw Items will remain unchanged."))return;b.disabled=true;try{const r=await api("/api/admin/problem-clusters/"+encodeURIComponent(clusterId)+"/need",{method:"POST",body:JSON.stringify({})});$("problemClusterSummary").textContent="Need draft created: #"+r.need_id+" (status: new). Raw Items were not changed.";await loadProblemClusters();await loadNeeds()}catch(err){$("problemClusterSummary").textContent=err.message}finally{b.disabled=false}});$("screenRawItems").onclick=screenRawItems;$("similarityReview").onclick=async()=>{const b=$("similarityReview");b.disabled=true;$("rawListMsg").textContent="Comparing titles across up to 200 recent real Raw Items...";try{const result=await api("/api/admin/similarity-review",{method:"POST",body:JSON.stringify({limit:200})});await loadRawItems();await loadProblemClusters();$("rawListMsg").textContent="Similarity scan complete. Scanned: "+result.scanned+"; items with possible duplicates: "+result.potential_duplicate_items+"; matched pairs: "+result.matched_pairs+". Similarity is advisory only; no Human Review fields changed and no records were deleted."}catch(e){$("rawListMsg").textContent=e.message}finally{b.disabled=false}};$("autoReviewRawItems").onclick=async()=>{const b=$("autoReviewRawItems");b.disabled=true;$("rawListMsg").textContent="Checking up to 10 unreviewed real items against the public GitHub API...";try{const result=await api("/api/admin/auto-review-raw-items",{method:"POST",body:JSON.stringify({})});await loadRawItems();$("rawListMsg").textContent="Auto-review finished. Selected: "+result.selected+"; checked: "+result.processed+"; retry: "+result.retry+"; unsupported: "+result.unsupported+"; eligible items still waiting: "+(result.eligible_remaining??"not reported")+". Human Review fields were not changed."}catch(e){$("rawListMsg").textContent=e.message}finally{b.disabled=false}};$("autoReviewSingle").onclick=async()=>{const b=$("autoReviewSingle"),id=Number($("autoReviewSingleId").value);if(!Number.isSafeInteger(id)||id<1){$("rawListMsg").textContent="Enter a valid positive Raw Item ID.";return}b.disabled=true;$("rawListMsg").textContent="Testing only Raw Item #"+id+" against the GitHub API...";try{const result=await api("/api/admin/auto-review-single-item",{method:"POST",body:JSON.stringify({id})});await loadRawItems();$("rawListMsg").textContent=result.selected?"Single-item test finished for #"+id+". Checked: "+result.processed+"; retry: "+result.retry+"; unsupported: "+result.unsupported+". Human Review fields were not changed.":"Raw Item #"+id+" was not eligible (it may not exist, may be demo data, or may already have a Human Review decision)."}catch(e){$("rawListMsg").textContent=e.message}finally{b.disabled=false}};$("closeRawDetail").onclick=()=> $("rawDetail").classList.add("hidden");
$("newNeed").onclick=()=>openEditor();$("cancelEdit").onclick=()=> $("editor").classList.add("hidden");$("opportunityStatusFilter").onchange=loadOpportunities;$("opportunitySearch").oninput=()=>{clearTimeout(window.opportunitySearchDelay);window.opportunitySearchDelay=setTimeout(loadOpportunities,250)};$("refreshOpportunities").onclick=loadOpportunities;$("cancelOpportunity").onclick=()=> $("opportunityEditor").classList.add("hidden");
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function loadAll(){await loadOverview();await loadSources();await loadRawItems();await loadProblemClusters();await loadNeeds();await loadFeedback();await loadOpportunities()}
$("collectStackOverflow").addEventListener("click", async () => {
  const button = $("collectStackOverflow");
  button.disabled = true;
  $("collectionMsg").textContent = "Collecting recent public questions from Stack Overflow...";
  try {
    const result = await api("/api/admin/collect-stackexchange", { method: "POST", body: JSON.stringify({}) });
    $("collectionMsg").textContent = "Collection complete. Retrieved: " + Number(result.found || 0) + ", inserted: " + Number(result.inserted || 0) + ", duplicates: " + Number(result.duplicates || 0) + ". API quota remaining: " + (result.quota_remaining ?? "not reported") + "." + (result.has_more ? " More results are available; this run is limited to the first 50." : "");
    await loadAll();
  } catch (error) {
    $("collectionMsg").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
$("collectGitHubIssues").addEventListener("click", async () => {
  const button = $("collectGitHubIssues");
  button.disabled = true;
  $("collectionMsg").textContent = "Collecting recent public GitHub Issues from configured repositories...";
  try {
    const result = await api("/api/admin/collect-github-issues", { method: "POST", body: JSON.stringify({}) });
    $("collectionMsg").textContent = "GitHub collection complete. Repositories: " + Number(result.repositories || 0) + ", retrieved: " + Number(result.found || 0) + ", inserted: " + Number(result.inserted || 0) + ", duplicates: " + Number(result.duplicates || 0) + ". " + (result.has_more ? "More results exist beyond the 50-item per-repository sample." : "No additional page was reported.") + " API quota remaining: " + (result.rate_limit_remaining ?? "not reported") + ". " + (result.auto_review ? "Automatic review — selected: "+Number(result.auto_review.selected||0)+", checked: "+Number(result.auto_review.processed||0)+", retry: "+Number(result.auto_review.retry||0)+", unsupported: "+Number(result.auto_review.unsupported||0)+"." : (result.auto_review_error ? "Automatic review could not run: "+result.auto_review_error : "No new items required immediate review."));
    await loadAll();
  } catch (error) {
    $("collectionMsg").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
async function loadSources(){try{$("sourceMsg").textContent="Loading...";const d=await api("/api/admin/sources");$("sourcesBody").innerHTML=d.data.map(x=>'<tr><td>'+x.id+'</td><td><strong>'+esc(x.name)+'</strong><br><span class="muted">'+esc(x.source_url||"")+'</span></td><td>'+esc(x.platform)+'</td><td>'+esc(x.source_type||"")+'</td><td>'+(x.is_active?'Enabled':'Disabled')+'</td><td class="actions"><button data-source-edit="'+x.id+'">Edit</button><button class="secondary" data-source-toggle="'+x.id+'" data-active="'+(x.is_active?1:0)+'">'+(x.is_active?'Disable':'Enable')+'</button></td></tr>').join("")||'<tr><td colspan="6">No sources configured.</td></tr>';$("sourceMsg").textContent="Showing "+d.data.length+" source(s)"}catch(e){$("sourceMsg").textContent=e.message}}
$("newSource").onclick=()=>openSourceEditor();$("cancelSource").onclick=()=> $("sourceEditor").classList.add("hidden");
function openSourceEditor(x={}){const f=$("sourceForm");f.reset();f.elements.id.value=x.id||"";for(const k of ["name","platform","source_url","source_type","config","is_active"])f.elements[k].value=x[k]??({source_type:"website",config:"{}",is_active:1}[k]??"");$("sourceEditorTitle").textContent=x.id?"Edit Source #"+x.id:"Add Source";$("sourceEditor").classList.remove("hidden");$("sourceEditor").scrollIntoView({behavior:"smooth"})}
$("sourcesBody").addEventListener("click",async e=>{const b=e.target.closest("button");if(!b)return;try{if(b.dataset.sourceEdit){const d=await api("/api/admin/sources/"+b.dataset.sourceEdit);openSourceEditor(d.data)}if(b.dataset.sourceToggle){const id=b.dataset.sourceToggle,active=Number(b.dataset.active);await api("/api/admin/sources/"+id,{method:"PATCH",body:JSON.stringify({is_active:active?0:1})});await loadAll()}}catch(err){$("sourceMsg").textContent=err.message}});
$("sourceForm").addEventListener("submit",async e=>{e.preventDefault();const f=e.target,id=f.elements.id.value;const body={name:f.elements.name.value,platform:f.elements.platform.value,source_url:f.elements.source_url.value,source_type:f.elements.source_type.value,config:f.elements.config.value,is_active:Number(f.elements.is_active.value)};try{$("sourceFormMsg").textContent="Saving...";await api(id?"/api/admin/sources/"+id:"/api/admin/sources",{method:id?"PATCH":"POST",body:JSON.stringify(body)});$("sourceFormMsg").textContent="Saved.";$("sourceEditor").classList.add("hidden");await loadAll()}catch(err){$("sourceFormMsg").textContent=err.message}});

async function loadOverview(){try{const d=await api("/api/admin/overview");const labels={sources:"Sources",raw_items:"Raw Items",needs:"Needs",opportunities:"Opportunities",trends:"Trends",collection_runs:"Collection Runs"};$("stats").innerHTML=Object.entries(labels).map(([k,v])=>'<div class="card stat"><span class="muted">'+v+'</span><strong>'+d.counts[k]+'</strong></div>').join("")}catch(e){$("stats").textContent=e.message}}
async function screenRawItems(){const button=$("screenRawItems");button.disabled=true;$("rawListMsg").textContent="Screening up to 200 unscreened real items using titles and collected metadata only...";try{const result=await api("/api/admin/screen-raw-items",{method:"POST",body:JSON.stringify({})});const counts=Object.entries(result.category_counts||{}).map(([k,v])=>k+" "+v).join(", ");await loadRawItems();$("rawListMsg").textContent="Screening complete. Processed: "+result.processed+". Remaining unscreened: "+result.remaining+". Categories: "+(counts||"none")+". No review status or Need records were changed."}catch(e){$("rawListMsg").textContent=e.message}finally{button.disabled=false}}
function renderSimilarityCandidates(x){let candidates=[];try{candidates=JSON.parse(x.similarity_candidates||"[]")}catch{}return candidates.length?candidates.map(c=>'<div style="margin-bottom:6px"><strong>#'+Number(c.id)+'</strong> · '+esc(c.title||"")+' · <strong>'+Math.round(Number(c.similarity||0)*100)+'%</strong>'+(c.item_url?' · <a href="'+esc(c.item_url)+'" target="_blank" rel="noopener noreferrer">Open</a>':"")+'</div>').join(""):'<span class="muted">—</span>'}
function renderProblemClusterOverview(c){const members=(c.members||[]).map(m=>'<div style="margin:0 0 7px"><strong>#'+Number(m.id)+'</strong> · '+esc(m.title)+(m.item_url?' · <a href="'+esc(m.item_url)+'" target="_blank" rel="noopener noreferrer">Original</a>':"")+'<br><span class="muted">'+esc(m.source_name)+'</span></div>').join("");const signals=[...new Set((c.members||[]).map(m=>m.category+" / "+m.signal_type))].map(esc).join("<br>");const reviews=(c.members||[]).map(m=>"#"+m.id+": "+m.review_status).map(esc).join("<br>");const confirmation=c.confirmation;const decisionLabel=confirmation?.decision==="same_problem"?"Confirmed: same problem":confirmation?.decision==="not_same_problem"?"Confirmed: different problems":"Not confirmed";const confirmedAt=confirmation?.confirmed_at?'<br><span class="muted">'+esc(confirmation.confirmed_at)+' · authenticated admin</span>':"";const cur=c.curation||{},categories=[["other","Other / unclassified"],["email_communication","Email & communication"],["document_tools","Document tools"],["task_management","Task management"],["automation_ai","Automation & AI"],["collaboration","Collaboration"],["developer_tools","Developer tools"]];const categoryOptions=categories.map(([v,l])=>'<option value="'+v+'"'+(cur.category===v?' selected':'')+'>'+l+'</option>').join("");const needAction=c.need?.need_id?'<p class="muted">Need draft created: #'+Number(c.need.need_id)+'</p>':(confirmation?.decision==="same_problem"&&cur.problem_summary&&cur.core_need&&cur.category&&cur.category!=="other"?'<button class="secondary" data-cluster-create-need="'+esc(c.id)+'">Create Need draft</button>':'<p class="muted">Confirm same problem and save the problem description, core need, and category to enable Need creation.</p>');return '<tr><td><strong>'+esc(c.id)+'</strong><br><span class="muted">'+esc(c.status)+'</span><br><span class="muted">'+(c.members||[]).length+' member(s)</span></td><td>'+members+'</td><td>'+signals+'</td><td>'+reviews+'</td><td><strong>'+decisionLabel+'</strong>'+confirmedAt+'<div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap"><button class="secondary" data-cluster-confirm="same_problem" data-cluster-id="'+esc(c.id)+'">Same problem</button><button class="secondary" data-cluster-confirm="not_same_problem" data-cluster-id="'+esc(c.id)+'">Different problems</button></div><div style="margin-top:12px;padding-top:10px;border-top:1px solid #ddd"><strong>Cluster details & manual classification</strong><label>Unified problem description</label><textarea data-cluster-summary rows="3" maxlength="2000" placeholder="What recurring problem do these items describe?">'+esc(cur.problem_summary||'')+'</textarea><label>Core user need</label><textarea data-cluster-need rows="3" maxlength="2000" placeholder="What outcome or capability do users need?">'+esc(cur.core_need||'')+'</textarea><label>Demand category</label><select data-cluster-category>'+categoryOptions+'</select><button class="secondary" data-cluster-save="'+esc(c.id)+'" style="margin-top:8px">Save cluster details</button>'+(cur.updated_at?'<div class="muted">Last updated: '+esc(cur.updated_at)+' · authenticated admin</div>':'')+needAction+'</div><span class="muted">Manual classification only; Raw Items are not merged or deleted.</span></td></tr>'}
async function loadProblemClusters(){try{const d=await api("/api/admin/problem-clusters"),all=d.clusters||[],filter=$("problemClusterConfirmationFilter")?.value||"",clusters=all.filter(c=>{const decision=c.confirmation?.decision||"";return !filter||(filter==="unconfirmed"?!decision:decision===filter)}),members=clusters.reduce((n,c)=>n+(c.members||[]).length,0);$("problemClusterSummary").textContent="Showing "+clusters.length+" of "+all.length+" candidate cluster(s) · "+members+" member item(s)";$("problemClustersBody").innerHTML=clusters.map(renderProblemClusterOverview).join("")||'<tr><td colspan="5">No candidate clusters match this confirmation filter.</td></tr>'}catch(e){$("problemClusterSummary").textContent=e.message;$("problemClustersBody").innerHTML='<tr><td colspan="5">Unable to load candidate clusters.</td></tr>'}}
function renderProblemCluster(x){let c=null;try{c=JSON.parse(x.problem_cluster||"null")}catch{}return c&&Array.isArray(c.member_ids)?'<strong>Candidate</strong><br><span class="muted">'+esc(c.id)+'</span><br>Members: '+c.member_ids.map(id=>" #"+Number(id)).join(", ")+'<br><span class="muted">Not confirmed as duplicates</span>':'<span class="muted">—</span>'}
async function loadRawItems(){try{$("rawListMsg").textContent="Loading...";const p=new URLSearchParams();if($("rawKindFilter").value)p.set("kind",$("rawKindFilter").value);if($("rawStatusFilter").value)p.set("status",$("rawStatusFilter").value);if($("rawReviewFilter").value)p.set("review_status",$("rawReviewFilter").value);if($("rawSourceFilter").value)p.set("source_id",$("rawSourceFilter").value);if($("rawCategoryFilter").value)p.set("category",$("rawCategoryFilter").value);if($("rawSignalFilter").value)p.set("signal_type",$("rawSignalFilter").value);if($("rawConfidenceFilter").value)p.set("confidence_min",$("rawConfidenceFilter").value);if($("rawScreeningFilter").value)p.set("screening_status",$("rawScreeningFilter").value);if($("rawSimilarityFilter").value)p.set("similarity_status",$("rawSimilarityFilter").value);if($("rawClusterFilter").value)p.set("cluster_status",$("rawClusterFilter").value);if($("rawSearch").value)p.set("q",$("rawSearch").value);const d=await api("/api/admin/raw-items?"+p);$("rawItemsBody").innerHTML=d.data.map(x=>'<tr><td>'+x.id+'</td><td><strong>'+esc(x.title)+'</strong><br><span class="muted">'+esc(x.author||"")+'</span></td><td>'+esc(x.source_name||"Unknown")+'<br><span class="muted">'+esc(x.platform||"")+'</span></td><td>'+(x.is_demo?'DEMO':'Real')+'</td><td>'+esc(x.processing_status||"")+'</td><td>'+(x.is_demo?'—':esc(x.review_status||"unreviewed"))+'</td><td>'+(x.screening_category?esc(x.screening_category)+" · "+Math.round(Number(x.screening_confidence||0)*100)+"%":(x.is_demo?'—':'Not screened'))+'</td><td>'+esc(x.screening_signal_type||"—")+'</td><td>'+renderSimilarityCandidates(x)+'</td><td>'+renderProblemCluster(x)+'</td><td>'+esc(x.collected_at||"")+'</td><td><button data-raw-detail="'+x.id+'">View</button></td></tr>').join("")||'<tr><td colspan="12">No raw items found.</td></tr>';$("rawListMsg").textContent="Showing "+d.data.length+" record(s) (latest 200).";if(d.sources){const selected=$("rawSourceFilter").value;$("rawSourceFilter").innerHTML='<option value="">All sources</option>'+d.sources.map(x=>'<option value="'+x.id+'">'+esc(x.name)+'</option>').join("");$("rawSourceFilter").value=selected}}catch(e){$("rawListMsg").textContent=e.message}}
$("rawItemsBody").addEventListener("click",async e=>{const b=e.target.closest("button[data-raw-detail]");if(!b)return;try{const d=await api("/api/admin/raw-items/"+b.dataset.rawDetail);const x=d.data;const review=x.is_demo?'<p class="muted">DEMO test data — real-data review actions are disabled.</p>':'<section class="card panel"><h4>Human Review</h4><label>Review status</label><select id="detailReviewStatus"><option value="unreviewed"'+((x.review_status||"unreviewed")==="unreviewed"?' selected':'')+'>unreviewed</option><option value="accepted"'+(x.review_status==="accepted"?' selected':'')+'>accepted</option><option value="rejected"'+(x.review_status==="rejected"?' selected':'')+'>rejected</option><option value="duplicate"'+(x.review_status==="duplicate"?' selected':'')+'>duplicate</option></select><label>Review note / reason</label><textarea id="detailReviewNote" rows="3" maxlength="3000"></textarea><button id="saveRawReview">Save Review</button>'+(x.linked_need_id?'<p>Need draft already exists: #'+x.linked_need_id+'</p>':(x.review_status==='accepted'?'<button id="createNeedDraft">Create Need Draft</button>':''))+'<p id="reviewActionMsg" class="msg"></p></section>';$("rawDetailBody").innerHTML='<p><strong>ID:</strong> '+x.id+'</p><p><strong>Title:</strong> '+esc(x.title)+'</p><p><strong>Source:</strong> '+esc(x.source_name||"Unknown")+' ('+esc(x.platform||"") +')</p><p><strong>Type:</strong> '+(x.is_demo?'DEMO test data':'Real data')+'</p><p><strong>Processing:</strong> '+esc(x.processing_status||"")+'</p><p><strong>Review status:</strong> '+(x.is_demo?"—":esc(x.review_status||"unreviewed"))+'</p><p><strong>Reviewed at:</strong> '+(x.reviewed_at?esc(x.reviewed_at):"—")+'</p><p><strong>Author:</strong> '+esc(x.author||"")+'</p><p><strong>Published:</strong> '+esc(x.published_at||"")+'</p><p><strong>Collected:</strong> '+esc(x.collected_at||"")+'</p><p><strong>Original URL:</strong> '+(x.item_url?'<a href="'+esc(x.item_url)+'" target="_blank" rel="noopener noreferrer">Open original</a>':'—')+'</p>'+review+'<p><strong>Content:</strong></p><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+esc(x.content||"")+'</pre><p><strong>Metadata:</strong></p><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+esc(JSON.stringify(x.metadata||{},null,2))+'</pre>';const ar=x.metadata&&x.metadata.auto_review?x.metadata.auto_review:null;const arBox=document.createElement("section");arBox.className="card panel";arBox.innerHTML="<h4>Rule-based Auto Review (advisory only)</h4>"+(ar?"<p><strong>Status:</strong> "+esc(ar.status)+" · <strong>Suggestion:</strong> "+esc(ar.recommendation||"—")+" · <strong>Rule score:</strong> "+Math.round(Number(ar.confidence||0)*100)+"%</p><p>"+esc((ar.reasons||[]).join(" · "))+"</p><pre style=\\"white-space:pre-wrap;overflow-wrap:anywhere\\">"+esc(ar.review_note||ar.error||"")+"</pre>":"<p class=\\"muted\\">Not reviewed automatically yet.</p>")+"<p class=\\"muted\\">This suggestion never changes Human Review status or saved review notes.</p>";$("rawDetailBody").appendChild(arBox);const sr=x.metadata&&x.metadata.similarity_review?x.metadata.similarity_review:null;const srBox=document.createElement("section");srBox.className="card panel";srBox.innerHTML="<h4>Similar / Possible Duplicate Items (advisory only)</h4>"+(sr?"<p><strong>Status:</strong> "+esc(sr.status)+" · <strong>Possible matches:</strong> "+Number(sr.candidate_count||0)+" · <strong>Checked:</strong> "+esc(sr.checked_at||"—")+"</p>"+((sr.candidates||[]).length?sr.candidates.map(c=>"<p>#"+Number(c.id)+" · "+esc(c.title)+" · <strong>"+Math.round(Number(c.similarity||0)*100)+"%</strong> · "+esc(c.source_name||"")+" · "+(c.item_url?'<a href="'+esc(c.item_url)+'" target="_blank" rel="noopener noreferrer">Open</a>':"")+"</p>").join(""):"<p class=\\"muted\\">No likely title matches found at the current threshold.</p>"):"<p class=\\"muted\\">Not scanned yet. Use Find Similar / Duplicate Items in Raw Items Management.</p>")+"<p class=\\"muted\\">Similarity is a title-based signal, not a confirmed duplicate decision. Review the original items before marking anything duplicate.</p>";$("rawDetailBody").appendChild(srBox);$("rawDetail").classList.remove("hidden");if(!x.is_demo){$("detailReviewStatus").value=x.review_status||"unreviewed";$("detailReviewNote").value=x.review_note||"";$("saveRawReview").onclick=async()=>{try{await api("/api/admin/raw-items/"+x.id,{method:"PATCH",body:JSON.stringify({review_status:$("detailReviewStatus").value,review_note:$("detailReviewNote").value})});$("reviewActionMsg").textContent="Review saved.";await loadRawItems();const refreshed=$("rawItemsBody").querySelector('button[data-raw-detail="'+x.id+'"]');if(refreshed)refreshed.click()}catch(err){$("reviewActionMsg").textContent=err.message}};const create=$("createNeedDraft");if(create)create.onclick=async()=>{try{const result=await api("/api/admin/raw-items/"+x.id,{method:"POST",body:JSON.stringify({})});$("reviewActionMsg").textContent=result.already_exists?"Need draft already exists: #"+result.id:"Need draft created: #"+result.id+" (status: new).";await loadRawItems();const refreshed=$("rawItemsBody").querySelector('button[data-raw-detail="'+x.id+'"]');if(refreshed)refreshed.click()}catch(err){$("reviewActionMsg").textContent=err.message}}}$("rawDetail").scrollIntoView({behavior:"smooth"})}catch(err){$("rawListMsg").textContent=err.message}});

async function loadFeedback(){
 try{
  $("feedbackListMsg").textContent="Loading feedback...";
  const status=$("feedbackStatusFilter").value||"pending";
  const d=await api("/api/admin/feedback?status="+encodeURIComponent(status));
  $("feedbackBody").innerHTML=(d.data||[]).map(x=>'<tr><td>'+x.id+'</td><td>#'+x.need_id+' · '+esc(x.need_title)+'</td><td>'+esc(x.experienced)+'</td><td>'+esc(x.frequency)+'</td><td>'+esc(x.impact)+'</td><td>'+esc(x.solution_interest)+'</td><td>'+esc(x.review_status)+'</td><td>'+esc(x.comment_status||"none")+'</td><td>'+esc(x.created_at)+'</td><td><button data-feedback-detail="'+x.id+'">Review</button></td></tr>').join("")||'<tr><td colspan="10">No feedback found.</td></tr>';
  $("feedbackListMsg").textContent="Showing "+(d.data||[]).length+" feedback record(s).";
 }catch(e){$("feedbackListMsg").textContent=e.message}
}
async function openFeedbackDetail(id){
 try{
  $("feedbackDetailTitle").textContent="Loading feedback #"+id+"...";
  $("feedbackDetailBody").textContent="";
  $("feedbackModerationNote").value="";
  $("feedbackDetail").classList.remove("hidden");
  const d=await api("/api/admin/feedback/"+id),x=d.data;
  const comment=x.comment;
  const actions='<p><strong>Feedback moderation</strong></p><button data-feedback-action="approve_feedback">Approve feedback</button><button class="secondary" data-feedback-action="reject_feedback">Reject feedback</button><button class="danger" data-feedback-action="mark_spam">Mark as Spam</button>';
  const commentActions=comment?'<p><strong>Comment moderation</strong> · '+esc(comment.moderation_status)+'</p><blockquote>'+esc(comment.comment_text)+'</blockquote><button data-feedback-action="approve_comment">Approve comment</button><button class="secondary" data-feedback-action="reject_comment">Reject comment</button><button class="danger" data-feedback-action="remove_comment">Remove comment</button>':'<p class="muted">No additional comment was submitted.</p>';
  const history=(x.history||[]).map(h=>'<li><strong>'+esc(h.event_type)+'</strong> · '+esc(h.created_at)+'<pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+esc(h.after_json||"")+'</pre>'+(h.before_json?'<pre style="white-space:pre-wrap;overflow-wrap:anywhere">Before: '+esc(h.before_json)+'</pre>':"")+'</li>').join("")||'<li>No submission history.</li>';
  const logs=(x.moderation_logs||[]).map(l=>'<li>'+esc(l.action)+' · '+esc(l.created_at)+' · '+esc(l.notes||"")+'</li>').join("")||'<li>No moderation actions yet.</li>';
  $("feedbackDetailTitle").textContent="Feedback #"+x.id+" · Need #"+x.need_id+" · "+x.review_status;
  $("feedbackDetailBody").innerHTML='<p><strong>Need:</strong> '+esc(x.need_title)+'</p><p><strong>Respondent:</strong> '+esc(x.respondent_type)+' · <strong>Cycle:</strong> '+x.cycle_number+' · <strong>Previous:</strong> '+esc(x.previous_feedback_id||"—")+'</p><p><strong>Experienced:</strong> '+esc(x.experienced)+' · <strong>Frequency:</strong> '+esc(x.frequency)+' · <strong>Impact:</strong> '+esc(x.impact)+' · <strong>Solution interest:</strong> '+esc(x.solution_interest)+'</p>'+actions+commentActions+'<h4>Submission history</h4><ul>'+history+'</ul><h4>Moderation history</h4><ul>'+logs+'</ul>';
  $("feedbackDetail").dataset.feedbackId=String(id);
 }catch(e){$("feedbackDetailBody").textContent=e.message}
}
$("feedbackBody").addEventListener("click",e=>{const b=e.target.closest("button[data-feedback-detail]");if(b)openFeedbackDetail(b.dataset.feedbackDetail)});
$("feedbackDetailBody").addEventListener("click",async e=>{
 const b=e.target.closest("button[data-feedback-action]");if(!b)return;
 const id=$("feedbackDetail").dataset.feedbackId,action=b.dataset.feedbackAction;
 if(!id)return;
 if(!confirm("Confirm moderation action: "+action.replaceAll("_"," ")+"?"))return;
 b.disabled=true;
 try{
  await api("/api/admin/feedback/"+id+"/moderate",{method:"POST",body:JSON.stringify({action,notes:$("feedbackModerationNote").value})});
  $("feedbackActionMsg").textContent="Moderation action saved.";
  await openFeedbackDetail(id);await loadFeedback();
 }catch(err){$("feedbackActionMsg").textContent=err.message}finally{b.disabled=false}
});
$("feedbackStatusFilter").onchange=loadFeedback;
$("refreshFeedback").onclick=loadFeedback;
$("closeFeedbackDetail").onclick=()=> $("feedbackDetail").classList.add("hidden");

async function loadNeeds(){try{$("listMsg").textContent="Loading...";const p=new URLSearchParams();if($("statusFilter").value)p.set("status",$("statusFilter").value);if($("search").value)p.set("q",$("search").value);const d=await api("/api/admin/needs?"+p);$("needsBody").innerHTML=d.data.map(n=>'<tr><td>'+n.id+'</td><td><strong>'+esc(n.title)+'</strong><br><span class="muted">'+esc(n.category||"")+(n.raw_item_id?" · Raw Item #"+n.raw_item_id:"")+'</span></td><td>'+esc(n.status)+'</td><td>'+esc(n.created_at)+'</td><td class="actions"><button data-edit="'+n.id+'">Edit</button>'+(n.status==="validated"&&!n.is_demo?'<button data-create-opportunity="'+n.id+'">Create Opportunity</button>':"")+(n.status==="published"?'<button class="secondary" data-unpublish="'+n.id+'">Unpublish</button>':(n.status==="validated"?'<button data-publish="'+n.id+'">Publish</button>':""))+'</td></tr>').join("")||'<tr><td colspan="5">No needs found.</td></tr>';$("listMsg").textContent="Showing "+d.data.length+" record(s)"}catch(e){$("listMsg").textContent=e.message}}
async function loadOpportunities(){try{$("opportunityListMsg").textContent="Loading...";const p=new URLSearchParams();if($("opportunityStatusFilter").value)p.set("status",$("opportunityStatusFilter").value);if($("opportunitySearch").value)p.set("q",$("opportunitySearch").value);const d=await api("/api/admin/opportunities?"+p);$("opportunitiesBody").innerHTML=d.data.map(o=>'<tr><td>'+o.id+'</td><td><strong>'+esc(o.title)+'</strong><br><span class="muted">'+esc(o.product_type||"")+'</span></td><td>#'+o.need_id+' · '+esc(o.need_title||"")+'</td><td>'+Number(o.opportunity_score||0).toFixed(1)+'</td><td>'+esc(o.status)+'</td><td><button data-opportunity-edit="'+o.id+'">Edit / Review</button></td></tr>').join("")||'<tr><td colspan="6">No opportunities found.</td></tr>';$("opportunityListMsg").textContent="Showing "+d.data.length+" opportunity record(s)"}catch(e){$("opportunityListMsg").textContent=e.message}}
function openOpportunityEditor(o={}){const f=$("opportunityForm");f.reset();f.elements.id.value=o.id||"";for(const k of ["title","description","product_type","target_market","competition_score","feasibility_score","monetization_score","status","recommendation"])f.elements[k].value=o[k]??({competition_score:0,feasibility_score:0,monetization_score:0,status:"draft"}[k]??"");$("opportunityEditorTitle").textContent="Edit Opportunity #"+o.id+" · Need #"+o.need_id;$("opportunityEditor").classList.remove("hidden");$("opportunityEditor").scrollIntoView({behavior:"smooth"})}
$("needsBody").addEventListener("click",async e=>{const b=e.target.closest("button");if(!b)return;try{if(b.dataset.edit){const d=await api("/api/admin/needs/"+b.dataset.edit);openEditor(d.data)}if(b.dataset.createOpportunity){const result=await api("/api/admin/needs/"+b.dataset.createOpportunity+"/opportunity",{method:"POST",body:JSON.stringify({})});await loadAll();const d=await api("/api/admin/opportunities/"+result.id);openOpportunityEditor(d.data)}if(b.dataset.publish||b.dataset.unpublish){const id=b.dataset.publish||b.dataset.unpublish;await api("/api/admin/needs/"+id,{method:"PATCH",body:JSON.stringify({status:b.dataset.publish?"published":"reviewing"})});await loadAll()}}catch(err){$("listMsg").textContent=err.message}});
$("opportunitiesBody").addEventListener("click",async e=>{const b=e.target.closest("button[data-opportunity-edit]");if(!b)return;try{const d=await api("/api/admin/opportunities/"+b.dataset.opportunityEdit);openOpportunityEditor(d.data)}catch(err){$("opportunityListMsg").textContent=err.message}});
$("opportunityForm").addEventListener("submit",async e=>{e.preventDefault();const f=e.target,id=f.elements.id.value;const body={};for(const k of ["title","description","product_type","target_market","recommendation","status"])body[k]=f.elements[k].value;for(const k of ["competition_score","feasibility_score","monetization_score"])body[k]=Number(f.elements[k].value);try{$("opportunityFormMsg").textContent="Saving...";await api("/api/admin/opportunities/"+id,{method:"PATCH",body:JSON.stringify(body)});$("opportunityFormMsg").textContent="Saved.";await loadAll();$("opportunityEditor").classList.add("hidden")}catch(err){$("opportunityFormMsg").textContent=err.message}});
function openEditor(n={}){const f=$("needForm");f.reset();f.elements.id.value=n.id||"";for(const k of ["title","description","category","target_audience","problem","frequency_score","demand_score","urgency_score","status"])f.elements[k].value=n[k]??(k==="status"?"new":"");for(const k of ["frequency_rationale","demand_rationale","urgency_rationale"])f.elements[k].value="";f.elements.status.disabled=!n.id;$("viewScoreHistory").classList.toggle("hidden",!n.id);$("scoreHistoryPanel").classList.add("hidden");$("scoreHistoryContent").replaceChildren();$("editorTitle").textContent=n.id?"Edit Need #"+n.id:"Add Need";$("editor").classList.remove("hidden");$("editor").scrollIntoView({behavior:"smooth"})}
$("needForm").addEventListener("submit",async e=>{e.preventDefault();const f=e.target;const body={};for(const k of ["title","description","category","target_audience","problem","status"])body[k]=f.elements[k].value;for(const k of ["frequency_score","demand_score","urgency_score"])body[k]=Number(f.elements[k].value||0);for(const k of ["frequency_rationale","demand_rationale","urgency_rationale"])body[k]=f.elements[k].value;try{$("formMsg").textContent="Saving...";const id=f.elements.id.value;await api(id?"/api/admin/needs/"+id:"/api/admin/needs",{method:id?"PATCH":"POST",body:JSON.stringify(body)});$("formMsg").textContent="Saved."; $("editor").classList.add("hidden");await loadAll()}catch(err){$("formMsg").textContent=err.message}});
$("viewScoreHistory").addEventListener("click",async()=>{const id=$("needForm").elements.id.value;if(!id)return;const panel=$("scoreHistoryPanel"),content=$("scoreHistoryContent");try{content.textContent="Loading score history...";panel.classList.remove("hidden");const result=await api("/api/admin/needs/"+id+"/score-history");if(!result.data.length){content.textContent="No score changes recorded yet.";return}content.innerHTML='<table><thead><tr><th>Date</th><th>Previous</th><th>New</th><th>Rationale</th></tr></thead><tbody>'+result.data.map(row=>'<tr><td>'+esc(row.created_at)+'</td><td>F '+Number(row.previous_frequency_score).toFixed(1)+' · D '+Number(row.previous_demand_score).toFixed(1)+' · U '+Number(row.previous_urgency_score).toFixed(1)+'</td><td>F '+Number(row.new_frequency_score).toFixed(1)+' · D '+Number(row.new_demand_score).toFixed(1)+' · U '+Number(row.new_urgency_score).toFixed(1)+'</td><td>'+['frequency_rationale','demand_rationale','urgency_rationale'].filter(k=>row[k]).map(k=>'<strong>'+esc(k.replace('_rationale',''))+':</strong> '+esc(row[k])).join('<br>')+'</td></tr>').join('')+'</tbody></table>'}catch(err){content.textContent=err.message}});
$("processDemo").addEventListener("click", async () => {
  const button = $("processDemo");
  if (!confirm("Process pending DEMO test items only? Real collected items will not be processed.")) return;
  button.disabled = true;
  $("processMsg").textContent = "Processing demo items...";
  try {
    const result = await api("/api/admin/process-pending", {
      method: "POST",
      body: JSON.stringify({})
    });
    const found = Number(result.found || 0);
    const processed = Number(result.processed || 0);
    const failed = Number(result.failed || 0);
    const skipped = Number(result.skipped || 0);
    const totalProcessed = Number(result.total_processed || 0);
    $("processMsg").textContent = found === 0
      ? "No pending demo items found. Previously processed demo items: " + totalProcessed + "."
      : "Finished this run. Found: " + found + ", Processed: " + processed + ", Failed: " + failed + ", Skipped: " + skipped + ". Total processed demo items: " + totalProcessed + ".";
    await loadAll();
  } catch (error) {
    $("processMsg").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
checkSession();
</script></body></html>`;
}
async function adminJson(request, env, data, status=200) {
  if (!await requireAdmin(request, env)) return json({success:false,error:"Unauthorized"},401,{"Cache-Control":"no-store"});
  return json(data,status,{"Cache-Control":"no-store"});
}
export default {
 async scheduled(controller,env,ctx) {
  const task=(async()=>{
   const startedAt=new Date().toISOString();
   let runId=null;
   try {
    const inserted=await env.DB.prepare("INSERT INTO automation_runs (task_name,trigger_source,status,started_at) VALUES (?,?,?,?)")
     .bind("scheduled_review_pipeline","cron","running",startedAt).run();
    runId=inserted.meta?.last_row_id??null;
   } catch(error) {
    console.error("Automation run history is unavailable; continuing scheduled work:",error);
   }
   const summary={started_at:startedAt,rule_based_auto_review:null,similarity_review:null};
   const errors=[];
   try {
    summary.rule_based_auto_review=await runRuleBasedAutoReview(env);
    console.log("Scheduled rule-based auto-review completed:",JSON.stringify(summary.rule_based_auto_review));
   } catch(error) {
    errors.push("rule_based_auto_review: "+String(error?.message||error).slice(0,500));
    console.error("Scheduled rule-based auto-review failed:",error);
   }
   try {
    summary.similarity_review=await runSimilarityReview(env,200);
    console.log("Scheduled similarity review completed:",JSON.stringify(summary.similarity_review));
   } catch(error) {
    errors.push("similarity_review: "+String(error?.message||error).slice(0,500));
    console.error("Scheduled similarity review failed:",error);
   }
   const status=errors.length===0?"success":(summary.rule_based_auto_review||summary.similarity_review?"partial":"failed");
   try {
    if(runId!==null) await env.DB.prepare("UPDATE automation_runs SET status=?,finished_at=?,summary_json=?,error_text=? WHERE id=?")
     .bind(status,new Date().toISOString(),JSON.stringify(summary),errors.length?errors.join("\\n"):null,runId).run();
   } catch(error) {
    console.error("Unable to finalize automation run history:",error);
   }
   console.log("Scheduled automation pipeline finished:",JSON.stringify({run_id:runId,status,errors}));
  })();
  ctx.waitUntil(task);
 },
 async fetch(request,env) {
  const url=new URL(request.url), path=url.pathname, method=request.method;
  if(method==="OPTIONS") return new Response(null,{status:204,headers:corsHeaders});
  if(path==="/"&&method==="GET") return json({success:true,service:"Global Tool Radar API",status:"running",version:"2.3.0"});
  if((path==="/admin"||path==="/admin.html")&&method==="GET") return new Response(adminPage(),{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"same-origin"}});
  if(path==="/api/admin/login"&&method==="POST"){
   if(!isSameOrigin(request))return json({success:false,error:"Invalid request origin"},403);
   if(!env.ADMIN_USERNAME||!env.ADMIN_PASSWORD||!env.AUTH_SECRET||env.AUTH_SECRET.length<32)return json({success:false,error:"Authentication is not configured"},500);
   try{const b=await request.json();if(typeof b.username!=="string"||typeof b.password!=="string"||b.username.length>128||b.password.length>256)return json({success:false,error:"Invalid credentials"},400);
    if(b.username!==env.ADMIN_USERNAME||b.password!==env.ADMIN_PASSWORD)return json({success:false,error:"Incorrect username or password"},401);
    const token=await createSession(env.AUTH_SECRET);return json({success:true,message:"Login successful"},200,{"Set-Cookie":COOKIE_NAME+"="+token+"; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age="+SESSION_DURATION,"Cache-Control":"no-store"});
   }catch(e){console.error("Login error:",e);return json({success:false,error:"Unable to process login"},400)}
  }
  if(path==="/api/admin/session"&&method==="GET")return json({success:true,authenticated:await verifySession(request,env.AUTH_SECRET||"")},200,{"Cache-Control":"no-store"});
  if(path==="/api/admin/logout"&&method==="POST"){
   if(!isSameOrigin(request))return json({success:false,error:"Invalid request origin"},403);
   return json({success:true},200,{"Set-Cookie":COOKIE_NAME+"=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0","Cache-Control":"no-store"});
  }

  if (path === "/api/feedback" && method === "POST") {
    try {
      const body = await request.json();
      const visitorId = typeof body.visitor_id === "string" ? body.visitor_id.trim() : "";
      if (!/^[A-Za-z0-9_-]{20,128}$/.test(visitorId))
        return json({success:false,error:"A valid anonymous visitor identifier is required"},400,{"Cache-Control":"no-store"});
      const needId = Number(body.need_id);
      if (!Number.isSafeInteger(needId) || needId < 1)
        return json({success:false,error:"A valid Need ID is required"},400,{"Cache-Control":"no-store"});
      const values = {};
      for (const [key, allowed] of Object.entries(FEEDBACK_ENUMS)) {
        values[key] = String(body[key] || "");
        if (!allowed.includes(values[key]))
          return json({success:false,error:"Invalid value for "+key},400,{"Cache-Control":"no-store"});
      }
      const comment = typeof body.additional_comments === "string" ? body.additional_comments.trim() : "";
      if (comment.length > 2000)
        return json({success:false,error:"Additional comments must be 2,000 characters or fewer"},400,{"Cache-Control":"no-store"});
      if (!env.FEEDBACK_HMAC_SECRET || env.FEEDBACK_HMAC_SECRET.length < 32)
        return json({success:false,error:"Anonymous feedback is not configured yet"},503,{"Cache-Control":"no-store"});
      const need = await env.DB.prepare("SELECT id FROM needs WHERE id=? AND status='published'").bind(needId).first();
      if (!need) return json({success:false,error:"Published Need not found"},404,{"Cache-Control":"no-store"});

      const respondentKey = await feedbackRespondentKey(visitorId, env.FEEDBACK_HMAC_SECRET);
      const recent = await env.DB.prepare("SELECT COUNT(*) AS total FROM need_feedback WHERE respondent_key=? AND created_at>=datetime('now','-1 hour')").bind(respondentKey).first();
      const userAgent = request.headers.get("User-Agent") || "";
      const riskTriggered = Number(recent?.total || 0) >= 5 || userAgent.length < 12;
      if (riskTriggered) {
        if (!env.TURNSTILE_SECRET_KEY)
          return json({success:false,error:"Additional verification is temporarily unavailable"},503,{"Cache-Control":"no-store"});
        const token = typeof body.turnstile_token === "string" ? body.turnstile_token : "";
        const valid = token && await verifyTurnstile(token, env.TURNSTILE_SECRET_KEY, request.headers.get("CF-Connecting-IP"));
        if (!valid) return json({success:false,error:"Additional verification is required",turnstile_required:true},403,{"Cache-Control":"no-store"});
      }

      const existing = await env.DB.prepare("SELECT * FROM need_feedback WHERE need_id=? AND respondent_type='visitor' AND respondent_key=? ORDER BY created_at DESC,id DESC LIMIT 1").bind(needId,respondentKey).first();
      const now = Date.now();
      const beforeWindow = existing?.created_at ? Date.parse(String(existing.created_at).replace(" ","T")+"Z") : NaN;
      const isEditable = existing && Number.isFinite(beforeWindow) && now - beforeWindow < FEEDBACK_WINDOW_MS;
      const after = { ...values, additional_comments: comment };
      const afterJson = feedbackJson(after);
      let feedbackId, eventType, cycleNumber, previousFeedbackId = null;

      if (isEditable) {
        feedbackId = Number(existing.id);
        cycleNumber = Number(existing.cycle_number || 1);
        eventType = "updated";
        const oldSnapshot = {
          experienced: existing.experienced, frequency: existing.frequency, impact: existing.impact,
          solution_interest: existing.solution_interest, additional_comments: ""
        };
        const priorComment = await env.DB.prepare("SELECT comment_text FROM feedback_comments WHERE feedback_id=?").bind(feedbackId).first();
        oldSnapshot.additional_comments = priorComment?.comment_text || "";
        const update = env.DB.prepare("UPDATE need_feedback SET experienced=?,frequency=?,impact=?,solution_interest=?,review_status='pending',updated_at=CURRENT_TIMESTAMP WHERE id=?")
          .bind(values.experienced,values.frequency,values.impact,values.solution_interest,feedbackId);
        const history = env.DB.prepare("INSERT INTO feedback_history (feedback_id,event_type,before_json,after_json,actor_type,actor_key) VALUES (?,'updated',?,?,'visitor',?)")
          .bind(feedbackId,feedbackJson(oldSnapshot),afterJson,respondentKey);
        const commentWrite = comment
          ? env.DB.prepare("INSERT INTO feedback_comments (feedback_id,comment_text,moderation_status) VALUES (?,?,'pending') ON CONFLICT(feedback_id) DO UPDATE SET comment_text=excluded.comment_text,moderation_status='pending',moderated_at=NULL,moderated_by=NULL,public_at=NULL,updated_at=CURRENT_TIMESTAMP").bind(feedbackId,comment)
          : env.DB.prepare("DELETE FROM feedback_comments WHERE feedback_id=?").bind(feedbackId);
        await env.DB.batch([update,history,commentWrite]);
      } else {
        cycleNumber = existing ? Number(existing.cycle_number || 1) + 1 : 1;
        previousFeedbackId = existing ? Number(existing.id) : null;
        eventType = existing ? "resubmitted" : "created";
        const insert = env.DB.prepare("INSERT INTO need_feedback (need_id,respondent_type,respondent_key,user_id,experienced,frequency,impact,solution_interest,source_page,review_status,cycle_number,previous_feedback_id) VALUES (?,'visitor',?,NULL,?,?,?,?,?,'pending',?,?)")
          .bind(needId,respondentKey,values.experienced,values.frequency,values.impact,values.solution_interest,String(body.source_page||"").slice(0,500),cycleNumber,previousFeedbackId);
        const history = env.DB.prepare("INSERT INTO feedback_history (feedback_id,event_type,before_json,after_json,actor_type,actor_key) SELECT last_insert_rowid(),?,NULL,?,'visitor',?")
          .bind(eventType,afterJson,respondentKey);
        const commentWrite = comment ? env.DB.prepare("INSERT INTO feedback_comments (feedback_id,comment_text,moderation_status) SELECT id,?,'pending' FROM need_feedback WHERE need_id=? AND respondent_key=? ORDER BY id DESC LIMIT 1").bind(comment,needId,respondentKey) : null;
        const results = await env.DB.batch(commentWrite ? [insert,history,commentWrite] : [insert,history]);
        feedbackId = Number(results[0]?.meta?.last_row_id || 0);
        if (!feedbackId) throw new Error("Feedback record was not created");
      }
      return json({success:true,feedback_id:feedbackId,cycle_number:cycleNumber,updated:isEditable,review_status:"pending",comment_status:comment?"pending":"not_submitted"},isEditable?200:201,{"Cache-Control":"no-store"});
    } catch (e) {
      console.error("Visitor feedback submission failed:",e);
      return json({success:false,error:"Unable to submit feedback"},500,{"Cache-Control":"no-store"});
    }
  }

  const feedbackSummaryMatch = path.match(/^\/api\/needs\/(\d+)\/feedback-summary$/);
  if (feedbackSummaryMatch && method === "GET") {
    try {
      const needId = Number(feedbackSummaryMatch[1]);
      const need = await env.DB.prepare("SELECT id FROM needs WHERE id=? AND status='published'").bind(needId).first();
      if (!need) return json({success:false,error:"Published Need not found"},404,{"Cache-Control":"no-store"});
      const counts = await env.DB.prepare("SELECT COUNT(DISTINCT respondent_key) AS unique_visitors,COUNT(*) AS approved_cycles,AVG(CASE frequency WHEN 'daily' THEN 4 WHEN 'weekly' THEN 3 WHEN 'monthly' THEN 2 ELSE 1 END) AS frequency_average,AVG(CASE impact WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS impact_average,SUM(CASE WHEN experienced='yes' THEN 1 ELSE 0 END) AS experienced_yes,SUM(CASE WHEN solution_interest='yes' THEN 1 ELSE 0 END) AS solution_interest_yes FROM need_feedback WHERE need_id=? AND respondent_type='visitor' AND review_status='approved'").bind(needId).first();
      const uniqueVisitors = Number(counts?.unique_visitors || 0);
      if (uniqueVisitors < 5)
        return json({success:true,visible:false,message:"Not enough feedback yet",unique_visitors:uniqueVisitors},200,{"Cache-Control":"no-store"});
      const comments = await env.DB.prepare("SELECT c.comment_text,c.public_at FROM feedback_comments c INNER JOIN need_feedback f ON f.id=c.feedback_id WHERE f.need_id=? AND f.review_status='approved' AND c.moderation_status='approved' ORDER BY c.public_at DESC LIMIT 20").bind(needId).all();
      return json({success:true,visible:true,unique_visitors:uniqueVisitors,approved_cycles:Number(counts?.approved_cycles||0),frequency_average:counts?.frequency_average===null?null:Number(counts.frequency_average),impact_average:counts?.impact_average===null?null:Number(counts.impact_average),experienced_yes:Number(counts?.experienced_yes||0),solution_interest_yes:Number(counts?.solution_interest_yes||0),approved_comments:(comments.results||[]).map(x=>({text:x.comment_text,public_at:x.public_at}))},200,{"Cache-Control":"no-store"});
    } catch(e) {
      console.error("Public feedback summary failed:",e);
      return json({success:false,error:"Unable to retrieve feedback summary"},500,{"Cache-Control":"no-store"});
    }
  }

  if(path.startsWith("/api/admin/")&&path!=="/api/admin/session"&&path!=="/api/admin/login"&&path!=="/api/admin/logout"){
   if(!await requireAdmin(request,env))return json({success:false,error:"Unauthorized"},401,{"Cache-Control":"no-store"});
   if(method!=="GET"&&!isSameOrigin(request))return json({success:false,error:"Invalid request origin"},403);

   if(path==="/api/admin/feedback"&&method==="GET"){
    try{
     const status=new URL(request.url).searchParams.get("status")||"pending";
     const allowed=["pending","approved","rejected","spam","all"];
     if(!allowed.includes(status))return json({success:false,error:"Invalid feedback status"},400);
     const where=status==="all"?"":"WHERE f.review_status=?";
     const stmt=env.DB.prepare("SELECT f.id,f.need_id,n.title AS need_title,f.respondent_type,f.experienced,f.frequency,f.impact,f.solution_interest,f.review_status,f.cycle_number,f.previous_feedback_id,f.created_at,f.updated_at,c.comment_text,c.moderation_status AS comment_status FROM need_feedback f INNER JOIN needs n ON n.id=f.need_id LEFT JOIN feedback_comments c ON c.feedback_id=f.id "+where+" ORDER BY CASE f.review_status WHEN 'pending' THEN 0 ELSE 1 END,f.created_at DESC LIMIT 200");
     const result=status==="all"?await stmt.all():await stmt.bind(status).all();
     return json({success:true,data:result.results||[]},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Admin feedback list failed:",e);return json({success:false,error:"Unable to load feedback"},500)}
   }
   const feedbackDetailMatch=path.match(/^\/api\/admin\/feedback\/(\d+)$/);
   if(feedbackDetailMatch&&method==="GET"){
    try{
     const id=Number(feedbackDetailMatch[1]);
     const feedback=await env.DB.prepare("SELECT f.*,n.title AS need_title FROM need_feedback f INNER JOIN needs n ON n.id=f.need_id WHERE f.id=?").bind(id).first();
     if(!feedback)return json({success:false,error:"Feedback not found"},404);
     const [comment,history,logs]=await Promise.all([
      env.DB.prepare("SELECT * FROM feedback_comments WHERE feedback_id=?").bind(id).first(),
      env.DB.prepare("SELECT * FROM feedback_history WHERE feedback_id=? ORDER BY created_at DESC,id DESC LIMIT 100").bind(id).all(),
      env.DB.prepare("SELECT * FROM feedback_moderation_logs WHERE feedback_id=? ORDER BY created_at DESC,id DESC LIMIT 100").bind(id).all()
     ]);
     return json({success:true,data:{...feedback,comment:comment||null,history:history.results||[],moderation_logs:logs.results||[]}},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Admin feedback detail failed:",e);return json({success:false,error:"Unable to load feedback detail"},500)}
   }
   const feedbackModerationMatch=path.match(/^\/api\/admin\/feedback\/(\d+)\/moderate$/);
   if(feedbackModerationMatch&&method==="POST"){
    try{
     const id=Number(feedbackModerationMatch[1]),body=await request.json();
     const action=String(body.action||"");
     const notes=String(body.notes||"").trim().slice(0,2000);
     const feedback=await env.DB.prepare("SELECT id,review_status FROM need_feedback WHERE id=?").bind(id).first();
     if(!feedback)return json({success:false,error:"Feedback not found"},404);
     const allowed=["approve_feedback","reject_feedback","mark_spam","approve_comment","reject_comment","remove_comment"];
     if(!allowed.includes(action))return json({success:false,error:"Invalid moderation action"},400);
     const comment=await env.DB.prepare("SELECT id,moderation_status FROM feedback_comments WHERE feedback_id=?").bind(id).first();
     if((action==="approve_comment"||action==="reject_comment"||action==="remove_comment")&&!comment)return json({success:false,error:"No comment exists for this feedback"},404);
     let statements=[];
     if(action==="approve_feedback"||action==="reject_feedback"||action==="mark_spam"){
      const next=action==="approve_feedback"?"approved":action==="reject_feedback"?"rejected":"spam";
      if(feedback.review_status===next)return json({success:true,unchanged:true,review_status:next});
      statements.push(env.DB.prepare("UPDATE need_feedback SET review_status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(next,id));
     }else{
      const next=action==="approve_comment"?"approved":action==="reject_comment"?"rejected":"removed";
      if(comment.moderation_status===next)return json({success:true,unchanged:true,comment_status:next});
      statements.push(env.DB.prepare("UPDATE feedback_comments SET moderation_status=?,moderated_at=CURRENT_TIMESTAMP,moderated_by='authenticated_admin_session',public_at=CASE WHEN ?='approved' THEN CURRENT_TIMESTAMP ELSE NULL END,updated_at=CURRENT_TIMESTAMP WHERE feedback_id=?").bind(next,next,id));
     }
     statements.push(env.DB.prepare("INSERT INTO feedback_moderation_logs (feedback_id,comment_id,action,actor,notes) VALUES (?,?,?,'authenticated_admin_session',?)").bind(id,(action==="approve_comment"||action==="reject_comment"||action==="remove_comment")?comment.id:null,action,notes));
     await env.DB.batch(statements);
     const updated=await env.DB.prepare("SELECT review_status FROM need_feedback WHERE id=?").bind(id).first();
     const updatedComment=await env.DB.prepare("SELECT moderation_status FROM feedback_comments WHERE feedback_id=?").bind(id).first();
     return json({success:true,review_status:updated?.review_status||null,comment_status:updatedComment?.moderation_status||null},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Feedback moderation failed:",{name:e?.name||"Error",message:e?.message||String(e),cause:e?.cause?String(e.cause):null,stack:e?.stack||null});return json({success:false,error:"Unable to moderate feedback"},500)}
   }

   if(path==="/api/admin/similarity-review"&&method==="POST"){try{let body={};try{body=await request.json()}catch{}const result=await runSimilarityReview(env,body.limit||200);return json({success:true,...result},200,{"Cache-Control":"no-store"})}catch(e){console.error("Similarity review failed:",e);return json({success:false,error:"Unable to run similarity review"},500,{"Cache-Control":"no-store"})}}
   const clusterCurationMatch=path.match(/^\/api\/admin\/problem-clusters\/([a-zA-Z0-9_-]+)\/curation$/);
   if(clusterCurationMatch&&method==="POST"){
    try{
     const clusterId=clusterCurationMatch[1],body=await request.json();
     const problemSummary=String(body?.problem_summary||"").trim().slice(0,2000);
     const coreNeed=String(body?.core_need||"").trim().slice(0,2000);
     const category=String(body?.category||"").trim();
     const allowedCategories=["email_communication","document_tools","task_management","automation_ai","collaboration","developer_tools","other"];
     if(!problemSummary&&!coreNeed&&!category)return json({success:false,error:"Enter at least one cluster description, core need, or category"},400,{"Cache-Control":"no-store"});
     if(!allowedCategories.includes(category))return json({success:false,error:"Choose a valid demand category"},400,{"Cache-Control":"no-store"});
     const rows=await env.DB.prepare("SELECT id,metadata FROM raw_items ORDER BY id DESC LIMIT 500").all();
     const members=[];
     for(const row of rows.results||[]){let metadata={};try{metadata=row.metadata?JSON.parse(row.metadata):{}}catch{}const cluster=metadata.problem_cluster;if(cluster&&cluster.id===clusterId&&cluster.status==="candidate"&&metadata.test_data!==true&&metadata.test_data!==1)members.push({id:Number(row.id),metadata,cluster});}
     if(members.length<2)return json({success:false,error:"Candidate cluster not found or no longer has at least two members"},404,{"Cache-Control":"no-store"});
     const expected=members[0].cluster.member_ids;
     if(!Array.isArray(expected)||expected.length!==members.length||!expected.every(id=>members.some(m=>m.id===Number(id))))return json({success:false,error:"Candidate cluster membership is inconsistent; rerun similarity review before saving"},409,{"Cache-Control":"no-store"});
     const curation={problem_summary:problemSummary,core_need:coreNeed,category,updated_at:new Date().toISOString(),updated_by:"authenticated_admin_session"};
     for(const member of members){member.cluster.curation=curation;member.metadata.problem_cluster=member.cluster;await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(member.metadata),member.id).run();}
     return json({success:true,cluster_id:clusterId,member_count:members.length,curation},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Problem cluster curation failed:",e);return json({success:false,error:"Unable to save problem cluster details"},500,{"Cache-Control":"no-store"})}
   }
   const clusterNeedMatch=path.match(/^\/api\/admin\/problem-clusters\/([a-zA-Z0-9_-]+)\/need$/);
    if(clusterNeedMatch&&method==="POST"){
     let newNeedId=null;
     try{
      await ensureProblemClusterNeedTable(env);
      const clusterId=clusterNeedMatch[1],prior=await env.DB.prepare("SELECT need_id FROM problem_cluster_needs WHERE cluster_id=?").bind(clusterId).first();
      if(prior)return json({success:true,need_id:Number(prior.need_id),already_exists:true},200,{"Cache-Control":"no-store"});
      const rows=await env.DB.prepare("SELECT id,metadata FROM raw_items ORDER BY id DESC LIMIT 500").all(),members=[];
      for(const row of rows.results||[]){let m={};try{m=row.metadata?JSON.parse(row.metadata):{}}catch{}const p=m.problem_cluster;if(p&&p.id===clusterId&&p.status==="candidate"&&m.test_data!==true&&m.test_data!==1)members.push({id:Number(row.id),metadata:m,cluster:p});}
      if(members.length<2)return json({success:false,error:"Candidate cluster not found"},404,{"Cache-Control":"no-store"});
      const ids=members.map(x=>x.id).sort((a,b)=>a-b),expected=members[0].cluster.member_ids;
      if(!Array.isArray(expected)||expected.length!==ids.length||!expected.every(id=>ids.includes(Number(id))))return json({success:false,error:"Cluster membership is inconsistent; rerun similarity review"},409,{"Cache-Control":"no-store"});
      if(!members.every(x=>x.cluster.confirmation?.decision==="same_problem"))return json({success:false,error:"Only clusters confirmed as the same problem can create a Need"},409,{"Cache-Control":"no-store"});
      const cur=members[0].cluster.curation;
      if(!cur?.problem_summary?.trim()||!cur?.core_need?.trim()||!cur?.category||cur.category==="other")return json({success:false,error:"Save the problem description, core need, and a specific category first"},409,{"Cache-Control":"no-store"});
      if(!members.every(x=>x.cluster.curation?.problem_summary===cur.problem_summary&&x.cluster.curation?.core_need===cur.core_need&&x.cluster.curation?.category===cur.category))return json({success:false,error:"Cluster details differ across members; save them again"},409,{"Cache-Control":"no-store"});
      const labels={email_communication:"Email & communication",document_tools:"Document tools",task_management:"Task management",automation_ai:"Automation & AI",collaboration:"Collaboration",developer_tools:"Developer tools"},category=labels[cur.category];
      if(!category)return json({success:false,error:"Invalid category"},400,{"Cache-Control":"no-store"});
      const title=String(cur.problem_summary).trim().slice(0,250),description=(String(cur.problem_summary).trim()+"\n\nCore user need: "+String(cur.core_need).trim()+"\n\nSource cluster: "+clusterId+"\nSource Raw Items: "+ids.map(id=>"#"+id).join(", ")).slice(0,10000);
      const ins=await env.DB.prepare("INSERT INTO needs (raw_item_id,title,description,category,problem,target_audience,frequency_score,demand_score,urgency_score,status) VALUES (NULL,?,?,?,?,?,0,0,0,'new')").bind(title,description,category,String(cur.problem_summary).trim().slice(0,10000),"").run();
      newNeedId=Number(ins.meta?.last_row_id||0);if(!newNeedId)throw new Error("Need insert did not return an ID");
      await env.DB.prepare("INSERT INTO problem_cluster_needs (cluster_id,need_id,member_ids) VALUES (?,?,?)").bind(clusterId,newNeedId,JSON.stringify(ids)).run();
      return json({success:true,cluster_id:clusterId,need_id:newNeedId,status:"new",member_count:members.length},201,{"Cache-Control":"no-store"});
     }catch(e){if(newNeedId){try{await env.DB.prepare("DELETE FROM needs WHERE id=? AND raw_item_id IS NULL").bind(newNeedId).run()}catch(cleanup){console.error(cleanup)}}console.error("Cluster to Need conversion failed:",e);return json({success:false,error:"Unable to create Need draft"},500,{"Cache-Control":"no-store"})}
    }
    const clusterConfirmationMatch=path.match(/^\/api\/admin\/problem-clusters\/([a-zA-Z0-9_-]+)\/confirmation$/);
   if(clusterConfirmationMatch&&method==="POST"){
    try{
     const clusterId=clusterConfirmationMatch[1],body=await request.json(),decision=String(body?.decision||"");
     if(!["same_problem","not_same_problem"].includes(decision))return json({success:false,error:"Decision must be same_problem or not_same_problem"},400,{"Cache-Control":"no-store"});
     const rows=await env.DB.prepare("SELECT id,metadata FROM raw_items ORDER BY id DESC LIMIT 500").all();
     const members=[];
     for(const row of rows.results||[]){let metadata={};try{metadata=row.metadata?JSON.parse(row.metadata):{}}catch{}const cluster=metadata.problem_cluster;if(cluster&&cluster.id===clusterId&&cluster.status==="candidate"&&metadata.test_data!==true&&metadata.test_data!==1)members.push({id:Number(row.id),metadata,cluster});}
     if(members.length<2)return json({success:false,error:"Candidate cluster not found or no longer has at least two members"},404,{"Cache-Control":"no-store"});
     const expected=members[0].cluster.member_ids;
     if(!Array.isArray(expected)||expected.length!==members.length||!expected.every(id=>members.some(m=>m.id===Number(id))))return json({success:false,error:"Candidate cluster membership is inconsistent; rerun similarity review before confirming"},409,{"Cache-Control":"no-store"});
     const confirmation={decision,confirmed_at:new Date().toISOString(),confirmed_by:"authenticated_admin_session"};
     for(const member of members){member.cluster.confirmation=confirmation;member.cluster.human_confirmed=true;member.metadata.problem_cluster=member.cluster;await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(member.metadata),member.id).run();}
     return json({success:true,cluster_id:clusterId,decision,member_count:members.length,confirmation},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Problem cluster confirmation failed:",e);return json({success:false,error:"Unable to save problem cluster confirmation"},500,{"Cache-Control":"no-store"})}
   }
   if(path==="/api/admin/problem-clusters"&&method==="GET"){
    try{
     await ensureProblemClusterNeedTable(env);
     const rows=await env.DB.prepare("SELECT r.id,r.title,r.item_url,r.review_status,r.metadata,s.name AS source_name FROM raw_items r LEFT JOIN sources s ON s.id=r.source_id ORDER BY r.id DESC LIMIT 500").all();
     const links=await env.DB.prepare("SELECT cluster_id,need_id FROM problem_cluster_needs").all();const needMap=new Map((links.results||[]).map(x=>[x.cluster_id,{need_id:Number(x.need_id)}]));
     const groups=new Map();
     for(const row of rows.results||[]){
      let metadata={};try{metadata=row.metadata?JSON.parse(row.metadata):{}}catch{}
      const cluster=metadata.problem_cluster;if(metadata.test_data===true||metadata.test_data===1||!cluster||!cluster.id||cluster.status!=="candidate")continue;
      if(!groups.has(cluster.id))groups.set(cluster.id,{id:cluster.id,status:cluster.status,generated_at:cluster.generated_at||null,human_confirmed:cluster.human_confirmed===true,confirmation:cluster.confirmation||null,curation:cluster.curation||null,basis:cluster.basis||"",members:[]});
      groups.get(cluster.id).members.push({id:Number(row.id),title:String(row.title||""),item_url:String(row.item_url||""),source_name:String(row.source_name||"Unknown"),review_status:String(row.review_status||"unreviewed"),category:String(metadata.screening?.category||"not screened"),signal_type:String(metadata.screening?.signal_type||"not screened")});
     }
     const clusters=[...groups.values()].map(c=>({...c,need:needMap.get(c.id)||null,members:c.members.sort((a,b)=>a.id-b.id)})).sort((a,b)=>String(b.generated_at||"").localeCompare(String(a.generated_at||""))||a.id.localeCompare(b.id));
     return json({success:true,total:clusters.length,member_count:clusters.reduce((n,c)=>n+c.members.length,0),clusters},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Problem cluster summary failed:",e);return json({success:false,error:"Unable to retrieve problem cluster summary"},500,{"Cache-Control":"no-store"})}
   }
   if(path==="/api/admin/auto-review-raw-items"&&method==="POST"){try{const result=await runRuleBasedAutoReview(env);return json({success:true,version:"v1",...result},200,{"Cache-Control":"no-store"})}catch(e){console.error("Rule-based auto-review failed:",e);return json({success:false,error:"Unable to run rule-based auto-review"},500,{"Cache-Control":"no-store"})}}
   if(path==="/api/admin/auto-review-single-item"&&method==="POST"){try{const body=await request.json();const id=Number(body?.id);if(!Number.isSafeInteger(id)||id<1)return json({success:false,error:"A valid positive Raw Item ID is required"},400,{"Cache-Control":"no-store"});const result=await runRuleBasedAutoReview(env,id);return json({success:true,version:"v1",...result},200,{"Cache-Control":"no-store"})}catch(e){console.error("Single-item rule-based auto-review failed:",e);return json({success:false,error:"Unable to run single-item auto-review"},500,{"Cache-Control":"no-store"})}}
   if(path==="/api/admin/screen-raw-items"&&method==="POST"){
    try{
     const version="v1";
     const pending=await env.DB.prepare("SELECT id,title,content,metadata FROM raw_items WHERE (NOT json_valid(metadata) OR COALESCE(json_extract(metadata,'$.test_data'),0)<>1) AND (NOT json_valid(metadata) OR json_extract(metadata,'$.screening.version') IS NULL OR json_extract(metadata,'$.screening.version')<>?) ORDER BY id DESC LIMIT 200").bind(version).all();
     const categoryCounts={};let processed=0;
     for(const item of pending.results||[]){
      /** @type {Record<string, any>} */
      let metadata={};try{metadata=item.metadata?JSON.parse(item.metadata):{}}catch{metadata={}}
      if(metadata.test_data===true||metadata.test_data===1)continue;
      const screening=classifyRealDemandItem(item);
      metadata.screening=screening;
      await env.DB.prepare("UPDATE raw_items SET metadata=? WHERE id=?").bind(JSON.stringify(metadata),item.id).run();
      categoryCounts[screening.category]=(categoryCounts[screening.category]||0)+1;
      processed++;
     }
     const remaining=await env.DB.prepare("SELECT COUNT(*) AS total FROM raw_items WHERE (NOT json_valid(metadata) OR COALESCE(json_extract(metadata,'$.test_data'),0)<>1) AND (NOT json_valid(metadata) OR json_extract(metadata,'$.screening.version') IS NULL OR json_extract(metadata,'$.screening.version')<>?)").bind(version).first();
     return json({success:true,version,processed,remaining:Number(remaining?.total||0),category_counts:categoryCounts,review_status_changed:false,needs_created:0},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Real item screening failed:",e);return json({success:false,error:"Unable to screen real Raw Items"},500,{"Cache-Control":"no-store"})}
   }
   if(path==="/api/admin/collect-github-issues"&&method==="POST"){
    try{
     const sourceName="GitHub Issues - Official API";
     /** @type {any} */
     let source=await env.DB.prepare("SELECT id,config FROM sources WHERE name=? AND platform=? LIMIT 1").bind(sourceName,"GitHub").first();
     if(!source){
      const inserted=await env.DB.prepare("INSERT INTO sources (name,platform,source_url,source_type,is_active,config) VALUES (?,?,?,?,?,?)").bind(sourceName,"GitHub","https://api.github.com/repos","api",1,JSON.stringify({repositories:[]})).run();
      source=await env.DB.prepare("SELECT id,config FROM sources WHERE id=?").bind(inserted.meta.last_row_id).first();
     }
     if(!source)return json({success:false,error:"Unable to initialize GitHub Issues source"},500,{"Cache-Control":"no-store"});
     /** @type {Record<string, any>} */
     let config={};try{config=JSON.parse(source.config||"{}")}catch{config={}}
     const repositories=Array.isArray(config.repositories)?[...new Set(config.repositories.map(x=>String(x||"").trim().toLowerCase()).filter(Boolean))]:[];
     if(!repositories.length)return json({success:false,error:'GitHub source is ready but no repositories are configured. Edit its Configuration JSON to {"repositories":["owner/repo"]}; use up to 5 public repositories.'},400,{"Cache-Control":"no-store"});
     if(repositories.length>5||repositories.some(x=>!/^[-a-z0-9_.]+\/[-a-z0-9_.]+$/i.test(x)))return json({success:false,error:"Configure 1–5 valid public repository names in owner/repo format."},400,{"Cache-Control":"no-store"});
     const now=new Date(),nowIso=now.toISOString();
     const since=config.last_collected_at&&Number.isFinite(Date.parse(config.last_collected_at))?new Date(config.last_collected_at):new Date(now.getTime()-7*86400000);
     let found=0,insertedCount=0,duplicates=0,hasMore=false,rateRemaining=null;
     for(const repository of repositories){
      const apiUrl=new URL("https://api.github.com/repos/"+repository+"/issues");
      apiUrl.searchParams.set("state","all");
      apiUrl.searchParams.set("sort","updated");
      apiUrl.searchParams.set("direction","desc");
      apiUrl.searchParams.set("per_page","50");
      apiUrl.searchParams.set("since",since.toISOString());
      const response=await fetch(apiUrl.toString(),{headers:{"Accept":"application/vnd.github+json","User-Agent":"GlobalToolRadar/1.0 (public issue metadata collector)","X-GitHub-Api-Version":"2022-11-28",...(env.GITHUB_TOKEN?{Authorization:"Bearer "+env.GITHUB_TOKEN}:{})}});
      rateRemaining=response.headers.get("x-ratelimit-remaining")??rateRemaining;
      if(!response.ok){
       const detail=(await response.text()).slice(0,1200);
       const limited=response.status===429||(response.status===403&&(response.headers.get("x-ratelimit-remaining")==="0"||response.headers.has("retry-after")||/rate limit|secondary rate limit|abuse detection/i.test(detail)));
       return json({success:false,error:limited?"GitHub API rate limit reached; stop collection and wait for the reset.":"GitHub API returned HTTP "+response.status,api_error_detail:detail,rate_limit_remaining:rateRemaining,rate_limit_reset:response.headers.get("x-ratelimit-reset")},limited?429:502,{"Cache-Control":"no-store"});
      }
      const items=await response.json();
      if(!Array.isArray(items))return json({success:false,error:"GitHub API returned an unexpected response"},502,{"Cache-Control":"no-store"});
      found+=items.length;
      if(/rel="next"/.test(response.headers.get("Link")||""))hasMore=true;
      for(const item of items){
       if(item.pull_request||!Number.isInteger(item.id)||!Number.isInteger(item.number)||!item.title||!item.html_url)continue;
       const externalId="github:"+repository+"#"+item.number;
       const exists=await env.DB.prepare("SELECT id FROM raw_items WHERE source_id=? AND external_id=? LIMIT 1").bind(source.id,externalId).first();
       if(exists){duplicates++;continue;}
       const user=item.user||{},labels=Array.isArray(item.labels)?item.labels.map(x=>typeof x==="string"?x:String(x?.name||"")).filter(Boolean):[];
       const metadata={test_data:false,platform:"GitHub",repository,issue_id:item.id,issue_number:item.number,issue_url:item.html_url,author_login:user.login||"Unknown",author_profile_url:user.html_url||null,updated_at:item.updated_at||null,state:item.state||"unknown",labels,comment_count:Number(item.comments||0),api:"GitHub REST API 2022-11-28",attribution_required:true,attribution_text:"GitHub Issue from "+repository+"; original issue and author linked in source metadata.",content_rights_note:"Issue body was not collected. A repository code license does not automatically establish a license for issue text; link to the original issue and obtain permission or a clear license before reproducing user-generated text."};
       const summary=["Repository: "+repository,"Issue: #"+item.number,"State: "+String(item.state||"unknown"),"Labels: "+labels.join(", "),"Comments: "+Number(item.comments||0)].join("\n");
       await env.DB.prepare("INSERT INTO raw_items (source_id,external_id,title,content,item_url,author,published_at,collected_at,metadata,processing_status) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(source.id,externalId,String(item.title).slice(0,1000),summary,item.html_url,String(user.login||"").slice(0,250),item.created_at||nowIso,nowIso,JSON.stringify(metadata),"pending").run();
       insertedCount++;
      }
     }
     config.repositories=repositories;
     config.last_collected_at=nowIso;
     config.last_collection_finished_at=nowIso;
     config.last_found=found;
     config.last_inserted=insertedCount;
     config.last_rate_limit_remaining=rateRemaining===null?null:Number(rateRemaining);
     await env.DB.prepare("UPDATE sources SET config=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(JSON.stringify(config),source.id).run();
     let autoReview=null,autoReviewError=null;
     if(insertedCount>0){try{autoReview=await runRuleBasedAutoReview(env)}catch(reviewError){autoReviewError=String(reviewError?.message||reviewError).slice(0,500);console.error("Post-collection auto-review failed:",reviewError)}}
     return json({success:true,repositories:repositories.length,found,inserted:insertedCount,duplicates,has_more:hasMore,rate_limit_remaining:rateRemaining===null?null:Number(rateRemaining),source_id:source.id,auto_review:autoReview,auto_review_error:autoReviewError},200,{"Cache-Control":"no-store"});
    }catch(e){
     console.error("GitHub Issues collection error:",e);
     return json({success:false,error:"Unable to collect GitHub Issues"},500,{"Cache-Control":"no-store"});
    }
   }
   if(path==="/api/admin/collect-stackexchange"&&method==="POST"){
    try {
     const sourceName="Stack Overflow - Official API";
     /** @type {any} */
     let source=await env.DB.prepare("SELECT id,config FROM sources WHERE name=? AND platform=? LIMIT 1").bind(sourceName,"Stack Exchange").first();
     if(!source){
      const inserted=await env.DB.prepare("INSERT INTO sources (name,platform,source_url,source_type,is_active,config) VALUES (?,?,?,?,?,?)").bind(sourceName,"Stack Exchange","https://api.stackexchange.com/2.3/questions","api",1,JSON.stringify({site:"stackoverflow"})).run();
      source=await env.DB.prepare("SELECT id,config FROM sources WHERE id=?").bind(inserted.meta.last_row_id).first();
     }
     if(!source) return json({success:false,error:"Unable to initialize Stack Overflow source"},500,{"Cache-Control":"no-store"});
     /** @type {Record<string, any>} */
     let config={};
     try{config=JSON.parse(source.config||"{}")}catch{config={}}
     const now=Math.floor(Date.now()/1000);
     if(Number(config.backoff_until)>now) return json({success:false,error:"Stack Exchange API backoff is active until "+new Date(Number(config.backoff_until)*1000).toISOString()},429,{"Cache-Control":"no-store"});
     const fromdate=Number.isInteger(config.last_collected_at)?config.last_collected_at:now-7*86400;
     const apiUrl=new URL("https://api.stackexchange.com/2.3/questions");
     apiUrl.searchParams.set("site","stackoverflow");
     apiUrl.searchParams.set("order","desc");
     apiUrl.searchParams.set("sort","creation");
     apiUrl.searchParams.set("pagesize","50");
     apiUrl.searchParams.set("fromdate",String(fromdate));
     const response=await fetch(apiUrl.toString(),{headers:{"Accept":"application/json","User-Agent":"GlobalToolRadar/1.0 (public question metadata collector)"}});
     if(!response.ok){const errorBody=await response.text();return json({success:false,error:"Stack Exchange API returned HTTP "+response.status,api_error_detail:errorBody.slice(0,1200)},502,{"Cache-Control":"no-store"});}
     const payload=await response.json();
     if(payload.error_id) return json({success:false,error:"Stack Exchange API error: "+String(payload.error_name||payload.error_message||payload.error_id)},502,{"Cache-Control":"no-store"});
     if(Number(payload.backoff)>0){config.backoff_until=now+Number(payload.backoff);await env.DB.prepare("UPDATE sources SET config=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(JSON.stringify(config),source.id).run();return json({success:false,error:"Stack Exchange API requested a backoff. Retry after "+new Date(config.backoff_until*1000).toISOString()},429,{"Cache-Control":"no-store"});}
     const items=Array.isArray(payload.items)?payload.items:[];
     let insertedCount=0,duplicates=0,maxCreation=Number(config.last_collected_at)||0;
     for(const item of items){
      if(!Number.isInteger(item.question_id)||!item.title||!item.link) continue;
      const exists=await env.DB.prepare("SELECT id FROM raw_items WHERE source_id=? AND external_id=? LIMIT 1").bind(source.id,"stackoverflow:"+item.question_id).first();
      if(exists){duplicates++;maxCreation=Math.max(maxCreation,Number(item.creation_date)||0);continue;}
      const created=Number(item.creation_date)||now;
      const license=created>=1525219200?"CC BY-SA 4.0":(created>=1302220800?"CC BY-SA 3.0":"CC BY-SA 2.5");
      const owner=item.owner||{};
      const tags=Array.isArray(item.tags)?item.tags:[];
      const content=["Tags: "+tags.join(", "),"Score: "+Number(item.score||0),"Answers: "+Number(item.answer_count||0),"Answered: "+(item.is_answered?"yes":"no")].join("\n");
      const metadata={test_data:false,platform:"Stack Exchange",site:"stackoverflow",question_id:item.question_id,question_url:item.link,author_name:owner.display_name||"Unknown",author_profile_url:owner.link||null,tags,score:Number(item.score||0),answer_count:Number(item.answer_count||0),is_answered:Boolean(item.is_answered),license,attribution_required:true,attribution_text:"Content from Stack Overflow; question by "+(owner.display_name||"Unknown")+", licensed under "+license+".",api:"Stack Exchange API v2.3"};
      await env.DB.prepare("INSERT INTO raw_items (source_id,external_id,title,content,item_url,author,published_at,collected_at,metadata,processing_status) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(source.id,"stackoverflow:"+item.question_id,String(item.title).slice(0,1000),content,item.link,String(owner.display_name||"").slice(0,250),new Date(created*1000).toISOString(),new Date().toISOString(),JSON.stringify(metadata),"pending").run();
      insertedCount++;
      maxCreation=Math.max(maxCreation,created);
     }
     config.site="stackoverflow";
     config.last_collected_at=maxCreation||now;
     config.last_collection_finished_at=now;
     config.last_quota_remaining=Number.isFinite(Number(payload.quota_remaining))?Number(payload.quota_remaining):null;
     delete config.backoff_until;
     await env.DB.prepare("UPDATE sources SET config=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(JSON.stringify(config),source.id).run();
     return json({success:true,found:items.length,inserted:insertedCount,duplicates,quota_remaining:payload.quota_remaining??null,has_more:Boolean(payload.has_more),source_id:source.id},200,{"Cache-Control":"no-store"});
    } catch(e) {
     console.error("Stack Exchange collection error:",e);
     return json({success:false,error:"Unable to collect Stack Overflow questions"},500,{"Cache-Control":"no-store"});
    }
   }
   if(path==="/api/admin/process-pending"&&method==="POST"){
    try {
     const pending = await env.DB.prepare(
      "SELECT id,title,content,metadata FROM raw_items WHERE processing_status='pending' AND json_valid(metadata) AND json_extract(metadata,'$.test_data')=1 ORDER BY id ASC LIMIT 50"
     ).all();
     let processed=0,failed=0,skipped=0;
     for (const item of pending.results || []) {
      try {
       const existing = await env.DB.prepare("SELECT id FROM needs WHERE raw_item_id=? LIMIT 1").bind(item.id).first();
       if (existing) {
        await env.DB.prepare("UPDATE raw_items SET processing_status='processed' WHERE id=?").bind(item.id).run();
        skipped++;
        continue;
       }
       const classified = classifyDemoItem(item);
       if (!classified) {
        await env.DB.prepare("UPDATE raw_items SET processing_status='skipped' WHERE id=?").bind(item.id).run();
        skipped++;
        continue;
       }
       await env.DB.prepare(
        "INSERT INTO needs (raw_item_id,title,description,category,problem,target_audience,frequency_score,demand_score,urgency_score,status) VALUES (?,?,?,?,?,?,?,?,?,?)"
       ).bind(
        item.id, classified.title, classified.description, classified.category,
        classified.problem, classified.target_audience, classified.frequency_score,
        classified.demand_score, classified.urgency_score, "reviewing"
       ).run();
       await env.DB.prepare("UPDATE raw_items SET processing_status='processed' WHERE id=?").bind(item.id).run();
       processed++;
      } catch (itemError) {
       console.error("Demo item processing failed:", item.id, itemError);
       try {
        await env.DB.prepare("UPDATE raw_items SET processing_status='failed' WHERE id=?").bind(item.id).run();
       } catch (statusError) {
        console.error("Unable to mark demo item failed:", item.id, statusError);
       }
       failed++;
      }
     }
     const totalResult = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM raw_items r INNER JOIN needs n ON n.raw_item_id=r.id WHERE json_valid(r.metadata) AND json_extract(r.metadata,'$.test_data')=1 AND r.processing_status='processed'"
     ).first();
     const total_processed = Number(totalResult?.n || 0);
     return json({success:true,found:(pending.results||[]).length,processed,failed,skipped,total_processed},200,{"Cache-Control":"no-store"});
    } catch(e) {
     console.error("Demo processing error:",e);
     return json({success:false,error:"Unable to process demo items"},500,{"Cache-Control":"no-store"});
    }
   }
   if(path==="/api/admin/overview"&&method==="GET"){
    try{const names=["sources","raw_items","needs","opportunities","trends","collection_runs"];const counts={};for(const name of names){const r=await env.DB.prepare("SELECT COUNT(*) AS n FROM "+name).first();counts[name]=r?.n||0}
     const statuses=await env.DB.prepare("SELECT status,COUNT(*) AS n FROM needs GROUP BY status").all();return json({success:true,counts,need_statuses:statuses.results},200,{"Cache-Control":"no-store"});
    }catch(e){console.error(e);return json({success:false,error:"Unable to load overview"},500)}
   }
   if(path==="/api/admin/sources"&&method==="GET"){
    try{const r=await env.DB.prepare("SELECT id,name,platform,source_url,source_type,is_active,config,created_at,updated_at FROM sources ORDER BY created_at DESC,id DESC LIMIT 500").all();return json({success:true,data:r.results},200,{"Cache-Control":"no-store"})}
    catch(e){console.error(e);return json({success:false,error:"Unable to retrieve sources"},500)}
   }
   if(path==="/api/admin/sources"&&method==="POST"){
    try{const b=await request.json();if(typeof b.name!=="string"||!b.name.trim()||b.name.length>200||typeof b.platform!=="string"||!b.platform.trim()||b.platform.length>100)return json({success:false,error:"Name and platform are required"},400);
     const active=Number(b.is_active)===0?0:1;const r=await env.DB.prepare("INSERT INTO sources (name,platform,source_url,source_type,is_active,config) VALUES (?,?,?,?,?,?)").bind(b.name.trim(),b.platform.trim(),String(b.source_url||"").slice(0,2000),String(b.source_type||"other").slice(0,100),active,String(b.config||"").slice(0,10000)).run();
     return json({success:true,id:r.meta?.last_row_id},201,{"Cache-Control":"no-store"});
    }catch(e){console.error(e);return json({success:false,error:"Unable to create source"},500)}
   }
   const sourceMatch=path.match(/^\/api\/admin\/sources\/(\d+)$/);
   if(sourceMatch&&method==="GET"){const r=await env.DB.prepare("SELECT * FROM sources WHERE id=?").bind(Number(sourceMatch[1])).first();return r?json({success:true,data:r},200,{"Cache-Control":"no-store"}):json({success:false,error:"Source not found"},404)}
   if(sourceMatch&&method==="PATCH"){
    try{const id=Number(sourceMatch[1]),b=await request.json(),allowed=["name","platform","source_url","source_type","config","is_active"],sets=[],args=[];
     for(const k of allowed){if(!(k in b))continue;let v=b[k];
      if(k==="name"||k==="platform"){if(typeof v!=="string"||!v.trim()||v.length>(k==="name"?200:100))return json({success:false,error:"Invalid "+k},400);v=v.trim()}
      if(k==="source_url")v=String(v||"").slice(0,2000);if(k==="source_type")v=String(v||"other").slice(0,100);if(k==="config")v=String(v||"").slice(0,10000);
      if(k==="is_active"){v=Number(v);if(v!==0&&v!==1)return json({success:false,error:"is_active must be 0 or 1"},400)}
      sets.push(k+"=?");args.push(v)
     }
     if(!sets.length)return json({success:false,error:"No valid fields supplied"},400);sets.push("updated_at=CURRENT_TIMESTAMP");args.push(id);
     const r=await env.DB.prepare("UPDATE sources SET "+sets.join(",")+" WHERE id=?").bind(...args).run();if(!r.meta?.changes)return json({success:false,error:"Source not found"},404);
     return json({success:true,id},200,{"Cache-Control":"no-store"});
    }catch(e){console.error(e);return json({success:false,error:"Unable to update source"},500)}
   }
   if(path==="/api/admin/raw-items"&&method==="GET"){
    try{const kind=url.searchParams.get("kind")||"",status=url.searchParams.get("status")||"",sourceId=url.searchParams.get("source_id")||"",q=(url.searchParams.get("q")||"").slice(0,150);if(kind&&!["real","demo"].includes(kind))return json({success:false,error:"Invalid data type"},400);if(status&&!["pending","processed","failed"].includes(status))return json({success:false,error:"Invalid processing status"},400);const reviewStatus=url.searchParams.get("review_status")||"",category=url.searchParams.get("category")||"",signalType=url.searchParams.get("signal_type")||"",confidenceRaw=url.searchParams.get("confidence_min")||"",screeningStatus=url.searchParams.get("screening_status")||"",similarityStatus=url.searchParams.get("similarity_status")||"",clusterStatus=url.searchParams.get("cluster_status")||"";if(reviewStatus&&!["unreviewed","accepted","rejected","duplicate"].includes(reviewStatus))return json({success:false,error:"Invalid review status"},400);if(category&&!["email_communication","document_tools","task_management","automation_ai","collaboration","developer_tools","other"].includes(category))return json({success:false,error:"Invalid screening category"},400);if(signalType&&!["user_problem","feature_request","bug_report","technical_maintenance","low_relevance"].includes(signalType))return json({success:false,error:"Invalid signal type"},400);const confidenceMin=confidenceRaw===""?null:Number(confidenceRaw);if(confidenceMin!==null&&(!Number.isFinite(confidenceMin)||confidenceMin<0||confidenceMin>1))return json({success:false,error:"Invalid confidence threshold"},400);if(screeningStatus&&!["screened","unscreened"].includes(screeningStatus))return json({success:false,error:"Invalid screening status"},400);if(similarityStatus&&similarityStatus!=="potential_duplicates")return json({success:false,error:"Invalid similarity status"},400);if(clusterStatus&&clusterStatus!=="candidate")return json({success:false,error:"Invalid cluster status"},400);let sql="SELECT r.id,r.title,r.author,r.published_at,r.collected_at,r.processing_status,r.review_status,r.item_url,s.name AS source_name,s.platform,CASE WHEN json_valid(r.metadata) AND json_extract(r.metadata,'$.test_data')=1 THEN 1 ELSE 0 END AS is_demo,json_extract(r.metadata,'$.screening.category') AS screening_category,json_extract(r.metadata,'$.screening.confidence') AS screening_confidence,json_extract(r.metadata,'$.screening.signal_type') AS screening_signal_type,json_extract(r.metadata,'$.similarity_review.candidates') AS similarity_candidates,json_extract(r.metadata,'$.similarity_review.status') AS similarity_status,json_extract(r.metadata,'$.problem_cluster') AS problem_cluster FROM raw_items r LEFT JOIN sources s ON s.id=r.source_id WHERE 1=1",args=[];if(kind==="demo")sql+=" AND json_valid(r.metadata) AND json_extract(r.metadata,'$.test_data')=1";if(kind==="real")sql+=" AND (NOT json_valid(r.metadata) OR COALESCE(json_extract(r.metadata,'$.test_data'),0)<>1)";if(status){sql+=" AND r.processing_status=?";args.push(status)}if(reviewStatus){sql+=" AND r.review_status=? AND (NOT json_valid(r.metadata) OR COALESCE(json_extract(r.metadata,'$.test_data'),0)<>1)";args.push(reviewStatus)}if(category){sql+=" AND json_valid(r.metadata) AND json_extract(r.metadata,'$.screening.category')=?";args.push(category)}if(signalType){sql+=" AND json_valid(r.metadata) AND json_extract(r.metadata,'$.screening.signal_type')=?";args.push(signalType)}if(confidenceMin!==null){sql+=" AND json_valid(r.metadata) AND CAST(json_extract(r.metadata,'$.screening.confidence') AS REAL)>=?";args.push(confidenceMin)}if(screeningStatus==="screened"){sql+=" AND json_valid(r.metadata) AND json_extract(r.metadata,'$.screening.version') IS NOT NULL"}if(screeningStatus==="unscreened"){sql+=" AND (NOT json_valid(r.metadata) OR json_extract(r.metadata,'$.screening.version') IS NULL)"}if(similarityStatus==="potential_duplicates"){sql+=" AND json_valid(r.metadata) AND json_extract(r.metadata,'$.similarity_review.status')='potential_duplicates'"}if(clusterStatus==="candidate"){sql+=" AND json_valid(r.metadata) AND json_extract(r.metadata,'$.problem_cluster.status')='candidate'"}if(sourceId){const n=Number(sourceId);if(!Number.isInteger(n)||n<1)return json({success:false,error:"Invalid source_id"},400);sql+=" AND r.source_id=?";args.push(n)}if(q){sql+=" AND (r.title LIKE ? OR r.content LIKE ?)";args.push("%"+q+"%","%"+q+"%")}sql+=" ORDER BY r.collected_at DESC,r.id DESC LIMIT 200";const [items,sources]=await Promise.all([env.DB.prepare(sql).bind(...args).all(),env.DB.prepare("SELECT id,name FROM sources ORDER BY name").all()]);return json({success:true,data:items.results,sources:sources.results},200,{"Cache-Control":"no-store"})}catch(e){console.error(e);return json({success:false,error:"Unable to retrieve raw items"},500)}
   }
   const rawItemMatch=path.match(/^\/api\/admin\/raw-items\/(\d+)$/);
   if(rawItemMatch&&method==="GET"){try{const r=await env.DB.prepare("SELECT r.id,r.title,r.content,r.author,r.published_at,r.collected_at,r.processing_status,r.item_url,r.metadata,r.review_status,r.review_note,r.reviewed_at,(SELECT n.id FROM needs n WHERE n.raw_item_id=r.id LIMIT 1) AS linked_need_id,s.name AS source_name,s.platform,CASE WHEN json_valid(r.metadata) AND json_extract(r.metadata,'$.test_data')=1 THEN 1 ELSE 0 END AS is_demo FROM raw_items r LEFT JOIN sources s ON s.id=r.source_id WHERE r.id=?").bind(Number(rawItemMatch[1])).first();if(!r)return json({success:false,error:"Raw item not found"},404);let metadata={};try{metadata=r.metadata?JSON.parse(r.metadata):{}}catch{}return json({success:true,data:{...r,metadata}},200,{"Cache-Control":"no-store"})}catch(e){console.error(e);return json({success:false,error:"Unable to retrieve raw item"},500)}}
   if(rawItemMatch&&method==="PATCH"){try{const id=Number(rawItemMatch[1]),b=await request.json(),status=String(b.review_status||""),note=String(b.review_note||"").slice(0,3000);if(!["unreviewed","accepted","rejected","duplicate"].includes(status))return json({success:false,error:"Invalid review status"},400);const item=await env.DB.prepare("SELECT id,metadata FROM raw_items WHERE id=?").bind(id).first();if(!item)return json({success:false,error:"Raw item not found"},404);let meta={};try{meta=item.metadata?JSON.parse(item.metadata):{}}catch{}if(meta.test_data===true||meta.test_data===1)return json({success:false,error:"DEMO items cannot be reviewed as real data"},403);const result=await env.DB.prepare("UPDATE raw_items SET review_status=?,review_note=?,reviewed_at=CASE WHEN ?='unreviewed' THEN NULL ELSE CURRENT_TIMESTAMP END WHERE id=?").bind(status,note||null,status,id).run();if(!result.meta?.changes)return json({success:false,error:"Raw item not found"},404);return json({success:true,id,review_status:status},200,{"Cache-Control":"no-store"})}catch(e){console.error(e);return json({success:false,error:"Unable to update raw item review"},500)}}
   if(rawItemMatch&&method==="POST"){try{const id=Number(rawItemMatch[1]),item=await env.DB.prepare("SELECT id,title,content,metadata,review_status FROM raw_items WHERE id=?").bind(id).first();if(!item)return json({success:false,error:"Raw item not found"},404);let meta={};try{meta=item.metadata?JSON.parse(item.metadata):{}}catch{}if(meta.test_data===true||meta.test_data===1)return json({success:false,error:"DEMO items cannot create real Needs"},403);if(item.review_status!=="accepted")return json({success:false,error:"Only accepted real items can create a Need draft"},409);const description=("Manually accepted source item. Review the original source and metadata before validation.\n\n"+String(item.content||"")).slice(0,10000);const result=await env.DB.prepare("INSERT INTO needs (raw_item_id,title,description,category,problem,target_audience,frequency_score,demand_score,urgency_score,status) SELECT r.id,r.title,?,'',?,'',0,0,0,'new' FROM raw_items r WHERE r.id=? AND r.review_status='accepted' AND (NOT json_valid(r.metadata) OR COALESCE(json_extract(r.metadata,'$.test_data'),0)<>1) AND NOT EXISTS (SELECT 1 FROM needs n WHERE n.raw_item_id=r.id)").bind(description,String(item.content||"").slice(0,10000),id).run();if(!result.meta?.changes){const existing=await env.DB.prepare("SELECT id FROM needs WHERE raw_item_id=? LIMIT 1").bind(id).first();if(existing)return json({success:true,id:existing.id,already_exists:true},200,{"Cache-Control":"no-store"});return json({success:false,error:"Item is no longer accepted or cannot create a Need"},409)}return json({success:true,id:result.meta?.last_row_id,status:"new"},201,{"Cache-Control":"no-store"})}catch(e){console.error(e);return json({success:false,error:"Unable to create Need draft"},500)}}

   if(path==="/api/admin/needs"&&method==="GET"){
    try{const status=url.searchParams.get("status")||"",q=(url.searchParams.get("q")||"").slice(0,150);let sql="SELECT n.id,n.raw_item_id,n.title,n.description,n.category,n.problem,n.target_audience,n.frequency_score,n.demand_score,n.urgency_score,n.status,n.created_at,n.updated_at,CASE WHEN r.id IS NOT NULL AND json_valid(r.metadata) AND json_extract(r.metadata,'$.test_data')=1 THEN 1 ELSE 0 END AS is_demo FROM needs n LEFT JOIN raw_items r ON r.id=n.raw_item_id WHERE 1=1",args=[];
     if(status){if(!NEED_STATUSES.includes(status))return json({success:false,error:"Invalid status"},400);sql+=" AND n.status=?";args.push(status)}
     if(q){sql+=" AND (n.title LIKE ? OR n.description LIKE ?)";args.push("%"+q+"%","%"+q+"%")}
     sql+=" ORDER BY n.created_at DESC,n.id DESC LIMIT 200";const r=await env.DB.prepare(sql).bind(...args).all();return json({success:true,data:r.results},200,{"Cache-Control":"no-store"});
    }catch(e){console.error(e);return json({success:false,error:"Unable to retrieve needs"},500)}
   }
   if(path==="/api/admin/needs"&&method==="POST"){
    try{
     const b=await request.json();if(typeof b.title!=="string"||!b.title.trim()||b.title.length>250)return json({success:false,error:"A title of 1–250 characters is required"},400);
     const status="new",score=k=>Number.isFinite(Number(b[k]))?Math.max(0,Math.min(100,Number(b[k]))):0;
     const values={frequency_score:score("frequency_score"),demand_score:score("demand_score"),urgency_score:score("urgency_score")},rationaleKeys={frequency_score:"frequency_rationale",demand_score:"demand_rationale",urgency_score:"urgency_rationale"},rationale={};
     for(const k of Object.keys(values)){if(values[k]!==0){const rk=rationaleKeys[k],v=typeof b[rk]==="string"?b[rk].trim():"";if(v.length<10||v.length>2000)return json({success:false,error:rk+" is required (10–2000 characters) when setting "+k},400);rationale[rk]=v}}
     const insert=env.DB.prepare("INSERT INTO needs (title,description,category,problem,target_audience,frequency_score,demand_score,urgency_score,status) VALUES (?,?,?,?,?,?,?,?,?)").bind(b.title.trim(),String(b.description||"").slice(0,10000),String(b.category||"").slice(0,120),String(b.problem||"").slice(0,10000),String(b.target_audience||"").slice(0,250),values.frequency_score,values.demand_score,values.urgency_score,status);
     let id;
     if(Object.values(values).some(v=>v!==0)){
      const history=env.DB.prepare("INSERT INTO need_score_history (need_id,previous_frequency_score,previous_demand_score,previous_urgency_score,new_frequency_score,new_demand_score,new_urgency_score,frequency_rationale,demand_rationale,urgency_rationale,scored_by) SELECT last_insert_rowid(),0,0,0,?,?,?,?,?,?,?").bind(values.frequency_score,values.demand_score,values.urgency_score,rationale.frequency_rationale||null,rationale.demand_rationale||null,rationale.urgency_rationale||null,"authenticated_admin_session");
      const results=await env.DB.batch([insert,history]);id=results[0]?.meta?.last_row_id;
     }else{const r=await insert.run();id=r.meta?.last_row_id}
     return json({success:true,id},201,{"Cache-Control":"no-store"});
    }catch(e){console.error(e);return json({success:false,error:"Unable to create need"},500)}
   }
   const createOpportunityMatch=path.match(/^\/api\/admin\/needs\/(\d+)\/opportunity$/);
   if(createOpportunityMatch&&method==="POST"){
    try{
     const needId=Number(createOpportunityMatch[1]);
     const need=await env.DB.prepare("SELECT n.id,n.title,n.description,n.status,n.raw_item_id,r.metadata AS raw_metadata,r.review_status AS raw_review_status FROM needs n LEFT JOIN raw_items r ON r.id=n.raw_item_id WHERE n.id=?").bind(needId).first();
     if(!need)return json({success:false,error:"Need not found"},404);
     if(need.status!=="validated")return json({success:false,error:"Only validated Needs can create an Opportunity"},409);
     if(need.raw_item_id!==null&&need.raw_item_id!==undefined){
      let meta={};try{meta=need.raw_metadata?JSON.parse(need.raw_metadata):{}}catch{}
      if(meta.test_data===true||meta.test_data===1)return json({success:false,error:"DEMO-derived Needs cannot create real Opportunities"},403);
      if(need.raw_review_status!=="accepted")return json({success:false,error:"The source Raw Item must remain accepted"},409);
     }
     const existing=await env.DB.prepare("SELECT id FROM opportunities WHERE need_id=? LIMIT 1").bind(needId).first();
     if(existing)return json({success:true,id:existing.id,already_exists:true},200,{"Cache-Control":"no-store"});
     const score=Number((100/3).toFixed(2));
     const result=await env.DB.prepare("INSERT INTO opportunities (need_id,title,description,product_type,target_market,competition_score,feasibility_score,monetization_score,opportunity_score,recommendation,status) SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM opportunities WHERE need_id=?)").bind(needId,need.title,need.description||"","","",0,0,0,score,"","draft",needId).run();
     if(!result.meta?.changes){const duplicate=await env.DB.prepare("SELECT id FROM opportunities WHERE need_id=? LIMIT 1").bind(needId).first();if(duplicate)return json({success:true,id:duplicate.id,already_exists:true},200,{"Cache-Control":"no-store"});return json({success:false,error:"Unable to create Opportunity for this Need"},409)}
     return json({success:true,id:result.meta?.last_row_id,status:"draft"},201,{"Cache-Control":"no-store"});
    }catch(e){console.error("Opportunity creation failed:",e);return json({success:false,error:"Unable to create Opportunity draft"},500)}
   }
   if(path==="/api/admin/opportunities"&&method==="GET"){
    try{const status=url.searchParams.get("status")||"",q=(url.searchParams.get("q")||"").slice(0,150);if(status&&!["draft","reviewing","approved","rejected"].includes(status))return json({success:false,error:"Invalid Opportunity status"},400);let sql="SELECT o.*,n.title AS need_title FROM opportunities o LEFT JOIN needs n ON n.id=o.need_id WHERE 1=1",args=[];if(status){sql+=" AND o.status=?";args.push(status)}if(q){sql+=" AND (o.title LIKE ? OR o.description LIKE ? OR n.title LIKE ?)";args.push("%"+q+"%","%"+q+"%","%"+q+"%")}sql+=" ORDER BY o.created_at DESC,o.id DESC LIMIT 200";const r=await env.DB.prepare(sql).bind(...args).all();return json({success:true,data:r.results},200,{"Cache-Control":"no-store"})}catch(e){console.error(e);return json({success:false,error:"Unable to retrieve Opportunities"},500)}
   }
   const opportunityMatch=path.match(/^\/api\/admin\/opportunities\/(\d+)$/);
   if(opportunityMatch&&method==="GET"){try{const r=await env.DB.prepare("SELECT o.*,n.title AS need_title FROM opportunities o LEFT JOIN needs n ON n.id=o.need_id WHERE o.id=?").bind(Number(opportunityMatch[1])).first();return r?json({success:true,data:r},200,{"Cache-Control":"no-store"}):json({success:false,error:"Opportunity not found"},404)}catch(e){console.error(e);return json({success:false,error:"Unable to retrieve Opportunity"},500)}}
   if(opportunityMatch&&method==="PATCH"){
    try{const id=Number(opportunityMatch[1]),b=await request.json(),allowed=["title","description","product_type","target_market","competition_score","feasibility_score","monetization_score","recommendation","status"],sets=[],args=[];const statusValues=["draft","reviewing","approved","rejected"];
     for(const k of allowed){if(!(k in b))continue;let v=b[k];if(k==="title"){if(typeof v!=="string"||!v.trim()||v.length>250)return json({success:false,error:"Invalid Opportunity title"},400);v=v.trim()}if(k==="status"&&!statusValues.includes(v))return json({success:false,error:"Invalid Opportunity status"},400);if(["description","recommendation"].includes(k))v=String(v||"").slice(0,10000);if(k==="product_type")v=String(v||"").slice(0,120);if(k==="target_market")v=String(v||"").slice(0,250);if(["competition_score","feasibility_score","monetization_score"].includes(k)){v=Number(v);if(!Number.isFinite(v)||v<0||v>100)return json({success:false,error:k+" must be between 0 and 100"},400)}sets.push(k+"=?");args.push(v)}
     if(!sets.length)return json({success:false,error:"No valid fields supplied"},400);
     const existing=await env.DB.prepare("SELECT id,status FROM opportunities WHERE id=?").bind(id).first();if(!existing)return json({success:false,error:"Opportunity not found"},404);if("status" in b){const currentStatus=existing.status,nextStatus=b.status;if(nextStatus==="reviewing"&&currentStatus!=="draft"&&currentStatus!=="reviewing")return json({success:false,error:"Only draft Opportunities can enter review"},409);if((nextStatus==="approved"||nextStatus==="rejected")&&currentStatus!=="reviewing"&&currentStatus!==nextStatus)return json({success:false,error:"Opportunity must be under review before approval or rejection"},409)}
     const currentScores=await env.DB.prepare("SELECT competition_score,feasibility_score,monetization_score FROM opportunities WHERE id=?").bind(id).first();const values={competition_score:Number(currentScores.competition_score),feasibility_score:Number(currentScores.feasibility_score),monetization_score:Number(currentScores.monetization_score)};for(const k of Object.keys(values)){if(k in b)values[k]=Number(b[k])}
     const opportunityScore=Number((((100-values.competition_score)+values.feasibility_score+values.monetization_score)/3).toFixed(2));sets.push("opportunity_score=?");args.push(opportunityScore);sets.push("updated_at=CURRENT_TIMESTAMP");args.push(id);
     await env.DB.prepare("UPDATE opportunities SET "+sets.join(",")+" WHERE id=?").bind(...args).run();return json({success:true,id,opportunity_score:opportunityScore},200,{"Cache-Control":"no-store"})
    }catch(e){console.error(e);return json({success:false,error:"Unable to update Opportunity"},500)}
   }
   const scoreHistoryMatch=path.match(/^\/api\/admin\/needs\/(\d+)\/score-history$/);
   if(scoreHistoryMatch&&method==="GET"){
    try{const id=Number(scoreHistoryMatch[1]),need=await env.DB.prepare("SELECT id FROM needs WHERE id=?").bind(id).first();if(!need)return json({success:false,error:"Need not found"},404);const r=await env.DB.prepare("SELECT * FROM need_score_history WHERE need_id=? ORDER BY created_at DESC,id DESC LIMIT 100").bind(id).all();return json({success:true,data:r.results},200,{"Cache-Control":"no-store"})}catch(e){console.error("Need score history retrieval failed:",e);return json({success:false,error:"Unable to retrieve score history"},500)}
   }
   const match=path.match(/^\/api\/admin\/needs\/(\d+)$/);
   if(match&&method==="GET"){const r=await env.DB.prepare("SELECT * FROM needs WHERE id=?").bind(Number(match[1])).first();return r?json({success:true,data:r},200,{"Cache-Control":"no-store"}):json({success:false,error:"Need not found"},404)}
   if(match&&method==="PATCH"){
    try{
     const id=Number(match[1]),b=await request.json(),allowed=["title","description","category","problem","target_audience","frequency_score","demand_score","urgency_score","status"],sets=[],args=[];
     const scoreKeys=["frequency_score","demand_score","urgency_score"],rationaleKeys={frequency_score:"frequency_rationale",demand_score:"demand_rationale",urgency_score:"urgency_rationale"};
     const currentNeed=await env.DB.prepare("SELECT id,status,frequency_score,demand_score,urgency_score FROM needs WHERE id=?").bind(id).first();
     if(!currentNeed)return json({success:false,error:"Need not found"},404);
     const oldScores={frequency_score:Number(currentNeed.frequency_score||0),demand_score:Number(currentNeed.demand_score||0),urgency_score:Number(currentNeed.urgency_score||0)};
     const nextScores={...oldScores},changedScores=[];
     for(const k of allowed){
      if(!(k in b))continue;let v=b[k];
      if(k==="title"){if(typeof v!=="string"||!v.trim()||v.length>250)return json({success:false,error:"Invalid title"},400);v=v.trim()}
      if(k==="status"&&!NEED_STATUSES.includes(v))return json({success:false,error:"Invalid status"},400);
      if(scoreKeys.includes(k)){v=Number(v);if(!Number.isFinite(v)||v<0||v>100)return json({success:false,error:k+" must be between 0 and 100"},400);nextScores[k]=v;if(v!==oldScores[k])changedScores.push(k)}
      if(["description","problem"].includes(k))v=String(v||"").slice(0,10000);
      if(k==="category")v=String(v||"").slice(0,120);if(k==="target_audience")v=String(v||"").slice(0,250);
      sets.push(k+"=?");args.push(v);
     }
     if(!sets.length)return json({success:false,error:"No valid fields supplied"},400);
     const rationale={};
     for(const k of changedScores){const rk=rationaleKeys[k],value=typeof b[rk]==="string"?b[rk].trim():"";if(value.length<10||value.length>2000)return json({success:false,error:rk+" is required (10–2000 characters) when changing "+k},400);rationale[rk]=value}
     if("status" in b){const currentStatus=currentNeed.status,nextStatus=b.status;if(nextStatus==="validated"&&currentStatus!=="reviewing"&&currentStatus!=="validated")return json({success:false,error:"Need must be in reviewing status before validation"},409);if(nextStatus==="rejected"&&currentStatus!=="reviewing"&&currentStatus!=="rejected")return json({success:false,error:"Need must be in reviewing status before rejection"},409);if(nextStatus==="published"&&currentStatus!=="validated"&&currentStatus!=="published")return json({success:false,error:"Only validated Needs can be published"},409)}
     sets.push("updated_at=CURRENT_TIMESTAMP");args.push(id);
     const update=env.DB.prepare("UPDATE needs SET "+sets.join(",")+" WHERE id=?").bind(...args);
     if(changedScores.length){
      const history=env.DB.prepare("INSERT INTO need_score_history (need_id,previous_frequency_score,previous_demand_score,previous_urgency_score,new_frequency_score,new_demand_score,new_urgency_score,frequency_rationale,demand_rationale,urgency_rationale,scored_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)").bind(id,oldScores.frequency_score,oldScores.demand_score,oldScores.urgency_score,nextScores.frequency_score,nextScores.demand_score,nextScores.urgency_score,rationale.frequency_rationale||null,rationale.demand_rationale||null,rationale.urgency_rationale||null,"authenticated_admin_session");
      const results=await env.DB.batch([update,history]);if(!results?.[0]?.meta?.changes)return json({success:false,error:"Need not found"},404);
     }else{const r=await update.run();if(!r.meta?.changes)return json({success:false,error:"Need not found"},404)}
     return json({success:true,id,score_history_recorded:changedScores.length>0,changed_scores:changedScores},200,{"Cache-Control":"no-store"});
    }catch(e){console.error("Need update failed:",e);return json({success:false,error:"Unable to update need"},500)}
   }
      return json({success:false,error:"Not found"},404);
  }
  if(method!=="GET")return json({success:false,error:"Method not allowed"},405);
  if(path==="/api/health"){try{const r=await env.DB.prepare("SELECT 1 AS database_connected").first();return json({success:true,worker:"running",database:r?.database_connected===1?"connected":"error"})}catch(e){console.error(e);return json({success:false,worker:"running",database:"error"},500)}}
  if(path==="/api/tables"){try{const r=await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();return json({success:true,count:r.results.length,tables:r.results.map(x=>x.name)})}catch(e){console.error(e);return json({success:false,error:"Unable to read database tables"},500)}}
  if(path==="/api/needs"){
   try{const pageN=Number(url.searchParams.get("page")||1),limitN=Number(url.searchParams.get("limit")||20);if(!Number.isInteger(pageN)||pageN<1||!Number.isInteger(limitN)||limitN<1)return json({success:false,error:"Invalid page or limit"},400);
    const limit=Math.min(limitN,100),offset=(pageN-1)*limit,count=await env.DB.prepare("SELECT COUNT(*) AS total FROM needs WHERE status='published'").first();
    const r=await env.DB.prepare("SELECT id,title,description,category,problem,target_audience,frequency_score,demand_score,urgency_score,created_at,updated_at FROM needs WHERE status='published' ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?").bind(limit,offset).all();
    const total=count?.total||0;return json({success:true,page:pageN,limit,total,totalPages:Math.ceil(total/limit),data:r.results});
   }catch(e){console.error(e);return json({success:false,error:"Unable to retrieve published needs"},500)}
  }
  return json({success:false,error:"Not found"},404);
 }
};