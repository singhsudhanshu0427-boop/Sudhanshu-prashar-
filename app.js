let token = localStorage.getItem("privachat_token");
let me = JSON.parse(localStorage.getItem("privachat_user") || "null");
let activeUser = null;
let ws = null;

const $ = id => document.getElementById(id);
const api = async (url, options={}) => {
  options.headers = {...(options.headers||{}), ...(token ? {Authorization:`Bearer ${token}`} : {})};
  const r = await fetch(url, options);
  const data = await r.json().catch(()=>({}));
  if (!r.ok) throw new Error(data.error || "Request failed");
  return data;
};

function setAuth(mode){
  const reg = mode === "register";
  $("loginTab").classList.toggle("active", !reg);
  $("registerTab").classList.toggle("active", reg);
  $("email").classList.toggle("hidden", !reg);
  $("username").classList.toggle("hidden", !reg);
  $("login").placeholder = reg ? "Login name" : "Username or email";
  $("authBtn").textContent = reg ? "Create account" : "Login";
  $("authMsg").textContent = "";
}
$("loginTab").onclick=()=>setAuth("login");
$("registerTab").onclick=()=>setAuth("register");

$("authForm").onsubmit = async e => {
  e.preventDefault();
  try {
    const reg = !$("email").classList.contains("hidden");
    const data = await api(reg ? "/api/auth/register" : "/api/auth/login", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify(reg ? {username:$("username").value,email:$("email").value,password:$("password").value}
                                : {login:$("login").value,password:$("password").value})
    });
    token=data.token; me=data.user;
    localStorage.setItem("privachat_token",token);
    localStorage.setItem("privachat_user",JSON.stringify(me));
    boot();
  } catch(e){ $("authMsg").textContent=e.message; }
};

$("logout").onclick=()=>{localStorage.clear(); location.reload()};

function boot(){
  if(!token || !me) return;
  $("authView").classList.add("hidden");
  $("appView").classList.remove("hidden");
  $("logout").classList.remove("hidden");
  $("me").textContent=`@${me.username} · ${me.role}`;
  if(["OWNER","ADMIN"].includes(me.role)) $("adminPanel").classList.remove("hidden");
  connectWS();
  searchUsers();
  loadGroups();
  if(["OWNER","ADMIN"].includes(me.role)) loadAdmin();
}

function connectWS(){
  const proto=location.protocol==="https:"?"wss":"ws";
  ws=new WebSocket(`${proto}://${location.host}/?token=${encodeURIComponent(token)}`);
  ws.onmessage=e=>{
    const d=JSON.parse(e.data);
    if(d.type==="message" && activeUser && d.message.sender_id !== me.id) renderMessage(d.message);
  };
}

async function searchUsers(){
  try{
    const q=$("search").value.replace(/^@/,"");
    const data=await api("/api/users?q="+encodeURIComponent(q));
    $("users").innerHTML=data.users.map(u=>`
      <button class="user" onclick="openChat('${escapeAttr(u.username)}')">
        <span><span class="username">@${escapeHtml(u.username)}</span><br><small>${u.role}</small></span>
        <span class="role">●</span>
      </button>`).join("") || `<small>No users found.</small>`;
  }catch(e){}
}
$("searchBtn").onclick=searchUsers;
$("search").onkeydown=e=>{if(e.key==="Enter")searchUsers()};

window.openChat=async username=>{
  activeUser=username;
  $("chatTitle").textContent="@"+username;
  $("chatSub").textContent="Private conversation";
  $("composer").classList.remove("hidden");
  $("messages").innerHTML="";
  try{
    const data=await api("/api/messages/"+encodeURIComponent(username));
    data.messages.forEach(renderMessage);
    $("messages").scrollTop=$("messages").scrollHeight;
  }catch(e){$("messages").innerHTML=`<div class="empty">${escapeHtml(e.message)}</div>`}
};

function renderMessage(m){
  const div=document.createElement("div");
  div.className="bubble "+(m.sender_id===me.id?"mine":"");
  let content=m.file_name ? `📎 <a href="/api/files/${m.id}" target="_blank" rel="noopener">${escapeHtml(m.file_name)}</a>` : escapeHtml(m.body);
  if(m.one_view) content="👁️ One-view · "+content;
  div.innerHTML=content+`<small>${new Date(m.created_at+"Z").toLocaleString()}</small>`;
  $("messages").appendChild(div);
  $("messages").scrollTop=$("messages").scrollHeight;
}

$("send").onclick=sendMessage;
$("text").onkeydown=e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();sendMessage()}};
async function sendMessage(){
  if(!activeUser) return;
  const text=$("text").value.trim();
  const file=$("file").files[0];
  try{
    if(file){
      const fd=new FormData();
      fd.append("recipientUsername",activeUser);
      fd.append("file",file);
      fd.append("oneView",$("oneView").checked);
      const d=await api("/api/messages/file",{method:"POST",body:fd});
      renderMessage(d.message);
      $("file").value="";
    }else if(text){
      const d=await api("/api/messages",{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({recipientUsername:activeUser,body:text,oneView:$("oneView").checked})});
      renderMessage(d.message);
      $("text").value="";
    }
  }catch(e){alert(e.message)}
}
$("fileBtn").onclick=()=>$("file").click();

$("groupForm").onsubmit=async e=>{
  e.preventDefault();
  try{await api("/api/groups",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name:$("groupName").value})});$("groupName").value="";loadGroups()}catch(e){alert(e.message)}
};
async function loadGroups(){
  try{
    const d=await api("/api/groups");
    $("groups").innerHTML=d.groups.map(g=>`<div class="group">👥 ${escapeHtml(g.name)} <small>#${g.id}</small></div>`).join("");
  }catch(e){}
}

$("autoBtn").onclick=async()=>{
  $("modal").classList.remove("hidden"); await loadRules();
};
$("closeModal").onclick=()=>$("modal").classList.add("hidden");
$("autoForm").onsubmit=async e=>{
  e.preventDefault();
  try{await api("/api/automation",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({keyword:$("keyword").value,reply:$("reply").value})});$("keyword").value="";$("reply").value="";loadRules()}catch(e){alert(e.message)}
};
async function loadRules(){
  try{const d=await api("/api/automation");$("rules").innerHTML=d.rules.map(r=>`<div class="adminrow"><b>${escapeHtml(r.keyword)}</b> → ${escapeHtml(r.reply)}</div>`).join("")}catch(e){}
}

async function loadAdmin(){
  try{
    const d=await api("/api/admin/users");
    $("adminUsers").innerHTML=d.users.map(u=>`
      <div class="adminrow">
        <b>@${escapeHtml(u.username)}</b> <small>${u.role} · ${u.status}</small><br>
        ${u.role!=="OWNER"?`
        <button onclick="moderate(${u.id},'REVIEW')">Review</button>
        <button onclick="moderate(${u.id},'SUSPENDED')">Suspend</button>
        <button onclick="moderate(${u.id},'ACTIVE')">Restore</button>
        ${me.role==="OWNER"&&u.role!=="ADMIN"?`<button onclick="makeAdmin('${escapeAttr(u.username)}')">Make admin</button>`:""}
        ${me.role==="OWNER"&&u.role==="ADMIN"?`<button onclick="removeAdmin(${u.id})">Remove admin</button>`:""}
        <button onclick="moderate(${u.id},'PERMANENT_BANNED')">Permanent ban</button>`:""}
      </div>`).join("");
  }catch(e){}
}
window.moderate=async(id,status)=>{try{await api(`/api/admin/users/${id}/status`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({status})});loadAdmin()}catch(e){alert(e.message)}};
window.makeAdmin=async username=>{try{await api("/api/owner/admin",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username})});loadAdmin()}catch(e){alert(e.message)}};
window.removeAdmin=async id=>{try{await api(`/api/owner/admin/${id}`,{method:"DELETE"});loadAdmin()}catch(e){alert(e.message)}};

function escapeHtml(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function escapeAttr(s){return String(s??"").replace(/'/g,"\\'").replace(/"/g,"&quot;")}
if(token && me) boot();
