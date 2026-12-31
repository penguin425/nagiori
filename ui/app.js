'use strict';

const $ = id => document.getElementById(id);
const all = selector => document.querySelectorAll(selector);
const paths = {
  grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  network:'M9 5a3 3 0 1 0 6 0 3 3 0 1 0-6 0 M2 18a3 3 0 1 0 6 0 3 3 0 1 0-6 0 M16 18a3 3 0 1 0 6 0 3 3 0 1 0-6 0 M6.5 15.5l4-8 M17.5 15.5l-4-8 M8 18h8',
  devices:'M17 7V5H3v12h8 M6 20h5 M8 17v3 M14 10h7v11h-7z M17 18h1',
  sliders:'M3 6h5m4 0h9M3 12h11m4 0h3M3 18h3m4 0h11 M8 6a2 2 0 1 0 4 0 2 2 0 1 0-4 0 M14 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0 M6 18a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
  seal:'M12 2l8 3v6q0 7-8 11Q4 18 4 11V5z M8.5 11.5l2.5 2.5 5-5',
  lock:'M6 10h12a1 1 0 0 1 1 1v9H5v-9a1 1 0 0 1 1-1z M8 10V7a4 4 0 0 1 8 0v3 M12 14v2',
  right:'M9 5l7 7-7 7',
  monitor:'M4 4h16q1 0 1 1v10q0 1-1 1H4q-1 0-1-1V5q0-1 1-1 M8 20h8 M12 16v4',
  laptop:'M5 16V5h14v11 M2 16h20l-2 3H4z',
  server:'M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1',
  refresh:'M20 5v5h-5M4 19v-5h5 M20 10A8 8 0 0 0 5 8M4 14a8 8 0 0 0 15 2',
  search:'M4 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0 M16 15l5 6',
  reset:'M3 5v6h6M3 11a9 9 0 1 1 2 7',
  plus:'M12 4v16 M4 12h16',
  compare:'M3 7h17l-4-4 M21 17H4l4 4',
  download:'M12 3v12 M7 10l5 5 5-5 M4 15v5h16v-5',
  close:'M6 6l12 12M18 6L6 18',
  up:'M5 14l7-7 7 7', down:'M5 10l7 7 7-7',
  edit:'M4 16L17 3l4 4L8 20l-5 1z M14 6l4 4',
  trash:'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7M14 10v7',
  clock:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M12 7v5l4 2',
  layers:'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5 M2 17l10 5 10-5',
  size:'M4 5v14M20 5v14M4 12h16M8 8l-4 4 4 4 M16 8l4 4-4 4',
};
function svg(name, attrs = {}) {
  const element = document.createElementNS('http://www.w3.org/2000/svg',name);
  for (const [key,val] of Object.entries(attrs)) element.setAttribute(key, val);
  return element;
}
function lineIcon(name) {
  return svg('path', {d:paths[name],fill:'none',stroke:'currentColor',
    'stroke-width':'1.75','stroke-linecap':'round','stroke-linejoin':'round'});
}
function icon(name) {
  const result = svg('svg',{viewBox:'0 0 24 24',class:'icon','aria-hidden':'true'});
  result.append(lineIcon(name));
  return result;
}
all('[data-icon]').forEach(el => el.replaceWith(icon(el.dataset.icon)));
function el(tag,cls,text) {
  const elem = document.createElement(tag);
  if (cls) elem.className = cls;
  if (text !== undefined) elem.textContent = String(text);
  return elem;
}
function control(label, symbol, action, cls='icon-btn') {
  const button = el('button',cls);
  button.setAttribute('aria-label',label);
  button.title = label;
  button.append(icon(symbol));
  button.onclick = action;
  return button;
}
function message(id, text='') {
  $(id).textContent = text;
  $(id).hidden = !text;
}

// Bearer credentials stay in this tab and never appear in a request URL.
const storageKey = 'nagiori.ui.token';
const fragment = location.hash.slice(1);
let token = '';
if (fragment) history.replaceState(null,'',location.pathname);
if (/^[a-f0-9]+$/i.test(fragment)) token = fragment;
try {
  if (fragment) {
    if (token) sessionStorage.setItem(storageKey,token);
    else sessionStorage.removeItem(storageKey);
  } else token = sessionStorage.getItem(storageKey) || '';
} catch { /* A private browsing context can still use its initial credential. */ }
const unauthorized = 'Authentication required. Open the full URL printed when the console started.';
async function api(path, body) {
  if (!token) throw new Error(unauthorized);
  const headers = {Authorization:'Bearer ' + token};
  const options = {method:'GET',headers,mode:'same-origin',credentials:'omit',cache:'no-store',redirect:'error'};
  if (body) {
    options.method = 'POST';
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch('/api/' + path,options);
  } catch {
    throw new Error('Cannot reach the local console. Check that the server is running.');
  }
  if (res.status === 401 || res.status === 403) throw new Error(unauthorized);
  if (!res.ok) {
    const details = await res.json().catch(() => ({}));
    throw new Error(details.error || 'The request failed. Reload the configuration and try again.');
  }
  return path === 'export' ? res.blob() : res.json();
}

let data, draft, reviewed, editing, busy = false, diffPage = 0;
let page = 'overview';
function dirty() {
  if (!data) return false;
  const initial = data.network.policy.rules;
  const fields = ['id','action','src','dst','protocol','port'];
  return draft.rules.length !== initial.length ||
    draft.rules.some((rule,i) => fields.some(field => rule[field] !== initial[i][field]));
}
const groups = () => [...new Set(data.network.nodes.flatMap(n => n.groups))].sort();
const expiry = () => new Date(Number(data.expires)*1000);
const countLabel = (count, noun) => count + ' ' + noun + (count === 1 ? '' : 's');
function dateText(date, full=false) {
  return new Intl.DateTimeFormat('en-US', {
    month:'short', day:'numeric', year:'numeric', hour:'2-digit', minute:'2-digit',
    second:full ? '2-digit' : undefined, hourCycle:'h23',
  }).format(date);
}
const profile = () => ({
  auto:['Automatic key exchange','Ed25519 + ML-DSA-87','P-384 + ML-KEM-1024'],
  required:['Manual key distribution','Ed25519 + ML-DSA-65','ML-KEM-768'],
  disabled:['Standard','Ed25519','WireGuard'],
})[data.profile] || [data.profile,'—','—'];
function confirmAction(title,description,label,action) {
  $('confirm-title').textContent = title;
  $('confirm-description').textContent = description;
  $('confirmed').textContent = label;
  $('confirmed').onclick = () => {
    $('confirm').close();
    action();
  };
  $('confirm').showModal();
}
all('[data-close]').forEach(b => b.onclick = () => b.closest('dialog').close());
function navigate(name) {
  if (!data) return;
  page = name;
  for (const btn of all('[data-page]')) {
    const current = name === btn.dataset.page;
    $(btn.dataset.page).hidden = !current;
    if (current) {
      btn.setAttribute('aria-current','page');
      const title = btn.childNodes[1].textContent;
      $('page-name').textContent = title;
      document.title = title + ' | nagiori';
    } else btn.removeAttribute('aria-current');
  }
  window.scrollTo(0,0);
  if (page === 'overview') drawMap();
}
all('[data-page],[data-go]').forEach(b => b.onclick = () => navigate(b.dataset.page || b.dataset.go));
function facts(container, rows) {
  $(container).replaceChildren(...rows.map(([name,value,symbol,cls]) => {
    const item = el('div'), label = el('dt');
    if (symbol) label.append(icon(symbol));
    label.append(name);
    const detail = el('dd',cls);
    detail.append(value);
    item.append(label,detail);
    return item;
  }));
}
function renderInfo() {
  const net = data.network;
  const expired = expiry() <= new Date();
  $('network-name').textContent = data.name;
  $('local-name').textContent = data.node;
  $('local-info').hidden = !data.node;
  $('node-count').textContent = $('summary-count').textContent = net.nodes.length;
  $('map-count').textContent = countLabel(net.nodes.length, 'device') + ' · ' + countLabel(groups().length, 'group');
  const warnings = [];
  if (expired) warnings.push('The saved configuration has expired.');
  if (data.local_policy_accepted === false) warnings.push('Access or path changes need approval on this device.');
  message('warning',warnings.join(' '));
  const [mode,signature,exchange] = profile();
  const approved = data.local_policy_accepted;
  const localStatus = approved == null ? 'Not applicable' : approved ? 'Approved' : 'Pending approval';
  const keys = data.rekey_seconds ? countLabel(data.rekey_seconds, 'second') : '—';
  facts('facts',[
    ['Virtual network',net.cidr,'network','mono'],
    ['MTU',net.mtu + ' B','size','mono'],
    ['Generation',data.generation,'layers'],
    ['Encryption',el('span','badge allow',mode),'lock'],
    ['Relay',data.relay || 'Not set','compare',data.relay ? 'mono' : ''],
    ['Expires',dateText(expiry()),'clock','mono'],
  ]);
  facts('signature',[
    ['Network',data.name],['Generation',data.generation],
    ['Expires',dateText(expiry(),true),'','mono'],
    ['Time zone',Intl.DateTimeFormat().resolvedOptions().timeZone],
    ...(data.path_policy ? [['Signed path policy', data.path_policy], ['Payload version', data.payload_version]] : []),
    ...(data.peer_relay ? [
      ['Authorized peer relay', data.peer_relay.node],
      ['Signed relay limit', data.peer_relay.bytes_per_second.toLocaleString('en-US') + ' B/s'],
    ] : []),
    ['Local approval',el('span','badge ' + (approved == null ? '' : approved ? 'allow' : 'pending'),localStatus)],
  ]);
  $('digest').textContent = data.digest;
  facts('crypto',[
    ['Profile',mode + ' (' + data.profile + ')'],
    ['Signatures',signature],['Key exchange',exchange],['Tunnel','WireGuard'],['Rekey interval',keys],
  ]);
}
function deviceSymbol(node) {
  if (/server|^srv/.test(node.id)) return 'server';
  if (/laptop|notebook/.test(node.id)) return 'laptop';
  return 'monitor';
}
function identity(node) {
  $('identity-title').textContent = node.id === data.node ? node.id + ' (this device)' : node.id;
  facts('identity-facts',[
    ['Virtual IP',node.ip,'','mono'],['Groups',node.groups.join(', ') || 'None'],
    ['Endpoint',node.endpoint || 'Not set','','mono'],
  ]);
  $('fingerprint').textContent = node.fingerprint;
  $('identity').showModal();
}
function drawMap() {
  const parent = $('map'), w = parent.clientWidth;
  if (!data || !w || page !== 'overview') return;
  const nodes = [...data.network.nodes].sort((a,b) => Number(b.id===data.node) - Number(a.id===data.node));
  const shown = nodes.slice(0,6);
  const n = shown.length, columns = n <= 3 ? Math.min(n,2) : w >= 490 && n>4 ? 3 : 2;
  const rows = Math.ceil(n/columns), h = Math.max(232, rows * 91);
  const group = svg('svg',{viewBox:'0 0 ' + w + ' ' + h, width:w, height:h, role:'group','aria-label':'Registered devices'});
  const bw = Math.min(168, (w-10)/columns-10), short = bw < 145;
  const bh = short ? 54 : 62;
  const positions = shown.map((node,i) => {
    const index = i + rows*columns - n, row = Math.floor(index/columns);
    const size = row === 0 ? n - (rows-1)*columns : columns;
    const col = size === columns ? index%columns : i;
    const span = Math.min(w-22-bw,w * (size===3 ? .68 : .5));
    return [size === 1 ? w/2 : w/2 + (col/(size-1)-.5)*span,
      h/2 + (row - (rows-1)/2) * (h - bh - 47) / Math.max(1,rows-1)];
  });
  for (const [i,[x,y]] of positions.entries()) {
    for (const [a,b] of positions.slice(i+1)) {
      group.append(svg('line',{x1:x,y1:y,x2:a,y2:b,stroke:'#79b6bd','stroke-width':'1.6','stroke-dasharray':'5 5'}));
      group.append(svg('circle',{cx:(x+a)/2,cy:(y+b)/2,r:3.5,fill:'#129f9a',stroke:'#fff','stroke-width':1.4}));
    }
  }
  shown.forEach((node,i) => {
    const [cx,cy] = positions[i], local = node.id === data.node;
    const vertex = svg('g',{class:local?'vertex local':'vertex',role:'button',tabindex:0,
      'aria-label':'View details for ' + node.id,transform:'translate('+(cx-bw/2)+' '+(cy-bh/2)+')'});
    vertex.append(svg('rect',{x:0,y:3,width:bw,height:bh,rx:12,fill:'#132c4510'}),
      svg('rect',{width:bw,height:bh,rx:12,class:'outline'}));
    const inset = short ? 34 : 55;
    if (!short) vertex.append(svg('rect',{x:11,y:13,width:36,height:36,rx:9,fill:local?'#27445a':'#eaf6f6'}));
    const glyph = lineIcon(deviceSymbol(node));
    glyph.setAttribute('transform','translate('+(short?8:18)+' '+(short?16:20)+') scale(.9)');
    glyph.setAttribute('color',local?'#6af0dc':'#117b77');
    vertex.append(glyph);
    const line = (value,y,size,cls) => {
      const text = svg('text',{x:inset,y,'font-size':size,class:cls});
      text.textContent = value;
      vertex.append(text);
    };
    const max = Math.floor((bw-inset-10)/8);
    line(node.id.length > max ? node.id.slice(0,Math.max(1,max-1))+'…' : node.id, bh/2-2,short?13:15,'');
    line(node.ip,bh/2+15,Math.min(short?10.5:12,(bw-inset-6)/node.ip.length/.61),'ip');
    vertex.onclick = () => identity(node);
    vertex.onkeydown = event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        identity(node);
      }
    };
    group.append(vertex);
  });
  parent.replaceChildren(group);
  if (nodes.length>n) $('map-count').textContent = 'Showing ' + n + ' of ' + nodes.length + ' devices';
}
new ResizeObserver(drawMap).observe($('map'));
function table(target,cls,headers,rows,empty) {
  const scroll = el('div','table-scroll');
  if (!rows.length) {
    $(target).replaceChildren(el('p','empty',empty));
    return;
  }
  const t = el('table',cls), heading = t.createTHead().insertRow(), body = t.createTBody();
  headers.forEach(text => {
    const th = el('th','',text); th.scope = 'col'; heading.append(th);
  });
  for (const {cells,onClick} of rows) {
    const row = body.insertRow();
    if (onClick) row.onclick = onClick;
    cells.forEach(([value,cls],i) => {
      const cell = row.insertCell();
      cell.dataset.label = headers[i];
      if (cls) cell.className = cls;
      cell.append(value);
    });
  }
  scroll.append(t);
  $(target).replaceChildren(scroll);
}
function devices(summary=false) {
  const filter = summary ? '' : $('filter').value.toLowerCase().trim();
  const nodes = data.network.nodes.filter(n => [n.id,n.ip,...n.groups].some(s=>s.toLowerCase().includes(filter)));
  if (!summary) $('filtered-count').textContent = nodes.length;
  const rows = (summary?nodes.slice(0,5):nodes).map(node => {
    const local = node.id === data.node;
    const name = el('div','device-name'), image = el('span','device-icon'+(local?' me':''));
    image.append(icon(deviceSymbol(node)));
    name.append(image,el('button','',node.id));
    if (local) name.append(el('span','identity-tag','This device'));
    const tags = el('div','tags');
    for (const g of node.groups) tags.append(el('span','tag',g));
    if (!node.groups.length) tags.textContent = 'None';
    const key = node.fingerprint;
    return {cells:[[name],[node.ip,'mono'],[tags],[node.endpoint || 'Not set','mono'],
      [key.length>15 ? key.slice(0,7)+'…'+key.slice(-6) : key,'mono finger'],[icon('right'),'arrow']],
      onClick:() => identity(node)};
  });
  table(summary?'summary-devices':'devices-list','device-table',
    ['Device','Virtual IP','Groups','Endpoint','Key fingerprint',''],rows,'No devices match your search.');
}
$('filter').oninput = () => devices();

function badge(granted) {
  return granted ? el('span','badge allow','Allow') : el('span','badge deny','Deny');
}
const groupName = value => value === '*' ? 'All devices' : value.slice('group:'.length);
function rules() {
  const list = draft.rules;
  $('rule-count').textContent = list.length;
  $('draft-state').textContent = dirty() ? 'Draft' : 'Signed';
  $('draft-state').classList.toggle('pending',dirty());
  $('reset').disabled = busy || !dirty();
  $('add-rule').disabled = busy || list.length >= 1024;
  $('review').disabled = busy;
  $('export').disabled = busy || !reviewed;
  const rows = list.map((rule,i) => {
    const buttons = el('div','cell-actions');
    const move = delta => {
      const j = i+delta;
      [list[i],list[j]] = [list[j],list[i]];
      changed();
      const next = $('rule-list').querySelectorAll('tbody tr')[j].querySelectorAll('button');
      const focus = next[delta < 0 ? 0 : 1];
      (focus.disabled ? next[2] : focus).focus();
    };
    const up = control('Move ' + rule.id + ' up','up',()=>move(-1));
    const down = control('Move ' + rule.id + ' down','down',()=>move(1));
    const edit = control('Edit ' + rule.id,'edit',()=>editor(i));
    const remove = control('Delete ' + rule.id,'trash',()=> confirmAction(
      'Delete rule?', 'Removing “' + rule.id + '” from the draft may allow traffic under a later rule.',
      'Delete',()=>{ list.splice(i,1); changed(); }),'icon-btn remove');
    up.disabled = busy || i===0;
    down.disabled = busy || i===list.length-1;
    edit.disabled = remove.disabled = busy;
    buttons.append(up,down,edit,remove);
    const service = rule.protocol==='any' ? 'All ports' : rule.protocol.toUpperCase()+' '+rule.port;
    return {cells:[[i+1],[rule.id],[badge(rule.action==='allow')],[groupName(rule.src)],
      [groupName(rule.dst)],[service],[buttons]]};
  });
  table('rule-list','rules-table',['Order','Rule ID','Action','Source','Destination','Destination port','Options'],rows,
    'With no rules, the network denies all new connections.');
}
function changed() {
  reviewed = null;
  $('preview').hidden = true;
  $('effects').replaceChildren();
  message('access-error');
  message('export-state');
  rules();
}
function restoreDraft() {
  draft = structuredClone(data.network.policy);
  changed();
}
$('reset').onclick = () => confirmAction('Discard draft?',
  'This will discard your changes and restore the signed rules.','Discard',restoreDraft);
$('add-rule').onclick = () => editor(-1);
function protocolChange() {
  const any = $('rule-protocol').value === 'any';
  $('rule-port').disabled = any;
  $('rule-port').required = !any;
  if (any) $('rule-port').value = '';
}
$('rule-protocol').onchange = protocolChange;
$('rule-id').oninput = () => $('rule-id').setCustomValidity('');
function editor(i) {
  editing = i;
  const rule = draft.rules[i] || {id:'',action:'deny',src:'*',dst:'*',protocol:'tcp'};
  $('editor-title').textContent = i<0 ? 'Add rule' : 'Edit rule';
  $('form-hint').textContent = i<0 ? 'New rules go at the end of the list. Move a rule up to give it higher priority.' :
    'The rule will keep its position in the list.';
  for (const side of ['src','dst']) {
    const selector = $('rule-'+side);
    selector.replaceChildren(new Option('All devices','*'),...groups().map(g=> new Option(g,'group:'+g)));
    selector.value = rule[side];
  }
  $('rule-id').value = rule.id;
  $('rule-id').setCustomValidity('');
  $('rule-protocol').value = rule.protocol;
  $('rule-port').value = rule.port || '';
  $('rule-form').elements.namedItem('action').value = rule.action;
  protocolChange();
  $('editor').showModal();
  $('rule-id').focus();
}
$('rule-form').onsubmit = event => {
  event.preventDefault();
  const id = $('rule-id').value;
  const unique = !draft.rules.some((r,i)=>r.id===id && i!==editing);
  if (!unique || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(id)) {
    $('rule-id').setCustomValidity(unique?$('rule-id').title:'This rule ID is already in use.');
    $('rule-id').reportValidity();
    return;
  }
  const rule = { id, action:$('rule-form').elements.namedItem('action').value, src:$('rule-src').value,
    dst:$('rule-dst').value,protocol:$('rule-protocol').value };
  if (rule.protocol!=='any') rule.port = Number($('rule-port').value);
  if (editing<0) draft.rules.push(rule);
  else draft.rules[editing] = rule;
  $('editor').close();
  changed();
};

const pageSize = 25;
function drawChanges() {
  const changes = reviewed.changes, start = diffPage*pageSize;
  const granted = changes.filter(c=>c.granted).length;
  $('effect-summary').replaceChildren(el('span','badge allow','Granted '+granted),
    el('span','badge deny','Revoked '+(changes.length-granted)));
  const rows = changes.slice(start,start+pageSize).map(c=>({
    cells:[[el('span',c.granted?'badge allow':'badge deny',c.granted?'Granted':'Revoked')],[c.src],[c.dst],
      [c.protocol.toUpperCase()+' '+ c.port_start+(c.port_start===c.port_end?'':' – '+c.port_end),'mono']]
  }));
  table('effects','effects-table',['Change','Source','Destination','Destination port'],rows,'Access between registered devices stays the same.');
  $('pagination').hidden = changes.length<=pageSize;
  $('prev').disabled = diffPage===0;
  $('next').disabled = start+pageSize>=changes.length;
  $('page-position').textContent = (diffPage+1)+' / '+Math.ceil(changes.length/pageSize);
  $('preview').hidden = false;
  if (page === 'access') {
    $('review-heading').focus({preventScroll:true});
    $('preview').scrollIntoView({block:'nearest'});
  }
}
$('prev').onclick = () => { diffPage--; drawChanges(); };
$('next').onclick = () => { diffPage++; drawChanges(); };
function setBusy(value) {
  busy = value;
  $('refresh').disabled = value;
  if (data) rules();
}
async function submit(download) {
  if (busy || (download && !reviewed)) return;
  if (!download) changed();
  message('access-error');
  message('export-state');
  setBusy(true);
  try {
    const payload = { digest:data.digest,policy:draft };
    if (download) {
      const file = await api('export',{...payload,review:reviewed.digest});
      const link = el('a');
      link.href = URL.createObjectURL(file);
      link.download = 'network.json';
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(()=>URL.revokeObjectURL(link.href),30000);
      message('export-state','Downloading network.json…');
    } else {
      const result = await api('review',payload);
      if (!result.digest || !Array.isArray(result.changes)) throw new Error('Could not review the changes.');
      reviewed = result;
      diffPage = 0;
      drawChanges();
    }
  } catch (error) {
    changed();
    message('access-error',error.message);
    if (page==='access') $('access-error').scrollIntoView({block:'nearest'});
  } finally {
    setBusy(false);
  }
}
$('review').onclick = () => submit(false);
$('export').onclick = () => submit(true);
async function load() {
  if (busy) return;
  setBusy(true);
  $('loading').hidden = false;
  message('error');
  try {
    const current = await api('network');
    if (!current?.digest || !Array.isArray(current.network?.nodes) || !Array.isArray(current.network?.policy?.rules)) {
      throw new Error('Could not load the signed configuration.');
    }
    data = current;
    restoreDraft();
    renderInfo();
    devices(true);
    devices();
    $('workspace').hidden = false;
    navigate(page);
  } catch (error) {
    message('error',error.message);
  } finally {
    $('loading').hidden = true;
    setBusy(false);
  }
}
$('refresh').onclick = () => {
  if (dirty()) confirmAction('Reload configuration?','Reloading will discard your draft.','Reload',load);
  else load();
};
setInterval(()=>{ if (data) renderInfo(); },30000);
load();
