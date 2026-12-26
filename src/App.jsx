import React, { useMemo, useState, useEffect } from 'react';
import { ShieldCheck, ShieldAlert, ScanSearch, Link2, Search, ArrowRight, Clock3, CheckCircle2, AlertTriangle, XCircle, Globe2, LockKeyhole, Info, Trash2, ChevronRight, ExternalLink, Menu, X, Activity, Radar, Fingerprint, Server, ArrowLeft } from 'lucide-react';

const KEY = 'linkcheck-history-v1';
const API = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const checks = [
  ['HTTPS connection', 'https', 'Checks whether the link uses encrypted HTTPS.'],
  ['Suspicious URL patterns', 'patterns', 'Looks for misleading characters or unusual link structure.'],
  ['Domain information', 'domain', 'Displays the hostname being inspected.'],
  ['Threat intelligence', 'threat', 'Needs a connected backend / threat intelligence provider.'],
];

function parseUrl(raw) {
  let text = raw.trim();
  if (!text) throw new Error('Enter a link to analyze.');
  if (!/^https?:\/\//i.test(text)) text = 'https://' + text;
  let url;
  try { url = new URL(text); } catch { throw new Error('That URL does not look valid. Try example.com.'); }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname.includes('.') || /\s/.test(url.hostname)) throw new Error('Please enter a valid HTTP or HTTPS website link.');
  return url;
}

function previewResult(url) {
  const https = url.protocol === 'https:';
  const hostname = url.hostname;
  const long = url.href.length > 100;
  const at = url.href.includes('@');
  const ip = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const punycode = hostname.includes('xn--');
  const manyHyphens = (hostname.match(/-/g) || []).length > 3;
  const patternsOk = !(long || at || ip || punycode || manyHyphens);
  const warnings = [!https && 'This URL does not use HTTPS.', long && 'This URL is unusually long.', at && 'The URL contains an @ character, which can disguise its destination.', ip && 'The link uses an IP address instead of a domain name.', punycode && 'The hostname contains encoded international characters.', manyHyphens && 'The hostname contains an unusual number of hyphens.'].filter(Boolean);
  return {
    url: url.href, domain: hostname, score: null, status: 'preview',
    summary: 'Only basic URL structure was inspected. This is not a verified safety assessment.',
    checks: [
      {name:'HTTPS connection', state:https?'pass':'warn', detail:https?'The URL uses HTTPS. This alone does not prove the site is safe.':'The URL uses unencrypted HTTP.'},
      {name:'Suspicious URL patterns', state:patternsOk?'pass':'warn', detail:patternsOk?'No obvious unusual URL structure detected.':'One or more unusual URL patterns detected.'},
      {name:'Domain information', state:'pass', detail:`Destination hostname: ${hostname}`},
      {name:'Threat intelligence', state:'unknown', detail:'Not checked. Connect a backend security scanning service for a verified verdict.'},
    ], warnings, preview: true, scannedAt: new Date().toISOString(),
  };
}

function normalizeApiResult(data, url) {
  const score = Number(data.score ?? data.trustScore);
  if (!Number.isFinite(score) || score < 0 || score > 100) throw new Error('Backend must return a score between 0 and 100.');
  const status = score >= 75 ? 'safe' : score >= 45 ? 'caution' : 'danger';
  const incoming = Array.isArray(data.checks) ? data.checks : [];
  return { url: url.href, domain: url.hostname, score, status,
    summary: String(data.summary || (status === 'safe' ? 'No major issues were reported by the connected scanner.' : 'The connected scanner reported some security concerns.')),
    checks: incoming.map(x => ({name:String(x.name || 'Check'), state:['pass','warn','fail','unknown'].includes(x.state)?x.state:'unknown',detail:String(x.detail||'')})),
    warnings: Array.isArray(data.warnings)?data.warnings.map(String):[], preview:false, scannedAt:new Date().toISOString() };
}

const iconFor = (state) => state === 'pass' ? <CheckCircle2 size={19}/> : state === 'fail' ? <XCircle size={19}/> : state === 'warn' ? <AlertTriangle size={19}/> : <Info size={19}/>;
const dateFor = (d) => new Date(d).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});

export default function App() {
  const [url,setUrl] = useState('');
  const [result,setResult] = useState(null);
  const [loading,setLoading] = useState(false);
  const [error,setError] = useState('');
  const [tab,setTab] = useState('scanner');
  const [mobileMenu,setMobileMenu] = useState(false);
  const [history,setHistory] = useState(() => {try { const value=JSON.parse(localStorage.getItem(KEY)||'[]'); return Array.isArray(value)?value:[]; }catch{return []}});
  useEffect(()=>{try{localStorage.setItem(KEY,JSON.stringify(history))}catch{}},[history]);
  const stats=useMemo(()=>({total:history.length, flagged:history.filter(x=>x.status==='danger'||x.status==='caution').length, latest:history[0]?.domain||'—'}),[history]);

  async function scan(e) {
    e?.preventDefault(); setError('');
    let target;
    try {target=parseUrl(url);} catch(err){setError(err.message);return;}
    setLoading(true); setResult(null);
    try {
      let item;
      if (API) {
        const controller = new AbortController(); const timeout = setTimeout(()=>controller.abort(),15000);
        try {
          const res=await fetch(`${API}/api/scan`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:target.href}),signal:controller.signal});
          if(!res.ok) throw new Error(`Scan failed (HTTP ${res.status}). Check your backend.`);
          item=normalizeApiResult(await res.json(),target);
        } finally {clearTimeout(timeout)}
      } else { await new Promise(resolve=>setTimeout(resolve,650)); item=previewResult(target); }
      setResult(item);setHistory(prev=>[item,...prev].slice(0,20));
    } catch(err) {setError(err.name==='AbortError'?'The backend took too long to respond.':err.message||'Unable to scan this URL.');}
    finally {setLoading(false)}
  }

  function openHistory(item){setResult(item);setUrl(item.url);setTab('scanner');setMobileMenu(false);window.scrollTo({top:0,behavior:'smooth'});}
  function nav(t){setTab(t);setMobileMenu(false);setError('');}
  return <div className="app-shell">
    <aside className={'sidebar '+(mobileMenu?'sidebar-open':'')}>
      <a className="brand" href="#top" onClick={()=>nav('scanner')}><span className="brand-mark"><ShieldCheck size={25}/></span><span>link<span className="brand-accent">check</span><small>SECURITY WORKSPACE</small></span></a>
      <div className="nav-caption">WORKSPACE</div>
      <nav className="nav-list" aria-label="Main navigation">
        <button className={tab==='scanner'?'active':''} onClick={()=>nav('scanner')}><ScanSearch size={19}/> URL Scanner <ChevronRight className="nav-chevron" size={17}/></button>
        <button className={tab==='history'?'active':''} onClick={()=>nav('history')}><Clock3 size={19}/> Scan History <span className="nav-count">{history.length}</span></button>
        <button className={tab==='about'?'active':''} onClick={()=>nav('about')}><Info size={19}/> About LinkCheck</button>
      </nav>
      <div className="sidebar-bottom"><div className="status-dot"/><span>{API?'API CONNECTED':'PREVIEW MODE'}</span><small>{API?'Backend configured':'Backend not configured'}</small></div>
    </aside>
    {mobileMenu&&<button className="overlay" onClick={()=>setMobileMenu(false)} aria-label="Close menu"/>}
    <main className="main" id="top">
      <header className="topbar"><button className="mobile-toggle" onClick={()=>setMobileMenu(!mobileMenu)} aria-label="Open menu">{mobileMenu?<X/>:<Menu/>}</button><span className="topbar-location">Workspace <ChevronRight size={14}/> <strong>{tab==='scanner'?'URL Scanner':tab==='history'?'Scan History':'About'}</strong></span><span className="topbar-pill"><span/> {API?'Backend connected':'Frontend preview'}</span></header>
      <div className="page-content">
      {tab==='scanner' && <>
        <section className="hero"><div className="eyebrow"><span className="pulse"/> SMART LINK ANALYSIS</div><h1>Know where a <span>link leads.</span></h1><p>Understand a link's security signals before you decide to visit. Clear results, useful explanations, and a history of every scan.</p><div className="hero-graphic" aria-hidden="true"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="core-shield"><ShieldCheck size={44}/></div><span className="orbit-star star-a"/><span className="orbit-star star-b"/><span className="orbit-star star-c"/></div></section>
        <section className="scanner-panel"><div className="panel-top"><div><span className="panel-icon"><Link2 size={20}/></span><h2>Scan a website URL</h2></div><span className="panel-tag">{API?'LIVE BACKEND':'STRUCTURE PREVIEW'}</span></div><p className="panel-desc">Paste a URL below to check its structure and available security signals.</p><form onSubmit={scan} className="url-form"><div className="input-wrap"><Globe2 size={21}/><input aria-label="Website URL" placeholder="https://example.com" value={url} onChange={e=>{setUrl(e.target.value);setError('')}}/></div><button className="scan-button" type="submit" disabled={loading}>{loading?<><span className="spinner"/> Scanning...</>:<>Analyze Link <ArrowRight size={19}/></>}</button></form>{error&&<p className="error" role="alert"><AlertTriangle size={16}/> {error}</p>}<div className="scan-hint"><LockKeyhole size={15}/> Scanning a URL does not open or visit the website in your browser.</div></section>
        {result && <section className="result-panel" aria-live="polite"><div className="result-head"><div><div className="eyebrow result-eyebrow">SCAN RESULTS</div><h2>Link analysis</h2><span className="domain-label">{result.domain} · {dateFor(result.scannedAt)}</span></div><span className={'verdict '+result.status}>{result.preview?'PREVIEW ONLY':result.status==='safe'?'LOWER RISK':result.status==='caution'?'REVIEW LINK':'HIGHER RISK'}</span></div><div className="result-summary"><div className={'score-box '+result.status}>{result.preview?<Radar size={33}/>:<><strong>{result.score}</strong><span>/ 100</span></>}</div><div><h3>{result.preview?'URL structure check complete':result.status==='safe'?'Few concerns detected':result.status==='caution'?'Exercise caution':'Potential security concerns'}</h3><p>{result.summary}</p></div></div><h3 className="checks-title">Security checks</h3><div className="check-list">{result.checks.map((c,i)=><div className="check-item" key={i}><div className={'check-icon '+c.state}>{iconFor(c.state)}</div><div><strong>{c.name}</strong><p>{c.detail}</p></div><span className={'check-state '+c.state}>{c.state==='pass'?'Passed':c.state==='warn'?'Review':c.state==='fail'?'Flagged':'Not checked'}</span></div>)}</div>{result.warnings.length>0&&<div className="warning-box"><strong><AlertTriangle size={17}/> Observations</strong>{result.warnings.map((w,i)=><p key={i}>{w}</p>)}</div>}<p className="result-disclaimer"><Info size={15}/> {result.preview?'Preview checks are not a malware, phishing, or reputation scan. Connect a threat-intelligence backend to produce a scored verdict.':'No scanner can guarantee that a website is safe. Verify unfamiliar websites independently.'}</p></section>}
        <section className="how-section"><div className="section-heading"><div><div className="eyebrow">HOW IT WORKS</div><h2>Simple checks. Clear insights.</h2></div><p>Security analysis made understandable.</p></div><div className="feature-grid"><div className="feature-card"><span className="feature-icon lavender"><Link2 size={22}/></span><div className="feature-step">01 / INPUT</div><h3>Paste any link</h3><p>Enter a URL to examine without opening the destination in your browser.</p></div><div className="feature-card"><span className="feature-icon cyan"><Fingerprint size={22}/></span><div className="feature-step">02 / ANALYZE</div><h3>Inspect signals</h3><p>Review encryption and suspicious patterns. The backend can add threat intelligence.</p></div><div className="feature-card"><span className="feature-icon mint"><Activity size={22}/></span><div className="feature-step">03 / UNDERSTAND</div><h3>Review findings</h3><p>Get readable explanations, optional trust scores, and saved scan history.</p></div></div></section>
      </>}
      {tab==='history'&&<section className="other-page"><div className="eyebrow">YOUR ACTIVITY</div><h1>Scan history<span className="dot-end">.</span></h1><p>Up to 20 of your recent scans saved locally in this browser.</p><div className="stat-row"><div><strong>{stats.total}</strong><span>Total saved</span></div><div><strong>{stats.flagged}</strong><span>Backend flagged</span></div><div><strong className="domain-stat">{stats.latest}</strong><span>Most recent domain</span></div></div><div className="history-panel"><div className="history-heading"><h2>Recent scans</h2>{history.length>0&&<button className="clear-button" onClick={()=>{if(window.confirm('Delete all saved scan history?')){setHistory([]);setResult(null)}}}><Trash2 size={16}/> Clear history</button>}</div>{history.length===0?<div className="empty"><Search size={32}/><h3>No scans yet</h3><p>Your recent scans will appear here.</p><button onClick={()=>nav('scanner')}>Scan your first link <ArrowRight size={16}/></button></div>:history.map((item,i)=><button className="history-row" key={item.scannedAt+i} onClick={()=>openHistory(item)}><span className={'history-status '+item.status}>{item.preview?<Radar size={19}/>:item.status==='safe'?<ShieldCheck size={19}/>:<ShieldAlert size={19}/>}</span><span className="history-info"><strong>{item.domain}</strong><small>{item.url}</small></span><span className="history-time">{dateFor(item.scannedAt)}</span><ChevronRight size={18}/></button>)}</div></section>}
      {tab==='about'&&<section className="other-page"><div className="eyebrow">ABOUT THE PROJECT</div><h1>Meet LinkCheck<span className="dot-end">.</span></h1><p>A URL link analysis platform created as an Advanced Web Development project.</p><div className="about-grid"><div className="about-card"><ShieldCheck size={27}/><h2>Our purpose</h2><p>Help people understand suspicious URLs by presenting security indicators and explaining what they mean in plain language.</p></div><div className="about-card"><Server size={27}/><h2>Built with</h2><p>React.js (frontend), Node.js + Express (backend), and MongoDB (database). This frontend can connect to the API when ready.</p></div></div><div className="about-note"><Info size={21}/><div><strong>Important about results</strong><p>Without a backend, LinkCheck displays URL-structure observations only, not a real security verdict. Real threat checks require an approved scanning service integrated on the server.</p></div></div><button className="back-button" onClick={()=>nav('scanner')}><ArrowLeft size={17}/> Return to scanner</button></section>}
      <footer><span>© {new Date().getFullYear()} LinkCheck · Advanced Web Development Project</span><span>Built for smarter browsing <ShieldCheck size={15}/></span></footer>
      </div>
    </main>
  </div>;
}
